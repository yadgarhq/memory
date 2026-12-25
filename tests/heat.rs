//! `MemoryService.AdjustHeat` and memory's first per-caller certificate gate
//! (plans/the-memory-module.md M15; ADR-1834; proto v8.0.0).
//!
//! The REAL handler runs over the stateful fake `memory-db` and the D51
//! `TagStub`, both on loopback. The gate is driven through the
//! `adjust_heat_as(caller, req)` seam for each caller name, as iam's gate tests
//! drive `<rpc>_as`, and once through the trait method, which reads the name
//! off the request. The last cases stand up the real listener with real
//! certificates, so the name reaches the gate from a verified handshake.

mod support;

use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use support::fake_db::{channel, port_of, rig, secret_scan, FakeDb, Rig, CEILING};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_client::MemoryServiceClient;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::serve;
use yadgar_memory::service::{self, Memory, CALLER_REFUSED, HEAT_CALLER, NO_CALLER};

/// The gateway's leaf name (ADR-0972): the caller most likely to reach this
/// verb by mistake, and the one ADR-1834 names as refused.
const GATEWAY_CALLER: &str = "gateway-caller";

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-owner".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        request_id: "req-heat".into(),
        ..Default::default()
    })
}

fn adjust(id: &str, key: &str, decay: f64, delta: f64) -> Request<api::AdjustHeatRequest> {
    Request::new(api::AdjustHeatRequest {
        idempotency: Some(common::Idempotency { key: key.into() }),
        scope: scope(),
        id: id.into(),
        decay,
        delta,
    })
}

// ---------------------------------------------------------------------------
// The gate: heat-caller only (ADR-1834).

/// The constant is the name ADR-1834 fixes, exactly.
#[test]
fn the_admitted_name_is_heat_caller() {
    assert_eq!(HEAT_CALLER, "heat-caller");
}

/// M15: `heat-caller` is admitted; memory forwards the request to memory-db
/// unchanged and returns its answer. `TagStub` receives no call.
#[tokio::test]
async fn heat_caller_is_forwarded_and_answered() {
    let Rig { memory, db, stub } = rig().await;
    let id = db.seed(&[]);
    db.set_heat(&id, 10.0);

    let answer = memory
        .adjust_heat_as(Some(HEAT_CALLER), adjust(&id, "k1", 0.5, 1.0))
        .await
        .expect("heat-caller is admitted")
        .into_inner();

    assert_eq!(answer.heat, 6.0);
    assert_eq!(db.heat_of(&id), Some(6.0));
    let sent = db.adjust_heats();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].idempotency.as_ref().unwrap().key, "k1");
    assert_eq!(sent[0].scope, scope());
    assert_eq!(sent[0].id, id);
    assert_eq!(sent[0].decay, 0.5);
    assert_eq!(sent[0].delta, 1.0);
    assert_eq!(db.calls(), 1, "one memory-db call: {:?}", db.seen());
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
}

/// M15: any other name, the gateway's included, answers PERMISSION_DENIED and
/// memory-db is not called. Names that merely resemble the constant are
/// refused too: the comparison is exact.
#[tokio::test]
async fn every_other_name_is_permission_denied_with_no_upstream_call() {
    let Rig { memory, db, stub } = rig().await;
    let id = db.seed(&[]);
    for name in [
        GATEWAY_CALLER,
        "",
        "Heat-Caller",
        "heat-caller ",
        "heat-caller-2",
        "memory-caller",
    ] {
        let refused = memory
            .adjust_heat_as(Some(name), adjust(&id, "k1", 0.5, 1.0))
            .await
            .expect_err("only heat-caller is admitted");
        assert_eq!(
            refused.code(),
            Code::PermissionDenied,
            "{name:?}: {refused:?}"
        );
    }
    assert_eq!(
        db.calls(),
        0,
        "memory-db must not be called: {:?}",
        db.seen()
    );
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
}

/// No name at all (a listener with client authentication off, or no client
/// certificate) is refused: fail closed.
#[tokio::test]
async fn no_caller_is_permission_denied_with_no_upstream_call() {
    let Rig { memory, db, .. } = rig().await;
    let id = db.seed(&[]);

    let refused = memory
        .adjust_heat_as(None, adjust(&id, "k1", 0.5, 1.0))
        .await
        .expect_err("no name is a refusal");

    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(db.calls(), 0, "memory-db must not be called");
}

/// The trait method reads the name off the request's peer certificates. A
/// request with none (an in-process call, a cleartext listener) is refused.
#[tokio::test]
async fn the_trait_method_with_no_peer_certificate_is_permission_denied() {
    let Rig { memory, db, .. } = rig().await;
    let id = db.seed(&[]);

    let refused = memory
        .adjust_heat(adjust(&id, "k1", 0.5, 1.0))
        .await
        .expect_err("no peer certificate is no caller");

    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(db.calls(), 0);
}

/// Precedence (memoryapi.proto): the gate comes before every other check. A
/// refused caller with an empty key gets PERMISSION_DENIED, not
/// INVALID_ARGUMENT.
#[tokio::test]
async fn the_gate_runs_before_the_key_check() {
    let Rig { memory, db, .. } = rig().await;
    for caller in [Some(GATEWAY_CALLER), None] {
        let refused = memory
            .adjust_heat_as(caller, adjust("any", "", 2.0, f64::NAN))
            .await
            .expect_err("refused");
        assert_eq!(
            refused.code(),
            Code::PermissionDenied,
            "{caller:?}: {refused:?}"
        );
    }
    assert_eq!(db.calls(), 0);
}

/// Every refusal counts once on `yadgar_memory_caller_refused_total`, labelled
/// with the presented name or `none`; an admitted call counts nothing. The
/// recorder is thread-local, so the runtime is current-thread.
#[test]
fn a_refusal_counts_on_the_gate_counter_and_an_admission_does_not() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();

    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let Rig { memory, db, .. } = rig().await;
            let id = db.seed(&[]);
            for caller in [Some(GATEWAY_CALLER), None, Some(HEAT_CALLER)] {
                let _ = memory
                    .adjust_heat_as(caller, adjust(&id, "k1", 0.5, 1.0))
                    .await;
            }
        })
    });

    let mut counted: Vec<(String, DebugValue)> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(k, ..)| k.kind() == MetricKind::Counter && k.key().name() == CALLER_REFUSED)
        .map(|(k, _, _, v)| {
            let labels: Vec<_> = k.key().labels().collect();
            assert_eq!(labels.len(), 1, "one label: {labels:?}");
            assert_eq!(labels[0].key(), "caller");
            (labels[0].value().to_string(), v)
        })
        .collect();
    counted.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        counted,
        vec![
            (GATEWAY_CALLER.to_string(), DebugValue::Counter(1)),
            (NO_CALLER.to_string(), DebugValue::Counter(1)),
        ]
    );
    assert_eq!(CALLER_REFUSED, "yadgar_memory_caller_refused_total");
}

// ---------------------------------------------------------------------------
// After the gate: the key, then memory-db's answer unchanged.

/// M15: an empty key from heat-caller answers INVALID_ARGUMENT, before any
/// upstream call. So does an absent `Idempotency` and a key over 255
/// characters (memoryapi.proto header).
#[tokio::test]
async fn an_empty_key_is_invalid_argument_with_no_upstream_call() {
    let Rig { memory, db, .. } = rig().await;
    let id = db.seed(&[]);
    let mut absent = adjust(&id, "", 0.5, 1.0);
    absent.get_mut().idempotency = None;
    for request in [
        adjust(&id, "", 0.5, 1.0),
        absent,
        adjust(&id, &"k".repeat(256), 0.5, 1.0),
    ] {
        let refused = memory
            .adjust_heat_as(Some(HEAT_CALLER), request)
            .await
            .expect_err("a bad key is refused");
        assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    }
    assert_eq!(db.calls(), 0, "memory-db must not be called");
}

/// M15: memory-db's refusals pass through unchanged, code and message. memory
/// adds no check of its own on decay or delta: `decay 2.0` and a NaN delta
/// reach memory-db, which refuses them.
#[tokio::test]
async fn every_memory_db_refusal_passes_through_unchanged() {
    let Rig { memory, db, .. } = rig().await;
    let id = db.seed(&[]);
    let cases = [
        (
            Code::NotFound,
            "no memory with that id is in reach",
            0.5,
            1.0,
        ),
        (
            Code::InvalidArgument,
            "decay is 2; it is in [0, 1]",
            2.0,
            1.0,
        ),
        (Code::InvalidArgument, "delta is not finite", 0.5, f64::NAN),
        (
            Code::InvalidArgument,
            "the key was used with a different payload",
            0.5,
            1.0,
        ),
        (Code::FailedPrecondition, "a seeded memory", 0.5, 1.0),
    ];
    for (code, message, decay, delta) in cases {
        db.clear_faults();
        db.fail("AdjustHeat", code, message);
        let refused = memory
            .adjust_heat_as(Some(HEAT_CALLER), adjust(&id, "k1", decay, delta))
            .await
            .expect_err("memory-db refused");
        assert_eq!(refused.code(), code, "{refused:?}");
        assert_eq!(refused.message(), message, "{refused:?}");
    }
    assert_eq!(
        db.adjust_heats().len(),
        cases.len(),
        "each reached memory-db"
    );
}

/// A row the fake does not hold answers its own NOT_FOUND, unchanged.
#[tokio::test]
async fn a_missing_row_is_not_found_unchanged() {
    let Rig { memory, .. } = rig().await;
    let refused = memory
        .adjust_heat_as(
            Some(HEAT_CALLER),
            adjust("yadgar:memory:nope", "k1", 0.5, 1.0),
        )
        .await
        .expect_err("no row");
    assert_eq!(refused.code(), Code::NotFound);
    assert_eq!(refused.message(), "no such memory");
}

// ---------------------------------------------------------------------------
// The deadline (ADR-1019).

/// The caller's deadline cuts a silent memory-db: DEADLINE_EXCEEDED, within
/// the caller's budget, and the call did reach memory-db with that budget.
#[tokio::test]
async fn the_callers_deadline_cut_is_deadline_exceeded() {
    let Rig { memory, db, .. } = rig().await;
    db.hold_adjust_heats();
    let mut request = adjust("any", "k1", 0.5, 1.0);
    request.set_timeout(Duration::from_secs(1));

    let started = Instant::now();
    let refused = memory
        .adjust_heat_as(Some(HEAT_CALLER), request)
        .await
        .expect_err("the caller's deadline cuts the call");

    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(db.adjust_heats().len(), 1);
    let sent = db
        .timeout_of("AdjustHeat")
        .expect("a grpc-timeout was sent");
    assert!(sent <= Duration::from_secs(1), "{sent:?}");
}

/// The memory-db ceiling cuts a silent memory-db with no caller deadline:
/// DEADLINE_EXCEEDED naming the chart key.
#[tokio::test]
async fn a_ceiling_cut_is_deadline_exceeded_naming_the_chart_key() {
    let db = FakeDb::default();
    db.hold_adjust_heats();
    let stub = yadgar_tag_contract::Stub::start().await.expect("tag stub");
    let addr = support::fake_db::serve(db.clone()).await;
    let memory = Memory::new(
        channel(addr.port()).await,
        Duration::from_millis(300),
        channel(port_of(&stub.endpoint())).await,
        CEILING,
        secret_scan(),
    );

    let refused = memory
        .adjust_heat_as(Some(HEAT_CALLER), adjust("any", "k1", 0.5, 1.0))
        .await
        .expect_err("the ceiling cuts the call");

    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(
        refused.message().contains("memoryDb.requestTimeoutSeconds"),
        "{refused:?}"
    );
}

// ---------------------------------------------------------------------------
// Real TLS: the name comes from a verified handshake.

/// A test authority and the server certificate it issued for `localhost`.
struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

/// A client leaf, PEM.
struct Leaf {
    cert_pem: String,
    key_pem: String,
}

const SERVED_NAME: &str = "localhost";

fn pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "yadgar-memory heat test authority");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![SERVED_NAME.to_string()]).unwrap();
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params
        .distinguished_name
        .push(DnType::CommonName, SERVED_NAME);
    let cert = params.signed_by(&key, &ca).unwrap();
    Pki {
        ca_pem: ca.pem(),
        ca,
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

impl Pki {
    /// A `clientAuth` leaf with common name `cn`, issued by this authority.
    fn leaf(&self, cn: &str) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params.distinguished_name.push(DnType::CommonName, cn);
        let cert = params.signed_by(&key, &self.ca).unwrap();
        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }
}

/// A PEM on disk that deletes itself: `ServerTls` takes paths (D80).
struct TempPem(PathBuf);

impl TempPem {
    fn with(contents: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "yadgar-memory-heat-{}-{}.pem",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        Self(path)
    }
}

impl Drop for TempPem {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The listener's limits at the chart defaults, through the shipped seam.
fn limits() -> serve::ServerLimits {
    let vars = [
        ("LISTEN_MAX_CONCURRENT_STREAMS", "256"),
        ("LISTEN_KEEPALIVE_INTERVAL_SECS", "30"),
        ("LISTEN_KEEPALIVE_TIMEOUT_SECS", "10"),
        ("LISTEN_MAX_HEADER_LIST_BYTES", "16384"),
        ("LISTEN_MAX_CONNECTION_AGE_SECS", "1800"),
    ];
    serve::limits_from_lookup(|key| {
        vars.iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.to_string())
    })
    .expect("the chart defaults are valid")
}

/// The real routes (`service::routes`, as the pod serves them) over `memory`,
/// on a TLS listener with client authentication `mode`, on 127.0.0.1. The
/// PEM files are returned so they outlive the server's boot.
async fn serve_tls(memory: Memory, p: &Pki, mode: &str) -> (u16, [TempPem; 3]) {
    let cert = TempPem::with(&p.cert_pem);
    let key = TempPem::with(&p.key_pem);
    let ca = TempPem::with(&p.ca_pem);
    let vars = [
        ("LISTEN_TLS_ENABLED", "1".to_string()),
        ("LISTEN_TLS_CERT_FILE", cert.0.display().to_string()),
        ("LISTEN_TLS_KEY_FILE", key.0.display().to_string()),
        ("LISTEN_TLS_CLIENT_AUTH", mode.to_string()),
        ("LISTEN_TLS_CLIENT_CA_FILE", ca.0.display().to_string()),
    ];
    let tls = serve::from_lookup(|k| {
        vars.iter()
            .find(|(name, _)| *name == k)
            .map(|(_, v)| v.clone())
    })
    .expect("a complete configuration")
    .expect("TLS is on");
    let mut builder = serve::builder(Some(&tls), &limits()).expect("a usable identity");
    let router = service::routes(&mut builder, memory);
    let (listener, addr) = support::fake_db::loopback().await;
    tokio::spawn(async move {
        let _ = router
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    (addr.port(), [cert, key, ca])
}

/// Call `AdjustHeat` over TLS, presenting `leaf` when given. `Err(None)` is a
/// transport refusal (no gRPC status came back).
async fn call_over_tls(
    port: u16,
    ca_pem: &str,
    leaf: Option<&Leaf>,
    id: &str,
) -> Result<f64, Option<tonic::Status>> {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca_pem))
        .domain_name(SERVED_NAME);
    if let Some(leaf) = leaf {
        tls = tls.identity(Identity::from_pem(&leaf.cert_pem, &leaf.key_pem));
    }
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .map_err(|_| None)?
        .connect()
        .await
        .map_err(|_| None)?;
    let mut client = MemoryServiceClient::new(channel);
    let answer = tokio::time::timeout(
        Duration::from_secs(10),
        client.adjust_heat(adjust(id, "k-tls", 0.5, 1.0)),
    )
    .await
    .map_err(|_| None)?;
    match answer {
        Ok(r) => Ok(r.into_inner().heat),
        // A status the server never sent (a torn handshake) is a transport
        // refusal, not the gate's answer.
        Err(s) if s.code() == Code::Unknown || s.code() == Code::Unavailable => Err(None),
        Err(s) => Err(Some(s)),
    }
}

/// `required`: a `heat-caller` leaf is admitted and memory-db answers; a
/// `gateway-caller` leaf from the same authority is PERMISSION_DENIED and
/// memory-db is not called again; no client certificate is refused by the
/// transport before any gRPC status.
#[tokio::test]
async fn over_tls_required_admits_heat_caller_and_refuses_the_rest() {
    let Rig { memory, db, .. } = rig().await;
    let id = db.seed(&[]);
    db.set_heat(&id, 4.0);
    let p = pki();
    let (port, _pems) = serve_tls(memory, &p, "required").await;

    let heat = call_over_tls(port, &p.ca_pem, Some(&p.leaf(HEAT_CALLER)), &id)
        .await
        .expect("heat-caller is admitted");
    assert_eq!(heat, 3.0);
    assert_eq!(db.adjust_heats().len(), 1);

    let refused = call_over_tls(port, &p.ca_pem, Some(&p.leaf(GATEWAY_CALLER)), &id)
        .await
        .expect_err("gateway-caller is refused")
        .expect("the gate answered with a status");
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");

    let bare = call_over_tls(port, &p.ca_pem, None, &id).await;
    assert!(
        matches!(bare, Err(None)),
        "a required listener refuses a caller with no certificate at the transport: {bare:?}"
    );
    assert_eq!(
        db.adjust_heats().len(),
        1,
        "no refused call reached memory-db"
    );
}

/// `optional`: the transport admits a caller with no certificate, so the gate
/// is what refuses it, with PERMISSION_DENIED.
#[tokio::test]
async fn over_tls_optional_refuses_a_caller_with_no_certificate_at_the_gate() {
    let Rig { memory, db, .. } = rig().await;
    let id = db.seed(&[]);
    let p = pki();
    let (port, _pems) = serve_tls(memory, &p, "optional").await;

    let refused = call_over_tls(port, &p.ca_pem, None, &id)
        .await
        .expect_err("no name is refused")
        .expect("the gate answered with a status");
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(db.calls(), 0, "memory-db must not be called");
}
