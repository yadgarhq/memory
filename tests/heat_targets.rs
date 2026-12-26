//! `MemoryService.ListHeatTargets`: memory relays heat's enumeration to
//! memory-db, behind the same `heat-caller` gate as `AdjustHeat`
//! (plans/the-memory-module.md M27; MO15 (a), MO19; ADR-1834, ADR-1842;
//! proto v10.3.0 and later).
//!
//! The REAL handler runs over the fake `memory-db` and the D51 `TagStub`, both
//! on loopback. The gate is driven through the `list_heat_targets_as(caller,
//! req)` seam for each caller name, once through the trait method with no
//! peer certificate, and over a real TLS listener, so the admitted name also
//! reaches the gate from a verified handshake.

mod support;

use std::time::{Duration, Instant};

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use support::fake_db::{channel, port_of, rig, secret_scan, FakeDb, Rig, CEILING};
use support::tls::{pki, serve_tls, Leaf, SERVED_NAME};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memory::v1 as db;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_client::MemoryServiceClient;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::service::{Memory, CALLER_REFUSED, HEAT_CALLER, NO_CALLER};

/// The gateway's leaf name (ADR-0972): the caller the plan names as refused.
const GATEWAY_CALLER: &str = "gateway-caller";

/// heat's telemetry scope: it names no user, and it gives no reach (MO16).
fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        request_id: "req-heat-targets".into(),
        instance_id: "yadgar:instance:0193-heat".into(),
        ..Default::default()
    })
}

fn list(page_size: i32, page_token: &str) -> Request<api::ListHeatTargetsRequest> {
    Request::new(api::ListHeatTargetsRequest {
        scope: scope(),
        page_size,
        page_token: page_token.into(),
    })
}

/// A target as memory-db returns it: the id, and a `Scope` with the row's
/// owner and project only.
fn target(id: &str, user: &str, project: &str) -> db::HeatTarget {
    db::HeatTarget {
        id: id.into(),
        scope: Some(common::Scope {
            user_id: user.into(),
            project_id: project.into(),
            ..Default::default()
        }),
    }
}

/// A page of two owners: one row in a project, one row with no project.
fn page() -> db::ListHeatTargetsResponse {
    db::ListHeatTargetsResponse {
        targets: vec![
            target(
                "yadgar:memory:0193-a",
                "yadgar:user:0193-u1",
                "yadgar:project:0193-acme",
            ),
            target("yadgar:memory:0193-b", "yadgar:user:0193-u2", ""),
        ],
        next_page_token: "token-after-b".into(),
    }
}

// ---------------------------------------------------------------------------
// The admitted caller: the request and the page pass through unchanged.

/// M27: `heat-caller` is admitted. memory sends memory-db the request as
/// given (scope, page size and token; no bound or default of its own) and
/// returns memory-db's page unchanged, `HeatTarget.scope` included. One
/// memory-db call; `TagStub` receives no call.
#[tokio::test]
async fn heat_caller_is_relayed_and_the_page_passes_through_unchanged() {
    let Rig { memory, db, stub } = rig().await;
    db.heat_targets_answer(page());

    let answer = memory
        .list_heat_targets_as(Some(HEAT_CALLER), list(7, "token-before-a"))
        .await
        .expect("heat-caller is admitted")
        .into_inner();

    let want = page();
    assert_eq!(answer.next_page_token, want.next_page_token);
    assert_eq!(answer.targets.len(), want.targets.len(), "{answer:?}");
    for (got, want) in answer.targets.iter().zip(&want.targets) {
        assert_eq!(got.id, want.id);
        assert_eq!(got.scope, want.scope, "the scope passes through unchanged");
    }

    let sent = db.heat_target_lists();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].scope, scope());
    assert_eq!(sent[0].page_size, 7);
    assert_eq!(sent[0].page_token, "token-before-a");
    assert_eq!(db.calls(), 1, "one memory-db call: {:?}", db.seen());
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
}

/// The page bounds are memory-db's (M26): memory sends 0 and 5,000 as given,
/// and an empty last page passes through with its empty token.
#[tokio::test]
async fn the_page_bounds_are_memory_dbs_and_an_empty_page_passes_through() {
    let Rig { memory, db, .. } = rig().await;
    for size in [0, 5000] {
        let answer = memory
            .list_heat_targets_as(Some(HEAT_CALLER), list(size, ""))
            .await
            .expect("admitted")
            .into_inner();
        assert!(answer.targets.is_empty(), "{answer:?}");
        assert!(answer.next_page_token.is_empty(), "{answer:?}");
    }
    let sizes: Vec<i32> = db.heat_target_lists().iter().map(|r| r.page_size).collect();
    assert_eq!(sizes, vec![0, 5000]);
}

// ---------------------------------------------------------------------------
// The gate: heat-caller only, M15's constant (ADR-1834).

/// M27: any other name, the gateway's included, answers PERMISSION_DENIED
/// and memory-db is not called. Names that merely resemble the constant are
/// refused too: the comparison is exact. memory's own leaf name is refused:
/// memory-db admits it, memory does not.
#[tokio::test]
async fn every_other_name_is_permission_denied_with_no_upstream_call() {
    let Rig { memory, db, stub } = rig().await;
    db.heat_targets_answer(page());
    for name in [
        GATEWAY_CALLER,
        "",
        "Heat-Caller",
        "heat-caller ",
        "heat-caller-2",
        "memory-caller",
    ] {
        let refused = memory
            .list_heat_targets_as(Some(name), list(500, ""))
            .await
            .expect_err("only heat-caller is admitted");
        assert_eq!(
            refused.code(),
            Code::PermissionDenied,
            "{name:?}: {refused:?}"
        );
        assert!(
            refused.message().contains("ListHeatTargets"),
            "the refusal names the verb: {refused:?}"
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

/// No name at all (client authentication off, or no client certificate) is
/// refused: fail closed.
#[tokio::test]
async fn no_caller_is_permission_denied_with_no_upstream_call() {
    let Rig { memory, db, .. } = rig().await;

    let refused = memory
        .list_heat_targets_as(None, list(500, ""))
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

    let refused = memory
        .list_heat_targets(list(500, ""))
        .await
        .expect_err("no peer certificate is no caller");

    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(db.calls(), 0);
}

/// The gate comes before every other answer: a refused caller with a
/// negative page size gets PERMISSION_DENIED, not INVALID_ARGUMENT.
#[tokio::test]
async fn the_gate_runs_before_anything_else() {
    let Rig { memory, db, .. } = rig().await;
    for caller in [Some(GATEWAY_CALLER), None] {
        let refused = memory
            .list_heat_targets_as(caller, list(-1, "not-a-token"))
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

/// A refusal on this verb counts once on the gate's counter, labelled with
/// the presented name or `none`, as an `AdjustHeat` refusal does; an
/// admitted call counts nothing. The recorder is thread-local, so the
/// runtime is current-thread.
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
            let Rig { memory, .. } = rig().await;
            for caller in [Some(GATEWAY_CALLER), None, Some(HEAT_CALLER)] {
                let _ = memory.list_heat_targets_as(caller, list(500, "")).await;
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
}

// ---------------------------------------------------------------------------
// memory-db's answers, unchanged.

/// M27: memory-db's refusals pass through unchanged, code and message.
/// memory adds no check of its own: `page_size` -1 and an unreadable token
/// reach memory-db, which refuses them. memory-db refusing memory's own leaf
/// (a misissued certificate) and an UNAVAILABLE answer pass through too.
#[tokio::test]
async fn every_memory_db_refusal_passes_through_unchanged() {
    let Rig { memory, db, .. } = rig().await;
    let cases = [
        (
            Code::InvalidArgument,
            "page_size is -1; it is 0 (the default) or more",
            -1,
            "",
        ),
        (
            Code::InvalidArgument,
            "the page_token was not issued by memory-db",
            500,
            "forged",
        ),
        (
            Code::PermissionDenied,
            "ListHeatTargets admits memory only",
            500,
            "",
        ),
        (Code::Unavailable, "the store is not reachable", 500, ""),
    ];
    for (code, message, size, token) in cases {
        db.clear_faults();
        db.fail("ListHeatTargets", code, message);
        let refused = memory
            .list_heat_targets_as(Some(HEAT_CALLER), list(size, token))
            .await
            .expect_err("memory-db refused");
        assert_eq!(refused.code(), code, "{refused:?}");
        assert_eq!(refused.message(), message, "{refused:?}");
    }
    assert_eq!(
        db.heat_target_lists().len(),
        cases.len(),
        "each reached memory-db"
    );
}

// ---------------------------------------------------------------------------
// The deadline (ADR-1019).

/// The caller's deadline cuts a silent memory-db: DEADLINE_EXCEEDED, within
/// the caller's budget, and the call reached memory-db with that budget.
#[tokio::test]
async fn the_callers_deadline_is_propagated_and_its_cut_is_deadline_exceeded() {
    let Rig { memory, db, .. } = rig().await;
    db.hold_heat_targets();
    let mut request = list(500, "");
    request.set_timeout(Duration::from_secs(1));

    let started = Instant::now();
    let refused = memory
        .list_heat_targets_as(Some(HEAT_CALLER), request)
        .await
        .expect_err("the caller's deadline cuts the call");

    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(db.heat_target_lists().len(), 1);
    let sent = db
        .timeout_of("ListHeatTargets")
        .expect("a grpc-timeout was sent");
    assert!(sent <= Duration::from_secs(1), "{sent:?}");
}

/// With no caller deadline, the memory-db ceiling bounds the call, and memory
/// sends memory-db a deadline no longer than that ceiling.
#[tokio::test]
async fn with_no_caller_deadline_the_ceiling_is_sent() {
    let Rig { memory, db, .. } = rig().await;

    memory
        .list_heat_targets_as(Some(HEAT_CALLER), list(500, ""))
        .await
        .expect("admitted");

    let sent = db
        .timeout_of("ListHeatTargets")
        .expect("a grpc-timeout was sent");
    assert!(sent <= CEILING, "{sent:?}");
}

/// The memory-db ceiling cuts a silent memory-db with no caller deadline:
/// DEADLINE_EXCEEDED naming the chart key.
#[tokio::test]
async fn a_ceiling_cut_is_deadline_exceeded_naming_the_chart_key() {
    let db = FakeDb::default();
    db.hold_heat_targets();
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
        .list_heat_targets_as(Some(HEAT_CALLER), list(500, ""))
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

/// Call `ListHeatTargets` over TLS, presenting `leaf` when given. `Err(None)`
/// is a transport refusal (no gRPC status came back).
async fn call_over_tls(
    port: u16,
    ca_pem: &str,
    leaf: Option<&Leaf>,
) -> Result<api::ListHeatTargetsResponse, Option<tonic::Status>> {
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
        client.list_heat_targets(list(500, "")),
    )
    .await
    .map_err(|_| None)?;
    match answer {
        Ok(r) => Ok(r.into_inner()),
        // A status the server never sent (a torn handshake) is a transport
        // refusal, not the gate's answer.
        Err(s) if s.code() == Code::Unknown || s.code() == Code::Unavailable => Err(None),
        Err(s) => Err(Some(s)),
    }
}

/// `required`: a `heat-caller` leaf is admitted through the trait method and
/// memory-db's page comes back; a `gateway-caller` leaf from the same
/// authority is PERMISSION_DENIED and memory-db is not called again.
#[tokio::test]
async fn over_tls_required_admits_heat_caller_and_refuses_the_gateway() {
    let Rig { memory, db, .. } = rig().await;
    db.heat_targets_answer(page());
    let p = pki();
    let (port, _pems) = serve_tls(memory, &p, "required").await;

    let answer = call_over_tls(port, &p.ca_pem, Some(&p.leaf(HEAT_CALLER)))
        .await
        .expect("heat-caller is admitted");
    assert_eq!(answer.targets.len(), 2, "{answer:?}");
    assert_eq!(answer.next_page_token, "token-after-b");
    assert_eq!(db.heat_target_lists().len(), 1);

    let refused = call_over_tls(port, &p.ca_pem, Some(&p.leaf(GATEWAY_CALLER)))
        .await
        .expect_err("gateway-caller is refused")
        .expect("the gate answered with a status");
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(
        db.heat_target_lists().len(),
        1,
        "no refused call reached memory-db"
    );
}

/// `optional`: the transport admits a caller with no certificate, so the gate
/// is what refuses it, with PERMISSION_DENIED.
#[tokio::test]
async fn over_tls_optional_refuses_a_caller_with_no_certificate_at_the_gate() {
    let Rig { memory, db, .. } = rig().await;
    let p = pki();
    let (port, _pems) = serve_tls(memory, &p, "optional").await;

    let refused = call_over_tls(port, &p.ca_pem, None)
        .await
        .expect_err("no name is refused")
        .expect("the gate answered with a status");
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(db.calls(), 0, "memory-db must not be called");
}
