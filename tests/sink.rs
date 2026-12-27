//! `WriteSinkService.ApplyQueuedWrite`: the sink half of the queued create
//! (queue QU7; plans/the-queue-module.md, "Behaviour (`memory`, the
//! producer)" and "The seal").
//!
//! Most cases drive the `apply_queued_write_as(caller, req)` seam over the
//! fake memory-db (D9 on) and the D51 `TagStub`. The decode-limit case
//! (#1256) and the TLS cases go through `service::routes` on a real listener,
//! because the limit lives in the codec, which a direct call skips.

mod support;

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use prost::Message;
use support::fake_queue::{producer, Producer};
use support::tls::{pki, serve_tls, Leaf, SERVED_NAME};
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity};
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::queue::v1::WriteTarget;
use yadgar_memory::pb::yadgar::queueapi::v1 as queueapi;
use yadgar_memory::pb::yadgar::queueapi::v1::write_sink_service_client::WriteSinkServiceClient;
use yadgar_memory::service::seal::{SealKeys, SEAL_REFUSED};
use yadgar_memory::service::{GATEWAY_CALLER, SINK_MAX_DECODING_MESSAGE_BYTES, WRITE_CALLER};
use yadgar_tag_contract::{Rpc, Times};

const W: Option<&str> = Some(WRITE_CALLER);

fn job_scope() -> common::Scope {
    common::Scope {
        user_id: "yadgar:user:0193-the-job-owner".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        request_id: "req-of-the-submit".into(),
        ..Default::default()
    }
}

/// A payload whose own Scope and key DIFFER from the job's, so a test sees
/// which ones the sink applies.
fn payload(content: &str, tags: &[&str]) -> Vec<u8> {
    api::CreateMemoryRequest {
        idempotency: Some(common::Idempotency {
            key: "the-payloads-own-key".into(),
        }),
        scope: Some(common::Scope {
            user_id: "yadgar:user:somebody-else".into(),
            ..Default::default()
        }),
        content: content.into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    }
    .encode_to_vec()
}

/// A job sealed under `keys`.
fn job(keys: &SealKeys, key: &str, payload: Vec<u8>) -> queueapi::ApplyQueuedWriteRequest {
    let scope = job_scope();
    let seal = keys.seal(&scope, key, &payload);
    queueapi::ApplyQueuedWriteRequest {
        idempotency: Some(common::Idempotency { key: key.into() }),
        scope: Some(scope),
        job_id: "yadgar:write-job:J1".into(),
        target: WriteTarget::MemoryCreate as i32,
        payload,
        seal,
    }
}

fn keys_of(p: &Producer) -> SealKeys {
    SealKeys::from_parts(p.key.clone(), None).unwrap()
}

async fn apply(
    p: &Producer,
    caller: Option<&str>,
    req: queueapi::ApplyQueuedWriteRequest,
) -> Result<queueapi::ApplyQueuedWriteResponse, tonic::Status> {
    p.memory
        .apply_queued_write_as(caller, Request::new(req))
        .await
        .map(tonic::Response::into_inner)
}

// ---------------------------------------------------------------------------
// The apply.

/// QU7: a valid sealed job from `write` runs the CreateMemory path with the
/// job's Scope and key in place of the payload's, and one memory row exists.
#[tokio::test]
async fn a_sealed_job_is_applied_with_the_jobs_scope_and_key() {
    let p = producer().await;
    let answer = apply(
        &p,
        W,
        job(&keys_of(&p), "k1", payload("the body", &["decision"])),
    )
    .await
    .expect("applied");
    assert_eq!(answer, queueapi::ApplyQueuedWriteResponse {});
    assert_eq!(p.db.rows(), 1);
    let sent = p.db.creates();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].scope, Some(job_scope()), "the job's Scope");
    assert_eq!(
        sent[0].idempotency.as_ref().unwrap().key,
        "k1",
        "the job's key"
    );
    assert_eq!(sent[0].memory.as_ref().unwrap().content, "the body");
    let resolves = p.stub.resolve_calls();
    assert_eq!(resolves.len(), 1, "{resolves:?}");
}

/// QU7 (D9, ADR-1852): the same job twice leaves one row and both answer OK.
#[tokio::test]
async fn the_same_job_twice_leaves_one_row_and_answers_ok_twice() {
    let p = producer().await;
    let req = job(&keys_of(&p), "k1", payload("the body", &["decision"]));
    apply(&p, W, req.clone()).await.expect("first");
    let mut retried = req;
    retried.job_id = "yadgar:write-job:J1-again".into();
    apply(&p, W, retried).await.expect("the replay");
    assert_eq!(p.db.rows(), 1);
    let keys: Vec<String> =
        p.db.creates()
            .iter()
            .map(|c| c.idempotency.as_ref().unwrap().key.clone())
            .collect();
    assert_eq!(
        keys,
        ["k1", "k1"],
        "both carry the job's key, never the job id"
    );
}

/// The sink path is the CreateMemory path, so it keeps D51: the job's tags
/// go to `ResolveTags` with key `memory:<job key>`, and memory-db receives
/// the ids tag answered, never the submitted names (ADR-1796). The D51
/// contract test itself (`tests/tag_contract.rs`) is unchanged and runs over
/// the same `create` body.
#[tokio::test]
async fn the_sink_resolves_tags_as_the_create_path_does() {
    let p = producer().await;
    apply(
        &p,
        W,
        job(&keys_of(&p), "k1", payload("body", &["a-fresh-tag"])),
    )
    .await
    .expect("applied");
    let resolves = p.stub.resolve_calls();
    assert_eq!(resolves.len(), 1, "{resolves:?}");
    let printed = format!("{resolves:?}");
    assert!(printed.contains("memory:k1"), "{printed}");
    assert!(printed.contains("a-fresh-tag"), "{printed}");
    let stored = p.db.creates()[0].memory.clone().unwrap().tags;
    assert_eq!(stored.len(), 1);
    assert_ne!(stored[0], "a-fresh-tag", "an id, never the name");
}

// ---------------------------------------------------------------------------
// The seal.

/// QU7 (ADR-1703 QQ13): a seal that does not verify is INVALID_ARGUMENT
/// `SEAL_INVALID:`, no tag or memory-db call, and the counter rises by one
/// for each.
#[test]
fn a_seal_that_does_not_verify_is_refused_counted_and_calls_nothing() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let p = producer().await;
            let keys = keys_of(&p);
            let mut byte = job(&keys, "k1", payload("the body", &[]));
            *byte.payload.last_mut().unwrap() ^= 1;
            let mut user = job(&keys, "k1", payload("the body", &[]));
            user.scope.as_mut().unwrap().user_id = "yadgar:user:the-forger".into();
            let foreign =
                SealKeys::from_parts((1, support::fake_queue::minted_key()), None).unwrap();
            let other = job(&foreign, "k1", payload("the body", &[]));
            let mut key = job(&keys, "k1", payload("the body", &[]));
            key.idempotency = Some(common::Idempotency { key: "k2".into() });
            let mut empty = job(&keys, "k1", payload("the body", &[]));
            empty.seal.clear();
            let mut unknown_id = job(&keys, "k1", payload("the body", &[]));
            unknown_id.seal[0] = 9;
            for (what, req) in [
                ("one payload byte", byte),
                ("Scope.user_id", user),
                ("another key", other),
                ("the key", key),
                ("no seal", empty),
                ("an unknown key id", unknown_id),
            ] {
                let refused = apply(&p, W, req).await.expect_err(what);
                assert_eq!(refused.code(), Code::InvalidArgument, "{what}: {refused:?}");
                assert!(
                    refused.message().starts_with("SEAL_INVALID:"),
                    "{what}: {refused:?}"
                );
            }
            assert_eq!(p.db.calls(), 0);
            assert!(p.stub.calls().is_empty());
        })
    });
    let counted: Vec<DebugValue> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(k, ..)| k.kind() == MetricKind::Counter && k.key().name() == SEAL_REFUSED)
        .map(|(.., v)| v)
        .collect();
    assert_eq!(counted, vec![DebugValue::Counter(6)]);
    assert_eq!(SEAL_REFUSED, "yadgar_memory_seal_refused_total");
}

/// QU7: a sealed payload that does not decode is INVALID_ARGUMENT and calls
/// nothing. Sealed, so the decode is what refuses it, not the seal.
#[tokio::test]
async fn a_sealed_payload_that_does_not_decode_is_refused_with_no_upstream_call() {
    let p = producer().await;
    let refused = apply(&p, W, job(&keys_of(&p), "k1", vec![0xff, 0xff, 0xff]))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    assert!(
        !refused.message().starts_with("SEAL_INVALID"),
        "{refused:?}"
    );
    assert_eq!(p.db.calls(), 0);
    assert!(p.stub.calls().is_empty());
}

/// #1289 (optional part): a job whose `target` is not `MEMORY_CREATE` is
/// INVALID_ARGUMENT before the seal verify, and calls nothing. The seal does
/// not cover `target`, so with one Secret reused for memory and wiki a
/// misrouted job would verify. A wrong target with a BAD seal is the target's
/// refusal and the seal counter stays at zero: the check is before the verify.
#[test]
fn a_job_for_another_target_is_refused_before_the_seal_verify() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let p = producer().await;
            let keys = keys_of(&p);
            for target in [WriteTarget::WikiCreate, WriteTarget::Unspecified] {
                let mut sealed = job(&keys, "k1", payload("the body", &[]));
                sealed.target = target as i32;
                let mut forged = sealed.clone();
                *forged.seal.last_mut().unwrap() ^= 1;
                for (what, req) in [("a valid seal", sealed), ("a bad seal", forged)] {
                    let refused = apply(&p, W, req).await.expect_err(what);
                    assert_eq!(
                        refused.code(),
                        Code::InvalidArgument,
                        "{target:?}, {what}: {refused:?}"
                    );
                    assert!(
                        refused.message().contains("MEMORY_CREATE"),
                        "{target:?}, {what}: {refused:?}"
                    );
                }
            }
            assert_eq!(p.db.calls(), 0);
            assert!(p.stub.calls().is_empty());
        })
    });
    let counted: Vec<DebugValue> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(k, ..)| k.kind() == MetricKind::Counter && k.key().name() == SEAL_REFUSED)
        .map(|(.., v)| v)
        .collect();
    assert!(counted.is_empty(), "the seal was verified: {counted:?}");
}

/// QU7: while tag answers UNAVAILABLE, the apply is UNAVAILABLE and
/// memory-db is not called (tag fails closed).
#[tokio::test]
async fn tag_unavailable_is_unavailable_with_no_memory_db_call() {
    let p = producer().await;
    p.stub.fail(
        Rpc::ResolveTags,
        Code::Unavailable,
        "tag is down",
        Times::Always,
    );
    let refused = apply(&p, W, job(&keys_of(&p), "k1", payload("body", &["x"])))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
    assert_eq!(p.db.calls(), 0);
}

/// With no sealing key mounted (ADR-1851 step 1) nothing is applied: the
/// drain retries UNAVAILABLE.
#[tokio::test]
async fn with_no_sealing_key_the_apply_is_unavailable() {
    let db = support::fake_db::FakeDb::default();
    let stub = yadgar_tag_contract::Stub::start().await.unwrap();
    let memory = support::fake_db::memory_over(&db, &stub.endpoint()).await;
    let keys = SealKeys::from_parts((1, support::fake_queue::minted_key()), None).unwrap();
    let refused = memory
        .apply_queued_write_as(W, Request::new(job(&keys, "k1", payload("b", &[]))))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
    assert_eq!(db.calls(), 0);
}

// ---------------------------------------------------------------------------
// The caller gate.

/// QU7: ApplyQueuedWrite from the gateway's certificate, or with no name, is
/// PERMISSION_DENIED with no upstream call.
#[tokio::test]
async fn apply_admits_write_only() {
    let p = producer().await;
    for caller in [Some(GATEWAY_CALLER), None, Some("memory-caller")] {
        let refused = apply(&p, caller, job(&keys_of(&p), "k1", payload("b", &[])))
            .await
            .expect_err("refused");
        assert_eq!(
            refused.code(),
            Code::PermissionDenied,
            "{caller:?}: {refused:?}"
        );
    }
    assert_eq!(p.db.calls(), 0);
    assert!(p.stub.calls().is_empty());
}

// ---------------------------------------------------------------------------
// Over the wire: the routes the pod serves.

async fn sink_client(
    port: u16,
    ca: &str,
    leaf: &Leaf,
) -> WriteSinkServiceClient<tonic::transport::Channel> {
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(ca))
        .identity(Identity::from_pem(&leaf.cert_pem, &leaf.key_pem))
        .domain_name(SERVED_NAME);
    let channel = Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .expect("a TLS connection");
    WriteSinkServiceClient::new(channel)
}

/// #1256: a job whose payload is at queue-db's bound, 4,194,304 bytes, is
/// decoded and applied through the routes the pod serves, from `write`'s
/// leaf. At tonic's default limit it would answer OUT_OF_RANGE.
#[tokio::test]
async fn a_job_at_the_payload_bound_is_decoded_and_applied() {
    let p = producer().await;
    let keys = keys_of(&p);
    let mut body = payload("", &[]);
    let pad = 4_194_304 - body.len() - 4;
    body = payload(&"a".repeat(pad), &[]);
    let pad = pad - (body.len() - 4_194_304);
    let body = payload(&"a".repeat(pad), &[]);
    assert_eq!(body.len(), 4_194_304, "the payload is at the bound");
    let req = job(&keys, "k1", body);
    assert!(req.encoded_len() > 4 * 1024 * 1024, "above tonic's default");
    assert!(req.encoded_len() <= SINK_MAX_DECODING_MESSAGE_BYTES);

    let pk = pki();
    let (port, _pems) = serve_tls(p.memory.clone(), &pk, "required").await;
    let mut client = sink_client(port, &pk.ca_pem, &pk.leaf(WRITE_CALLER)).await;
    client
        .apply_queued_write(req)
        .await
        .expect("a job at the payload bound applies");
    assert_eq!(p.db.rows(), 1);
}

/// Over TLS, the gateway's verified leaf is refused at the gate.
#[tokio::test]
async fn over_tls_the_gateway_leaf_is_refused() {
    let p = producer().await;
    let pk = pki();
    let (port, _pems) = serve_tls(p.memory.clone(), &pk, "required").await;
    let mut client = sink_client(port, &pk.ca_pem, &pk.leaf(GATEWAY_CALLER)).await;
    let refused = client
        .apply_queued_write(job(&keys_of(&p), "k1", payload("b", &[])))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::PermissionDenied, "{refused:?}");
    assert_eq!(p.db.calls(), 0);
}
