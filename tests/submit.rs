//! `SubmitMemory`: the producer half of the queued create (queue QU7;
//! plans/the-queue-module.md, "Behaviour (`memory`, the producer)").
//!
//! The REAL handler runs over a fake `queue`, a fake memory-db that keeps D9
//! and the D51 `TagStub`, all on loopback. The caller gate is driven through
//! the `submit_memory_as(caller, req)` seam with the name a handshake would
//! have produced, as the heat gate tests drive theirs.

mod support;

use prost::Message;
use support::fake_queue::{producer, Producer};
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::queue::v1::WriteTarget;
use yadgar_memory::pb::yadgar::queueapi::v1 as queueapi;
use yadgar_memory::service::{fingerprint, GATEWAY_CALLER, WRITE_CALLER};
use yadgar_secret_scan::fixtures;

const GW: Option<&str> = Some(GATEWAY_CALLER);

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        team_ids: vec!["yadgar:team:t1".into()],
        instance_id: "inst-1".into(),
        request_id: "req-submit".into(),
        ..Default::default()
    })
}

fn request(key: &str, content: &str, tags: &[&str]) -> api::SubmitMemoryRequest {
    api::SubmitMemoryRequest {
        idempotency: Some(common::Idempotency { key: key.into() }),
        scope: scope(),
        content: content.into(),
        tags: tags.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    }
}

async fn submit(
    memory: &yadgar_memory::service::Memory,
    caller: Option<&str>,
    req: api::SubmitMemoryRequest,
) -> Result<api::SubmitMemoryResponse, tonic::Status> {
    memory
        .submit_memory_as(caller, Request::new(req))
        .await
        .map(tonic::Response::into_inner)
}

/// The `ApplyQueuedWriteRequest` `write` would send for an enqueued job.
fn as_job(e: &queueapi::EnqueueWriteRequest, job_id: &str) -> queueapi::ApplyQueuedWriteRequest {
    queueapi::ApplyQueuedWriteRequest {
        idempotency: e.idempotency.clone(),
        scope: e.scope.clone(),
        job_id: job_id.into(),
        target: e.target,
        payload: e.payload.clone(),
        seal: e.seal.clone(),
    }
}

// ---------------------------------------------------------------------------
// The job.

/// QU7: a valid request with key k1 enqueues target MEMORY_CREATE with the
/// attested Scope, key k1, a 32-byte fingerprint, the summary, a payload that
/// decodes to the request and a seal; the answer is {k1, J}.
#[tokio::test]
async fn a_valid_request_enqueues_one_sealed_job_and_answers_its_id() {
    let Producer { memory, queue, .. } = producer().await;
    let req = request("k1", "the body", &["decision"]);

    let answer = submit(&memory, GW, req.clone()).await.expect("queued");

    let sent = queue.enqueued();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let job = &sent[0];
    assert_eq!(job.target, WriteTarget::MemoryCreate as i32);
    assert_eq!(job.scope, scope(), "the attested Scope, unchanged");
    assert_eq!(job.idempotency.as_ref().unwrap().key, "k1");
    assert_eq!(job.request_fingerprint.len(), 32);
    assert_eq!(job.request_fingerprint, fingerprint(&req).to_vec());
    assert_eq!(job.summary, "create_memory: the body");
    let decoded = api::SubmitMemoryRequest::decode(job.payload.as_slice()).expect("it decodes");
    assert_eq!(decoded, req, "the payload is the request");
    assert_eq!(job.seal.len(), 33, "a key id and an HMAC-SHA256");
    assert_eq!(answer.idempotency_key, "k1");
    assert_eq!(answer.job_id, "yadgar:write-job:1");
}

/// Two equal requests have one fingerprint, and a different one differs; a
/// reordered tag list is a different payload.
#[test]
fn the_fingerprint_is_equal_for_equal_requests_and_differs_otherwise() {
    let a = request("k1", "the body", &["a", "b"]);
    assert_eq!(fingerprint(&a), fingerprint(&a.clone()));
    let mut keyless = a.clone();
    keyless.idempotency = None;
    keyless.scope = None;
    assert_eq!(
        fingerprint(&a),
        fingerprint(&keyless),
        "scope and key are not payload"
    );
    assert_ne!(
        fingerprint(&a),
        fingerprint(&request("k1", "the body", &["b", "a"]))
    );
    let mut empty = a.clone();
    empty.source_path = Some(String::new());
    assert_ne!(
        fingerprint(&a),
        fingerprint(&empty),
        "absent differs from empty"
    );
}

/// The summary keeps 120 CHARACTERS of content, never a cut code point.
#[tokio::test]
async fn the_summary_keeps_the_first_120_characters() {
    let Producer { memory, queue, .. } = producer().await;
    let content: String = "ä".repeat(200);
    submit(&memory, GW, request("k1", &content, &[]))
        .await
        .expect("queued");
    let summary = &queue.enqueued()[0].summary;
    assert_eq!(summary, &format!("create_memory: {}", "ä".repeat(120)));
}

// ---------------------------------------------------------------------------
// The refusals on the call.

/// QU7 (ADR-1702 QQ6): content the crate flags is INVALID_ARGUMENT with the
/// crate's token, and nothing is enqueued.
#[tokio::test]
async fn flagged_content_is_refused_and_never_enqueued() {
    let Producer {
        memory, queue, db, ..
    } = producer().await;
    let refused = submit(&memory, GW, request("k1", &fixtures::flagged(), &[]))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    assert!(
        refused.message().starts_with("SECRET_DETECTED:"),
        "{refused:?}"
    );
    assert!(queue.enqueued().is_empty());
    assert_eq!(db.calls(), 0);
}

/// The other scanned fields (MO11 (a), and #1182's decision for QU7):
/// anchor_reason, a tag, source_path and provenance_agent.
#[tokio::test]
async fn every_scanned_field_is_refused_when_flagged() {
    let Producer { memory, queue, .. } = producer().await;
    let s = fixtures::flagged();
    let mut reason = request("k1", "body", &[]);
    reason.anchor_reason = Some(s.clone());
    let tag = request("k2", "body", &["ok", &s]);
    let mut path = request("k3", "body", &[]);
    path.source_path = Some(s.clone());
    let mut agent = request("k4", "body", &[]);
    agent.provenance_agent = Some(s.clone());
    for (field, req) in [
        ("anchor_reason", reason),
        ("tags[1]", tag),
        ("source_path", path),
        ("provenance_agent", agent),
    ] {
        let refused = submit(&memory, GW, req).await.expect_err(field);
        assert_eq!(
            refused.code(),
            Code::InvalidArgument,
            "{field}: {refused:?}"
        );
        assert!(
            refused
                .message()
                .starts_with(&format!("SECRET_DETECTED: field {field} ")),
            "{field}: {refused:?}"
        );
    }
    assert!(queue.enqueued().is_empty());
}

/// QU7: a request CreateMemory would refuse before any upstream call is
/// INVALID_ARGUMENT and is never enqueued.
#[tokio::test]
async fn a_request_refused_before_any_upstream_call_is_never_enqueued() {
    let Producer { memory, queue, .. } = producer().await;
    let empty = request("k1", "", &[]);
    let mut outside = request("k2", "body", &[]);
    outside.visibility = common::Visibility::Team as i32;
    outside.team_id = "yadgar:team:not-mine".into();
    let mut keyless = request("", "body", &[]);
    keyless.idempotency = None;
    let mut no_team = request("k3", "body", &[]);
    no_team.visibility = common::Visibility::Team as i32;
    let mut stray = request("k4", "body", &[]);
    stray.team_id = "yadgar:team:t1".into();
    for (what, req) in [
        ("empty content", empty),
        ("a team outside the scope", outside),
        ("no key", keyless),
        ("TEAM with no team", no_team),
        ("a team without TEAM", stray),
    ] {
        let refused = submit(&memory, GW, req).await.expect_err(what);
        assert_eq!(refused.code(), Code::InvalidArgument, "{what}: {refused:?}");
    }
    assert!(queue.enqueued().is_empty());
}

/// QU7: SubmitMemory makes no tag and no memory-db call.
#[tokio::test]
async fn a_submit_calls_neither_tag_nor_memory_db() {
    let Producer {
        memory, db, stub, ..
    } = producer().await;
    submit(&memory, GW, request("k1", "body", &["decision", "x"]))
        .await
        .expect("queued");
    assert_eq!(db.calls(), 0);
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
}

// ---------------------------------------------------------------------------
// queue's answer.

/// QU7: RESOURCE_EXHAUSTED and INVALID_ARGUMENT pass through, code and
/// message; UNAVAILABLE, any other failure and a cut-off are UNAVAILABLE.
#[tokio::test]
async fn queue_refusals_pass_through_and_every_other_failure_is_unavailable() {
    for (code, expected) in [
        (Code::ResourceExhausted, Code::ResourceExhausted),
        (Code::InvalidArgument, Code::InvalidArgument),
        (Code::Unavailable, Code::Unavailable),
        (Code::Internal, Code::Unavailable),
        (Code::PermissionDenied, Code::Unavailable),
    ] {
        let Producer { memory, queue, .. } = producer().await;
        queue.fail(code, "queue says no");
        let refused = submit(&memory, GW, request("k1", "body", &[]))
            .await
            .expect_err("refused");
        assert_eq!(refused.code(), expected, "{code:?}: {refused:?}");
        if code == expected && code != Code::Unavailable {
            assert_eq!(refused.message(), "queue says no");
        }
    }
}

#[tokio::test]
async fn a_queue_that_never_answers_is_unavailable_at_the_callers_deadline() {
    let Producer { memory, queue, .. } = producer().await;
    queue.hold();
    let mut req = Request::new(request("k1", "body", &[]));
    req.set_timeout(std::time::Duration::from_millis(300));
    let refused = memory.submit_memory_as(GW, req).await.expect_err("cut off");
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
}

// ---------------------------------------------------------------------------
// The key, pending and applied (D9).

/// QU7: with k1 and payload A pending, k1 with A's tags reordered is
/// INVALID_ARGUMENT (queue-db); once A is applied, the second is accepted,
/// and its apply is INVALID_ARGUMENT (memory-db's D9 check), which `write`
/// settles REFUSED.
#[tokio::test]
async fn a_reordered_payload_under_a_used_key_is_refused_pending_and_after_apply() {
    // The stub stays bound: dropping it stops the tag server the apply needs.
    let Producer {
        memory,
        queue,
        db,
        stub: _stub,
        ..
    } = producer().await;
    let a = request("k1", "body", &["a", "b"]);
    let b = request("k1", "body", &["b", "a"]);
    submit(&memory, GW, a).await.expect("A is queued");
    let pending = submit(&memory, GW, b.clone())
        .await
        .expect_err("refused while A is pending");
    assert_eq!(pending.code(), Code::InvalidArgument, "{pending:?}");

    let first = queue.enqueued()[0].clone();
    memory
        .apply_queued_write_as(Some(WRITE_CALLER), Request::new(as_job(&first, "J1")))
        .await
        .expect("A applies");
    queue.finish("k1");

    let accepted = submit(&memory, GW, b)
        .await
        .expect("accepted after A ended");
    let second = queue
        .enqueued()
        .into_iter()
        .rfind(|e| e.request_fingerprint != first.request_fingerprint)
        .expect("the second job");
    let refused = memory
        .apply_queued_write_as(
            Some(WRITE_CALLER),
            Request::new(as_job(&second, &accepted.job_id)),
        )
        .await
        .expect_err("memory-db refuses the differing payload");
    assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    assert_eq!(db.rows(), 1);
}

// ---------------------------------------------------------------------------
// The caller gate.

/// QU7: SubmitMemory from `write`'s certificate, or with no name, is
/// PERMISSION_DENIED, and nothing is enqueued.
#[tokio::test]
async fn submit_admits_the_gateway_only() {
    let Producer { memory, queue, .. } = producer().await;
    for caller in [Some(WRITE_CALLER), None, Some("heat-caller")] {
        let refused = submit(&memory, caller, request("k1", "body", &[]))
            .await
            .expect_err("refused");
        assert_eq!(
            refused.code(),
            Code::PermissionDenied,
            "{caller:?}: {refused:?}"
        );
    }
    assert!(queue.enqueued().is_empty());
}

/// With no sealing key mounted (ADR-1851 step 1), nothing is queued unsealed.
#[tokio::test]
async fn with_no_sealing_key_submit_is_unavailable() {
    use support::fake_db::{channel, memory_over, FakeDb, CEILING};
    let db = FakeDb::default();
    let stub = yadgar_tag_contract::Stub::start().await.unwrap();
    let queue = support::fake_queue::FakeQueue::default();
    let addr = support::fake_queue::serve(queue.clone()).await;
    let memory = memory_over(&db, &stub.endpoint())
        .await
        .with_queue(channel(addr.port()).await, CEILING);
    let refused = submit(&memory, GW, request("k1", "body", &[]))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
    assert!(queue.enqueued().is_empty());
}

// ---------------------------------------------------------------------------
// The twin messages.

/// QU7: SubmitMemoryRequest and CreateMemoryRequest carry the same fields at
/// the same numbers: each, with every field set, re-encodes to the same
/// bytes through the other.
#[test]
fn submit_and_create_requests_round_trip_byte_for_byte() {
    let submit = api::SubmitMemoryRequest {
        idempotency: Some(common::Idempotency { key: "k1".into() }),
        scope: scope(),
        content: "c".into(),
        tags: vec!["t".into()],
        source_path: Some("p".into()),
        provenance_agent: Some("a".into()),
        is_anchor: true,
        valid_until: Some(prost_types::Timestamp {
            seconds: 9,
            nanos: 1,
        }),
        visibility: common::Visibility::Team as i32,
        team_id: "yadgar:team:t1".into(),
        anchor_reason: Some("r".into()),
    };
    let bytes = submit.encode_to_vec();
    let create = api::CreateMemoryRequest::decode(bytes.as_slice()).unwrap();
    assert_eq!(create.encode_to_vec(), bytes);
    let back = api::SubmitMemoryRequest::decode(create.encode_to_vec().as_slice()).unwrap();
    assert_eq!(back.encode_to_vec(), bytes);
    assert_eq!(back, submit);
}

/// With sealing keys but no queue hop (`queue.host` unset, ADR-1851 step 1),
/// SubmitMemory answers UNAVAILABLE after its checks.
#[tokio::test]
async fn with_no_queue_hop_submit_is_unavailable() {
    use support::fake_db::{memory_over, FakeDb};
    use yadgar_memory::service::seal::SealKeys;
    let db = FakeDb::default();
    let stub = yadgar_tag_contract::Stub::start().await.unwrap();
    let keys = SealKeys::from_parts((1, support::fake_queue::minted_key()), None).unwrap();
    let memory = memory_over(&db, &stub.endpoint())
        .await
        .with_seal_keys(keys);
    let refused = submit(&memory, GW, request("k1", "body", &[]))
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
    assert_eq!(db.calls(), 0);
}
