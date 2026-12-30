//! The write path: `CreateMemory`, `EditMemory` and `RemoveMemory`
//! (plans/the-memory-module.md, M5).
//!
//! The REAL handlers run over a stateful fake `memory-db` and the D51
//! `TagStub` (`yadgar-tag-contract`), both on loopback, so the codec, the
//! trailers and the `Status` round trip are exercised. Each test names the M5
//! criterion it holds. Every write carries key `k1` unless it says otherwise.

mod support;

use std::time::{Duration, Instant};

use support::fake_db::{
    channel, memory_over, port_of, rig, secret_scan, serve, FakeDb, Rig, CEILING,
};
use support::fake_tag::{row, FakeTag};
use tonic::{Code, Request, Response, Status};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::pb::yadgar::tag::v1::TagStatus;
use yadgar_memory::pb::yadgar::tagapi::v1 as tagapi;
use yadgar_memory::pb::yadgar::tagapi::v1::tag_service_server::{TagService, TagServiceServer};
use yadgar_memory::service::Memory;
use yadgar_tag_contract::{seed, Rpc, Times};

fn key(k: &str) -> Option<common::Idempotency> {
    Some(common::Idempotency { key: k.to_string() })
}

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        team_ids: vec!["t1".into()],
        request_id: "req-7".into(),
        ..Default::default()
    })
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn create(tags: &[&str], k: &str) -> Request<api::CreateMemoryRequest> {
    Request::new(api::CreateMemoryRequest {
        idempotency: key(k),
        scope: scope(),
        content: "the body".into(),
        tags: strings(tags),
        ..Default::default()
    })
}

fn edit(id: &str, mask: &[&str], k: &str) -> api::EditMemoryRequest {
    api::EditMemoryRequest {
        idempotency: key(k),
        scope: scope(),
        id: id.into(),
        expect_version: 1,
        content: "new body".into(),
        update_mask: Some(prost_types::FieldMask {
            paths: strings(mask),
        }),
        ..Default::default()
    }
}

fn remove(id: &str, k: &str) -> Request<api::RemoveMemoryRequest> {
    Request::new(api::RemoveMemoryRequest {
        idempotency: key(k),
        scope: scope(),
        id: id.into(),
        expect_version: 1,
    })
}

fn decision() -> String {
    seed::id_of("decision")
        .expect("decision is in the reserved seed")
        .to_string()
}

// ---------------------------------------------------------------------------
// The tag flow on a write (D51, ADR-1643, ADR-1796).
// ---------------------------------------------------------------------------

/// M5: `CreateMemory(tags ["Decision","new-thing"], key k1)`: TagStub receives
/// `ResolveTags(["Decision","new-thing"], reject_unknown=false, key
/// "memory:k1")`; memory-db receives the two ids the stub answered and key
/// `k1`; the response carries the two `ResolvedTag` rows.
#[tokio::test]
async fn a_tagged_create_resolves_then_stores_the_ids_and_answers_the_rows() {
    let Rig { memory, db, stub } = rig().await;

    let answer = memory
        .create_memory(create(&["Decision", "new-thing"], "k1"))
        .await
        .expect("a valid create")
        .into_inner();

    let calls = stub.resolve_calls();
    assert_eq!(calls.len(), 1, "one ResolveTags");
    assert_eq!(calls[0].request.tags, ["Decision", "new-thing"]);
    assert!(!calls[0].request.reject_unknown);
    assert_eq!(calls[0].key(), "memory:k1");
    let sent_scope = calls[0]
        .request
        .scope
        .as_ref()
        .expect("a scope reaches tag");
    let ours = scope().unwrap();
    assert_eq!(
        (
            &sent_scope.user_id,
            &sent_scope.project_id,
            &sent_scope.request_id
        ),
        (&ours.user_id, &ours.project_id, &ours.request_id),
        "the caller's scope reaches tag unchanged"
    );
    let new_thing = calls[0].answer.as_ref().expect("answered").tags[1]
        .id
        .clone();
    assert!(new_thing.starts_with("yadgar:tag:"), "{new_thing}");

    let creates = db.creates();
    assert_eq!(creates.len(), 1);
    let sent = creates[0].memory.as_ref().expect("a memory");
    assert_eq!(sent.tags, [decision(), new_thing.clone()]);
    assert_eq!(
        creates[0].idempotency.as_ref().map(|i| i.key.as_str()),
        Some("k1"),
        "memory-db receives the caller's key unchanged"
    );

    let rows: Vec<(&str, &str, i32, &str)> = answer
        .tags
        .iter()
        .map(|t| {
            (
                t.submitted.as_str(),
                t.canonical.as_str(),
                t.status,
                t.id.as_str(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (
                "Decision",
                "decision",
                TagStatus::Canonical as i32,
                decision().as_str()
            ),
            (
                "new-thing",
                "new-thing",
                TagStatus::Proposed as i32,
                new_thing.as_str()
            ),
        ]
    );
}

/// M5: `CreateMemory(tags ["decision","Decision"])`: memory-db receives
/// `[<id:decision>]` once (distinct ids, ADR-1796).
#[tokio::test]
async fn two_spellings_of_one_tag_reach_memory_db_as_one_id() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;

    memory
        .create_memory(create(&["decision", "Decision"], "k1"))
        .await
        .expect("a valid create");

    let creates = db.creates();
    assert_eq!(creates[0].memory.as_ref().unwrap().tags, [decision()]);
}

/// M5: a create with no tags makes no tag call, and its `tags` is empty.
#[tokio::test]
async fn an_untagged_create_makes_no_tag_call() {
    let Rig { memory, db, stub } = rig().await;

    let answer = memory
        .create_memory(create(&[], "k1"))
        .await
        .expect("a valid create")
        .into_inner();

    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert!(answer.tags.is_empty());
    assert_eq!(db.creates().len(), 1);
}

/// M5: an edit with mask `["content"]` makes no tag call, and its `tags` is
/// empty, though the request carries tag names.
#[tokio::test]
async fn a_content_edit_makes_no_tag_call() {
    let Rig { memory, db, stub } = rig().await;
    let id = db.seed(&[]);
    let mut request = edit(&id, &["content"], "k1");
    request.tags = strings(&["ignored"]);

    let answer = memory
        .edit_memory(Request::new(request))
        .await
        .expect("a valid edit")
        .into_inner();

    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert!(answer.tags.is_empty());
    let updates = db.updates();
    assert_eq!(updates.len(), 1);
    assert!(updates[0].memory.as_ref().unwrap().tags.is_empty());
}

/// M5: an edit with mask `["tags"]` resolves with key `memory:<key>` and
/// sends the ids.
#[tokio::test]
async fn a_tags_edit_resolves_and_sends_the_ids() {
    let Rig { memory, db, stub } = rig().await;
    let id = db.seed(&[]);
    let mut request = edit(&id, &["tags"], "k2");
    request.tags = strings(&["Decision"]);

    let answer = memory
        .edit_memory(Request::new(request))
        .await
        .expect("a valid edit")
        .into_inner();

    let calls = stub.resolve_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].key(), "memory:k2");
    let updates = db.updates();
    assert_eq!(updates[0].memory.as_ref().unwrap().tags, [decision()]);
    assert_eq!(updates[0].scope, scope(), "the scope reaches memory-db");
    assert_eq!(
        updates[0].idempotency.as_ref().map(|i| i.key.as_str()),
        Some("k2"),
        "memory-db receives the caller's key unchanged"
    );
    assert_eq!(answer.tags.len(), 1);
}

/// M5: `RemoveMemory` makes no tag call.
#[tokio::test]
async fn a_remove_makes_no_tag_call() {
    let Rig { memory, db, stub } = rig().await;
    let id = db.seed(&[&decision()]);

    memory
        .remove_memory(remove(&id, "k1"))
        .await
        .expect("a valid remove");

    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    let deletes = db.deletes();
    assert_eq!(deletes.len(), 1);
    assert_eq!(
        deletes[0].idempotency.as_ref().map(|i| i.key.as_str()),
        Some("k1"),
        "memory-db receives the caller's key unchanged"
    );
    assert_eq!(deletes[0].scope, scope());
}

/// M5: TagStub answering `UNAVAILABLE`, `DEADLINE_EXCEEDED` or `INTERNAL` to
/// `ResolveTags`: `CreateMemory` returns the same code and memory-db receives
/// no call (fail closed, ADR-1644).
#[tokio::test]
async fn a_failed_resolve_fails_the_create_with_its_code_and_writes_nothing() {
    for code in [Code::Unavailable, Code::DeadlineExceeded, Code::Internal] {
        let Rig { memory, db, stub } = rig().await;
        stub.fail(Rpc::ResolveTags, code, "tag is down", Times::Always);

        let refused = memory
            .create_memory(create(&["decision"], "k1"))
            .await
            .expect_err("a failed resolve fails the write");

        assert_eq!(refused.code(), code);
        assert_eq!(db.calls(), 0, "{code:?}: memory-db must not be called");
    }
}

/// M5: TagStub answering `INVALID_ARGUMENT` with message `tag "a b"`:
/// `CreateMemory` returns `INVALID_ARGUMENT` with that message.
#[tokio::test]
async fn a_tag_refusal_reaches_the_caller_unchanged() {
    let Rig { memory, db, stub } = rig().await;
    stub.fail(
        Rpc::ResolveTags,
        Code::InvalidArgument,
        "tag \"a b\"",
        Times::Always,
    );

    let refused = memory
        .create_memory(create(&["a b"], "k1"))
        .await
        .expect_err("tag refused the name");

    assert_eq!(refused.code(), Code::InvalidArgument);
    assert_eq!(refused.message(), "tag \"a b\"");
    assert_eq!(db.calls(), 0);
}

// ---------------------------------------------------------------------------
// The logic tier's own refusals, before any upstream call.
// ---------------------------------------------------------------------------

/// M5: an empty key, or a key of 256 `k` characters, on `CreateMemory`,
/// `EditMemory` or `RemoveMemory`: `INVALID_ARGUMENT`, and neither TagStub nor
/// memory-db is called.
#[tokio::test]
async fn an_empty_or_overlong_key_is_refused_before_any_call() {
    let long = "k".repeat(256);
    for k in ["", long.as_str()] {
        let Rig { memory, db, stub } = rig().await;
        let id = db.seed(&[]);
        let mut tagged_edit = edit(&id, &["tags"], k);
        tagged_edit.tags = strings(&["decision"]);

        let outcomes = [
            memory
                .create_memory(create(&["decision"], k))
                .await
                .map(|_| ()),
            memory
                .edit_memory(Request::new(tagged_edit))
                .await
                .map(|_| ()),
            memory.remove_memory(remove(&id, k)).await.map(|_| ()),
        ];

        for outcome in outcomes {
            assert_eq!(
                outcome.expect_err("refused").code(),
                Code::InvalidArgument,
                "key of {} characters",
                k.len()
            );
        }
        assert!(stub.calls().is_empty(), "{:?}", stub.calls());
        assert_eq!(db.calls(), 0);
    }
}

/// M5: a key of 255 characters reaches TagStub as `memory:` and the 255.
#[tokio::test]
async fn a_key_of_255_characters_reaches_tag_with_the_prefix() {
    let Rig { memory, stub, .. } = rig().await;
    let k = "k".repeat(255);

    memory
        .create_memory(create(&["decision"], &k))
        .await
        .expect("255 characters are allowed");

    assert_eq!(stub.resolve_calls()[0].key(), format!("memory:{k}"));
}

/// M5: `EditMemory` with mask `["heat"]` or `["stability"]`:
/// `INVALID_ARGUMENT`, and memory-db is not called.
#[tokio::test]
async fn heat_and_stability_are_not_caller_writable() {
    for path in ["heat", "stability"] {
        let Rig { memory, db, stub } = rig().await;

        let refused = memory
            .edit_memory(Request::new(edit("yadgar:memory:x", &[path], "k1")))
            .await
            .expect_err("refused");

        assert_eq!(refused.code(), Code::InvalidArgument, "{path}");
        assert_eq!(db.calls(), 0, "{path}");
        assert!(stub.calls().is_empty(), "{path}");
    }
}

/// M5: an `anchor_reason` of 1,025 bytes on `CreateMemory` or `EditMemory`:
/// `INVALID_ARGUMENT`, and neither TagStub nor memory-db is called.
#[tokio::test]
async fn an_anchor_reason_over_1024_bytes_is_refused_before_any_call() {
    let Rig { memory, db, stub } = rig().await;
    let long = "r".repeat(1025);

    let mut create_request = create(&["decision"], "k1").into_inner();
    create_request.anchor_reason = Some(long.clone());
    let mut edit_request = edit("yadgar:memory:x", &["anchor_reason", "tags"], "k1");
    edit_request.anchor_reason = Some(long);
    edit_request.tags = strings(&["decision"]);

    for outcome in [
        memory
            .create_memory(Request::new(create_request))
            .await
            .map(|_| ()),
        memory
            .edit_memory(Request::new(edit_request))
            .await
            .map(|_| ()),
    ] {
        assert_eq!(outcome.expect_err("refused").code(), Code::InvalidArgument);
    }
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert_eq!(db.calls(), 0);
}

/// Yaadgaar 1268: empty content on `CreateMemory` is `INVALID_ARGUMENT`
/// before any upstream call, with the text `SubmitMemory` uses.
#[tokio::test]
async fn empty_content_is_refused_before_any_call() {
    let Rig { memory, db, stub } = rig().await;
    let mut request = create(&["decision"], "k1").into_inner();
    request.content = String::new();

    let status = memory
        .create_memory(Request::new(request))
        .await
        .expect_err("refused");
    assert_eq!(status.code(), Code::InvalidArgument);
    assert_eq!(status.message(), "content is empty; a memory holds text");
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert_eq!(db.calls(), 0);
}

/// Yaadgaar 1280: empty content on `EditMemory` with `content` in the mask is
/// `INVALID_ARGUMENT` before the scan, `ResolveTags` or memory-db, with the
/// text `CreateMemory` uses.
#[tokio::test]
async fn an_edit_writing_empty_content_is_refused_before_any_call() {
    let Rig { memory, db, stub } = rig().await;
    let mut request = edit("yadgar:memory:x", &["content"], "k1");
    request.content = String::new();

    let status = memory
        .edit_memory(Request::new(request))
        .await
        .expect_err("refused");
    assert_eq!(status.code(), Code::InvalidArgument);
    assert_eq!(status.message(), "content is empty; a memory holds text");
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert_eq!(db.calls(), 0);
}

/// Yaadgaar 1280: the mask decides. Empty `content` in the request with a mask
/// that does not name `content` is not a content write and still passes.
#[tokio::test]
async fn empty_content_outside_the_mask_is_not_refused() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;
    let id = db.seed(&[]);
    let mut request = edit(&id, &["anchor_reason"], "k1");
    request.content = String::new();
    request.anchor_reason = Some("r".into());

    memory
        .edit_memory(Request::new(request))
        .await
        .expect("edit passes");
}

/// M5: `anchor_reason "r"` with mask `["anchor_reason"]`: memory-db receives
/// `anchor_reason` `r` and that mask path.
#[tokio::test]
async fn an_anchor_reason_edit_reaches_memory_db_with_its_mask() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;
    let id = db.seed(&[]);
    let mut request = edit(&id, &["anchor_reason"], "k1");
    request.anchor_reason = Some("r".into());

    memory
        .edit_memory(Request::new(request))
        .await
        .expect("a valid edit");

    let updates = db.updates();
    assert_eq!(
        updates[0].memory.as_ref().unwrap().anchor_reason.as_deref(),
        Some("r")
    );
    assert_eq!(
        updates[0].update_mask.as_ref().unwrap().paths,
        ["anchor_reason"]
    );
}

/// M5: `CreateMemory(visibility TEAM, team_id "t1")`: memory-db receives
/// `meta.visibility = TEAM`, `meta.team_id = "t1"`, and no other `Meta` field.
/// The scope is passed through whole.
#[tokio::test]
async fn visibility_and_team_are_the_only_meta_memory_db_receives() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;
    let mut request = create(&[], "k1").into_inner();
    request.visibility = common::Visibility::Team as i32;
    request.team_id = "t1".into();
    request.scope.as_mut().unwrap().project_class = common::ScopeProjectClass::Owned as i32;

    memory
        .create_memory(Request::new(request))
        .await
        .expect("a valid create");

    let creates = db.creates();
    assert_eq!(
        creates[0].memory.as_ref().unwrap().meta,
        Some(common::Meta {
            visibility: common::Visibility::Team as i32,
            team_id: "t1".into(),
            ..Default::default()
        })
    );
    let mut relayed = scope().unwrap();
    relayed.project_class = common::ScopeProjectClass::Owned as i32;
    assert_eq!(
        creates[0].scope,
        Some(relayed),
        "the scope is relayed whole"
    );
}

/// M5: memory-db answering `FAILED_PRECONDITION` with message `m`:
/// `EditMemory` returns `FAILED_PRECONDITION` with message `m`.
#[tokio::test]
async fn a_memory_db_refusal_reaches_the_caller_unchanged() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;
    db.fail("UpdateMemory", Code::FailedPrecondition, "m");

    let refused = memory
        .edit_memory(Request::new(edit("yadgar:memory:x", &["content"], "k1")))
        .await
        .expect_err("memory-db refused");

    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert_eq!(refused.message(), "m");
}

// ---------------------------------------------------------------------------
// The deadline (ADR-1019).
// ---------------------------------------------------------------------------

/// A `TagService` that answers every call after five seconds.
#[derive(Clone)]
struct SlowTag;

const SLOW: Duration = Duration::from_secs(5);

async fn slowly<T: Default>() -> Result<Response<T>, Status> {
    tokio::time::sleep(SLOW).await;
    Ok(Response::new(T::default()))
}

#[tonic::async_trait]
impl TagService for SlowTag {
    async fn resolve_tags(
        &self,
        _: Request<tagapi::ResolveTagsRequest>,
    ) -> Result<Response<tagapi::ResolveTagsResponse>, Status> {
        slowly().await
    }
    async fn batch_get_tags(
        &self,
        _: Request<tagapi::BatchGetTagsRequest>,
    ) -> Result<Response<tagapi::BatchGetTagsResponse>, Status> {
        slowly().await
    }
    async fn expand_tags(
        &self,
        _: Request<tagapi::ExpandTagsRequest>,
    ) -> Result<Response<tagapi::ExpandTagsResponse>, Status> {
        slowly().await
    }
    async fn list_tags(
        &self,
        _: Request<tagapi::ListTagsRequest>,
    ) -> Result<Response<tagapi::ListTagsResponse>, Status> {
        slowly().await
    }
    async fn promote_tag(
        &self,
        _: Request<tagapi::PromoteTagRequest>,
    ) -> Result<Response<tagapi::PromoteTagResponse>, Status> {
        slowly().await
    }
    async fn alias_tag(
        &self,
        _: Request<tagapi::AliasTagRequest>,
    ) -> Result<Response<tagapi::AliasTagResponse>, Status> {
        slowly().await
    }
    async fn retire_tag(
        &self,
        _: Request<tagapi::RetireTagRequest>,
    ) -> Result<Response<tagapi::RetireTagResponse>, Status> {
        slowly().await
    }
}

/// M5 (ADR-1019): an incoming `CreateMemory` whose `grpc-timeout` is 2 s and a
/// tag that answers after 5 s: `DEADLINE_EXCEEDED` within 3 s, and memory-db
/// receives no call. The tag call takes the lesser of its 14 s ceiling and the
/// caller's 2 s.
#[tokio::test]
async fn the_callers_deadline_bounds_the_tag_call() {
    let (listener, addr) = support::fake_db::loopback().await;
    tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(TagServiceServer::new(SlowTag))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await;
    });
    let db = FakeDb::default();
    let memory = memory_over(&db, &format!("http://{addr}")).await;
    let mut request = create(&["decision"], "k1");
    request.set_timeout(Duration::from_secs(2));

    let started = Instant::now();
    let refused = memory
        .create_memory(request)
        .await
        .expect_err("the caller's deadline cuts the tag call");

    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "answered after {:?}",
        started.elapsed()
    );
    assert_eq!(db.calls(), 0, "memory-db must not be called");
}

// ---------------------------------------------------------------------------
// tag's answer, checked (ADR-1796, ADR-1644), against a scripted tag.
// ---------------------------------------------------------------------------

/// ADR-1796: two `ResolvedTag` rows with one id (an alias and its canonical
/// name) reach memory-db as that id ONCE. The stub has no alias rows, so this
/// needs the scripted tag.
#[tokio::test]
async fn two_rows_with_one_id_reach_memory_db_once() {
    let tag = FakeTag::default().resolve_with(vec![
        row("Alias", "yadgar:tag:x"),
        row("canonical", "yadgar:tag:x"),
    ]);
    let db = FakeDb::default();
    let memory = memory_over(&db, &tag.serve().await).await;

    let answer = memory
        .create_memory(create(&["Alias", "canonical"], "k1"))
        .await
        .expect("a valid create")
        .into_inner();

    assert_eq!(
        db.creates()[0].memory.as_ref().unwrap().tags,
        ["yadgar:tag:x"]
    );
    assert_eq!(
        answer.tags.len(),
        2,
        "the rows are answered as tag sent them"
    );
}

/// ADR-1644: tag answering OK with no rows for a tagged write, or with a row
/// that has no id, is refused `INTERNAL`, and memory-db is not called: the
/// write is never stored without its tags.
#[tokio::test]
async fn a_resolve_answer_with_no_rows_or_no_id_is_refused_internal() {
    for rows in [vec![], vec![row("decision", "")]] {
        let tag = FakeTag::default().resolve_with(rows.clone());
        let db = FakeDb::default();
        let memory = memory_over(&db, &tag.serve().await).await;

        let refused = memory
            .create_memory(create(&["decision"], "k1"))
            .await
            .expect_err("a broken answer is refused");

        assert_eq!(refused.code(), Code::Internal, "{rows:?}");
        assert_eq!(db.calls(), 0, "{rows:?}: memory-db must not be called");
    }
}

/// An edit with mask `["tags"]` and an empty list makes no tag call and
/// clears the stored tags.
#[tokio::test]
async fn a_clear_tags_edit_makes_no_tag_call_and_clears_the_tags() {
    let Rig { memory, db, stub } = rig().await;
    let id = db.seed(&[&decision()]);

    let answer = memory
        .edit_memory(Request::new(edit(&id, &["tags"], "k1")))
        .await
        .expect("a valid edit")
        .into_inner();

    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert!(answer.tags.is_empty());
    let updates = db.updates();
    assert!(updates[0].memory.as_ref().unwrap().tags.is_empty());
    assert_eq!(updates[0].update_mask.as_ref().unwrap().paths, ["tags"]);
    let stored = memory
        .read_memory(Request::new(api::ReadMemoryRequest { scope: scope(), id }))
        .await
        .expect("a read")
        .into_inner();
    assert!(
        stored.memory.unwrap().tags.is_empty(),
        "the tags are cleared"
    );
}

// ---------------------------------------------------------------------------
// The deadline on each hop of a write (ADR-1019).
// ---------------------------------------------------------------------------

/// How long the scripted tag takes in the per-hop tests, of a 2 s budget.
const TAG_TAKES: Duration = Duration::from_millis(1200);

/// The most the memory-db call may be given after tag took [`TAG_TAKES`] of
/// a 2 s budget: the 800 ms left, with no slack the other way.
const REMAINDER: Duration = Duration::from_millis(800);

/// ADR-1019, Create: tag takes most of a 2 s budget, and the memory-db call
/// is given only what is left, never its 14 s ceiling.
#[tokio::test]
async fn the_create_memory_db_call_gets_only_what_tag_left() {
    let tag = FakeTag::default().delay(TAG_TAKES);
    let db = FakeDb::default();
    let memory = memory_over(&db, &tag.serve().await).await;
    let mut request = create(&["decision"], "k1");
    request.set_timeout(Duration::from_secs(2));

    memory
        .create_memory(request)
        .await
        .expect("inside the budget");

    let tag_got = tag.calls()[0].2.expect("tag gets a grpc-timeout");
    assert!(tag_got <= Duration::from_secs(2), "tag got {tag_got:?}");
    let db_got = db
        .timeout_of("CreateMemory")
        .expect("memory-db gets a grpc-timeout");
    assert!(db_got <= REMAINDER, "memory-db got {db_got:?}");
}

/// ADR-1019, Edit: the same for the `UpdateMemory` call after a tags edit.
#[tokio::test]
async fn the_update_memory_db_call_gets_only_what_tag_left() {
    let tag = FakeTag::default().delay(TAG_TAKES);
    let db = FakeDb::default();
    let id = db.seed(&[]);
    let memory = memory_over(&db, &tag.serve().await).await;
    let mut body = edit(&id, &["tags"], "k1");
    body.tags = strings(&["decision"]);
    let mut request = Request::new(body);
    request.set_timeout(Duration::from_secs(2));

    memory
        .edit_memory(request)
        .await
        .expect("inside the budget");

    let db_got = db
        .timeout_of("UpdateMemory")
        .expect("memory-db gets a grpc-timeout");
    assert!(db_got <= REMAINDER, "memory-db got {db_got:?}");
}

/// The ceiling-cut branch: no caller deadline, tag silent past its ceiling
/// (cut to 1 s for the test). The write answers `DEADLINE_EXCEEDED` naming
/// `tag.requestTimeoutSeconds` (the ruling: as task v0.8.42), within the
/// ceiling, and memory-db is not called.
#[tokio::test]
async fn a_ceiling_cut_answers_deadline_exceeded_naming_the_chart_key() {
    let tag = FakeTag::default().delay(SLOW);
    let endpoint = tag.serve().await;
    let db = FakeDb::default();
    let addr = serve(db.clone()).await;
    let memory = Memory::new(
        channel(addr.port()).await,
        CEILING,
        channel(port_of(&endpoint)).await,
        Duration::from_secs(1),
        secret_scan(),
    );

    let started = Instant::now();
    let refused = memory
        .create_memory(create(&["decision"], "k1"))
        .await
        .expect_err("the ceiling cuts the tag call");

    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(
        refused.message().contains("tag.requestTimeoutSeconds"),
        "the ceiling cut names its chart key: {refused:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(3));
    assert_eq!(db.calls(), 0);
}
