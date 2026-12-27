//! The read path: `ReadMemory`, `BatchReadMemories` and `FindMemories`, the
//! memory-db hop, and the telemetry record (plans/the-memory-module.md, M5).
//!
//! The REAL handlers run over a stateful fake `memory-db` and the D51
//! `TagStub`, both on loopback. Each test names the M5 criterion it holds.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use support::fake_db::{
    channel, loopback, memory_over, port_of, rig, secret_scan, FakeDb, Rig, CEILING,
};
use support::fake_tag::FakeTag;
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memory::v1 as db;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::service::Memory;
use yadgar_tag_contract::{seed, Rpc, Times};

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        request_id: "req-7".into(),
        ..Default::default()
    })
}

fn decision() -> String {
    seed::id_of("decision")
        .expect("decision is in the reserved seed")
        .to_string()
}

/// Create `new-thing` through the stub, as a write would, and return its id.
async fn new_thing(rig: &Rig) -> String {
    rig.memory
        .create_memory(Request::new(api::CreateMemoryRequest {
            idempotency: Some(common::Idempotency { key: "k0".into() }),
            scope: scope(),
            content: "a body".into(),
            tags: vec!["new-thing".into()],
            ..Default::default()
        }))
        .await
        .expect("a valid create")
        .into_inner()
        .tags[0]
        .id
        .clone()
}

fn read(id: &str) -> Request<api::ReadMemoryRequest> {
    Request::new(api::ReadMemoryRequest {
        scope: scope(),
        id: id.into(),
    })
}

fn find(page_size: i32) -> Request<api::FindMemoriesRequest> {
    Request::new(api::FindMemoriesRequest {
        scope: scope(),
        page_size,
        page_token: "tok-in".into(),
    })
}

fn summary(id: &str, tags: &[&str]) -> db::MemorySummary {
    db::MemorySummary {
        id: id.into(),
        version: 1,
        tags: tags.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Reads name tag ids with one BatchGetTags, fail open (MO18, ADR-1799).
// ---------------------------------------------------------------------------

/// M5: a stored memory with tags `[<id:decision>, <id:new-thing>]`:
/// `ReadMemory` makes one `BatchGetTags` with exactly those two ids, and the
/// response carries the memory with those ids and `tag_rows` naming
/// `decision` and `new-thing`.
#[tokio::test]
async fn a_read_names_its_ids_with_one_batch_get() {
    let rig = rig().await;
    let thing = new_thing(&rig).await;
    let id = rig.db.seed(&[&decision(), &thing]);

    let answer = rig
        .memory
        .read_memory(read(&id))
        .await
        .expect("a valid read")
        .into_inner();

    let calls = rig.stub.batch_get_calls();
    assert_eq!(calls.len(), 1, "one BatchGetTags");
    assert_eq!(calls[0].request.ids, [decision(), thing.clone()]);
    let sent_scope = calls[0]
        .request
        .scope
        .as_ref()
        .expect("a scope reaches tag");
    assert_eq!(
        (&sent_scope.user_id, &sent_scope.request_id),
        (&scope().unwrap().user_id, &scope().unwrap().request_id),
        "the caller's scope reaches tag's BatchGetTags"
    );
    assert_eq!(
        rig.db.gets()[0].scope,
        scope(),
        "the scope reaches GetMemory"
    );
    assert_eq!(answer.memory.unwrap().tags, [decision(), thing]);
    let names: Vec<&str> = answer.tag_rows.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["decision", "new-thing"]);
    assert!(answer.warnings.is_empty());
}

/// M5: `FindMemories` returning summaries tagged `[<id:decision>]`,
/// `[<id:decision>, <id:new-thing>]` and `[]`: one `BatchGetTags` with the
/// two distinct ids.
#[tokio::test]
async fn a_find_names_the_distinct_ids_of_the_page_once() {
    let rig = rig().await;
    let thing = new_thing(&rig).await;
    let d = decision();
    rig.db.list_answers(
        vec![
            summary("a", &[&d]),
            summary("b", &[&d, &thing]),
            summary("c", &[]),
        ],
        "",
    );
    let before = rig.stub.calls().len();

    let answer = rig
        .memory
        .find_memories(find(0))
        .await
        .expect("a valid find")
        .into_inner();

    let calls = rig.stub.batch_get_calls();
    assert_eq!(rig.stub.calls().len(), before + 1, "one tag call");
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].request.ids, [d, thing]);
    assert_eq!(answer.tag_rows.len(), 2);
}

/// M5: a page whose summaries carry no tags makes no tag call.
#[tokio::test]
async fn an_untagged_page_makes_no_tag_call() {
    let Rig { memory, db, stub } = rig().await;
    db.list_answers(vec![summary("a", &[]), summary("b", &[])], "");

    let answer = memory
        .find_memories(find(0))
        .await
        .expect("a valid find")
        .into_inner();

    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
    assert!(answer.tag_rows.is_empty() && answer.warnings.is_empty());
}

/// `BatchReadMemories` names the distinct ids of every record with one call.
#[tokio::test]
async fn a_batch_read_names_every_record_with_one_call() {
    let Rig { memory, db, stub } = rig().await;
    let d = decision();
    let a = db.seed(&[&d]);
    let b = db.seed(&[&d]);

    let answer = memory
        .batch_read_memories(Request::new(api::BatchReadMemoriesRequest {
            scope: scope(),
            ids: vec![a, b],
        }))
        .await
        .expect("a valid batch read")
        .into_inner();

    let calls = stub.batch_get_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].request.ids, [d]);
    assert_eq!(
        db.batch_gets()[0].scope,
        scope(),
        "the scope reaches BatchGetMemories"
    );
    assert_eq!(answer.memories.len(), 2);
    assert_eq!(answer.tag_rows.len(), 1);
}

/// M5: TagStub answering `UNAVAILABLE` (or `DEADLINE_EXCEEDED`) to
/// `BatchGetTags`: `ReadMemory` answers OK with the memory and its tag ids,
/// empty `tag_rows`, and the warning `TAG_NAMES_UNAVAILABLE: <code>` (fail
/// open, ADR-1799).
#[tokio::test]
async fn a_failed_batch_get_fails_open_with_a_warning() {
    for (code, warning) in [
        (Code::Unavailable, "TAG_NAMES_UNAVAILABLE: UNAVAILABLE"),
        (
            Code::DeadlineExceeded,
            "TAG_NAMES_UNAVAILABLE: DEADLINE_EXCEEDED",
        ),
    ] {
        let Rig { memory, db, stub } = rig().await;
        let id = db.seed(&[&decision()]);
        stub.fail(Rpc::BatchGetTags, code, "tag is down", Times::Always);

        let answer = memory
            .read_memory(read(&id))
            .await
            .expect("a read fails open")
            .into_inner();

        assert_eq!(answer.memory.unwrap().tags, [decision()]);
        assert!(answer.tag_rows.is_empty());
        assert_eq!(answer.warnings, [warning]);
    }
}

// ---------------------------------------------------------------------------
// FindMemories' page size (proto v5.0.0).
// ---------------------------------------------------------------------------

/// M5: `FindMemories(page_size -1)`: `INVALID_ARGUMENT`, memory-db not called.
#[tokio::test]
async fn a_negative_page_size_is_refused_before_memory_db() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;

    let refused = memory
        .find_memories(find(-1))
        .await
        .expect_err("a negative page size is refused");

    assert_eq!(refused.code(), Code::InvalidArgument);
    assert_eq!(db.calls(), 0);
}

/// M5: `FindMemories(page_size 0)`: memory-db receives `ListMemories(page_size
/// 0)`, and the response passes its rows and token through unchanged.
#[tokio::test]
async fn a_zero_page_size_and_the_page_pass_through() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;
    let rows = vec![summary("a", &[]), summary("b", &[])];
    db.list_answers(rows.clone(), "tok-out");

    let answer = memory
        .find_memories(find(0))
        .await
        .expect("a valid find")
        .into_inner();

    let lists = db.lists();
    assert_eq!(lists.len(), 1);
    assert_eq!(lists[0].page_size, 0);
    assert_eq!(lists[0].page_token, "tok-in");
    assert_eq!(lists[0].scope, scope(), "the scope reaches ListMemories");
    assert_eq!(answer.memories, rows);
    assert_eq!(answer.next_page_token, "tok-out");
}

// ---------------------------------------------------------------------------
// memory-db unreachable.
// ---------------------------------------------------------------------------

/// M5: memory-db unreachable: `ReadMemory` returns `UNAVAILABLE`. The port is
/// bound and dropped, so nothing listens on it. The memory-db ceiling is cut
/// to one second for the test, so the cut is the ceiling's.
#[tokio::test]
async fn an_unreachable_memory_db_answers_unavailable() {
    let (listener, addr) = loopback().await;
    drop(listener);
    let Rig { stub, .. } = rig().await;
    let memory = Memory::new(
        channel(addr.port()).await,
        Duration::from_secs(1),
        channel(port_of(&stub.endpoint())).await,
        CEILING,
        secret_scan(),
    );

    let refused = memory
        .read_memory(read("yadgar:memory:x"))
        .await
        .expect_err("nothing answers");

    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
}

// ---------------------------------------------------------------------------
// The telemetry record (D67).
// ---------------------------------------------------------------------------

/// Records written while the guard lives.
#[derive(Default)]
struct Captured(Mutex<Vec<String>>);

impl yadgar_telemetry::record::Sink for Captured {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line.to_string());
        Ok(())
    }
}

/// M5: a `Scope.request_id` of 300 ASCII characters: the request id on the
/// call record `memory` writes is `yadgar_telemetry::request_id::capped` of
/// it, 256 characters plus the marker. The sink is thread-local, so the
/// runtime is current-thread and the handler is called in place.
#[tokio::test(flavor = "current_thread")]
async fn the_record_carries_the_capped_request_id() {
    let Rig {
        memory,
        db,
        stub: _stub,
    } = rig().await;
    let id = db.seed(&[]);
    let long = "r".repeat(300);
    let captured = Arc::new(Captured::default());
    let _guard = yadgar_telemetry::record::set_sink(captured.clone());

    let mut request = read(&id);
    request.get_mut().scope.as_mut().unwrap().request_id = long.clone();
    memory.read_memory(request).await.expect("a valid read");

    let lines = captured.0.lock().unwrap().clone();
    let record = lines
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("a JSON record"))
        .find(|r| r["tool"] == "ReadMemory")
        .unwrap_or_else(|| panic!("no ReadMemory record in {lines:?}"));
    let expected = yadgar_telemetry::request_id::capped(&long);
    assert_eq!(record["service"], "memory");
    assert_eq!(record["request_id"], expected.as_ref());
    assert_eq!(
        expected.chars().count(),
        yadgar_telemetry::request_id::CAP + yadgar_telemetry::request_id::CUT_MARKER.len()
    );
}

/// M5: no local copy of `capped` exists in the crate: the only one is
/// `yadgar_telemetry`'s.
#[test]
fn no_local_copy_of_capped_exists() {
    let mut stack = vec![std::path::PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src"
    ))];
    let mut copies = Vec::new();
    while let Some(path) = stack.pop() {
        for entry in std::fs::read_dir(&path).expect("src is readable") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if std::fs::read_to_string(&path)
                .unwrap_or_default()
                .contains("fn capped")
            {
                copies.push(path);
            }
        }
    }
    assert!(copies.is_empty(), "a local `fn capped` in {copies:?}");
}

/// ADR-1019, the read path: the naming call (`BatchGetTags`) is bounded by
/// the caller's 2 s, never tag's 14 s ceiling.
#[tokio::test]
async fn the_naming_call_is_bounded_by_the_callers_deadline() {
    let tag = FakeTag::default();
    let db = FakeDb::default();
    let id = db.seed(&[&decision()]);
    let memory = memory_over(&db, &tag.serve().await).await;
    let mut request = read(&id);
    request.set_timeout(Duration::from_secs(2));

    memory.read_memory(request).await.expect("a valid read");

    let calls = tag.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "BatchGetTags");
    let got = calls[0].2.expect("tag gets a grpc-timeout");
    assert!(got <= Duration::from_secs(2), "the naming call got {got:?}");
}
