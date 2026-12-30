//! The retrieval provider: `RetrievalProviderService.Search` over memory-db's
//! `SearchMemories` (plans/the-memory-module.md, M12).
//!
//! The REAL handler runs over the fake `memory-db` and the D51 `TagStub`, both
//! on loopback. Each test names the M12 criterion it holds.

mod support;

use std::time::Duration;

use support::fake_db::{channel, loopback, port_of, rig, secret_scan, Rig, CEILING};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memory::v1 as db;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_client::MemoryServiceClient;
use yadgar_memory::pb::yadgar::recall::v1 as recall;
use yadgar_memory::pb::yadgar::recall::v1::retrieval_provider_service_client::RetrievalProviderServiceClient;
use yadgar_memory::pb::yadgar::recall::v1::retrieval_provider_service_server::RetrievalProviderService;
use yadgar_memory::pb::yadgar::tag::v1::TagIdSet;
use yadgar_memory::service::{self, Memory};

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        request_id: "req-12".into(),
        ..Default::default()
    })
}

fn borrow() -> recall::SearchRequest {
    recall::SearchRequest {
        scope: scope(),
        query_text: "borrow".into(),
        limit: 10,
        ..Default::default()
    }
}

fn hit(id: &str, snippet: &str, score: f64, tags: &[&str]) -> db::MemoryHit {
    db::MemoryHit {
        id: id.into(),
        snippet: snippet.into(),
        score,
        tags: tags.iter().map(|t| t.to_string()).collect(),
        // A memory-db built before the vector arm leaves it unset (BM25).
        score_kind: 0,
    }
}

/// M12 criterion 1: `Search(query_text "borrow", limit 10)` calls
/// `SearchMemories` with the same scope, text and limit, and maps each hit to a
/// `Candidate` (urn, snippet, provider_score, provider "memory",
/// `SCORE_KIND_BM25`), in memory-db's order.
#[tokio::test]
async fn search_calls_search_memories_and_maps_each_hit() {
    let Rig { memory, db, .. } = rig().await;
    db.search_answers(vec![
        hit("yadgar:memory:a", "the borrow checker", 2.5, &[]),
        hit("yadgar:memory:b", "borrow again", 1.25, &[]),
    ]);

    let answer = memory
        .search(Request::new(borrow()))
        .await
        .expect("a search")
        .into_inner();

    let sent = db.searches();
    assert_eq!(sent.len(), 1, "one SearchMemories call");
    assert_eq!(sent[0].scope, scope());
    assert_eq!(sent[0].query_text, "borrow");
    assert_eq!(sent[0].limit, 10);
    let got: Vec<_> = answer
        .candidates
        .iter()
        .map(|c| {
            (
                c.urn.as_str(),
                c.snippet.as_str(),
                c.provider_score,
                c.provider.as_str(),
                c.score_kind(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "yadgar:memory:a",
                "the borrow checker",
                2.5,
                "memory",
                recall::ScoreKind::Bm25
            ),
            (
                "yadgar:memory:b",
                "borrow again",
                1.25,
                "memory",
                recall::ScoreKind::Bm25
            ),
        ]
    );
    assert!(!answer.partial);
}

/// ADR-1665 (docs#274's M12 wording): a hit's stored tag ids reach
/// `Candidate.tags` unchanged, never names.
#[tokio::test]
async fn a_hits_tag_ids_reach_the_candidate_unchanged() {
    let Rig { memory, db, .. } = rig().await;
    db.search_answers(vec![hit("yadgar:memory:a", "s", 1.0, &["T1", "T2"])]);

    let answer = memory
        .search(Request::new(borrow()))
        .await
        .expect("a search")
        .into_inner();

    assert_eq!(answer.candidates[0].tags, ["T1", "T2"]);
}

/// M12 criterion 2: a non-empty `query_embedding` is ignored; the answer is the
/// BM25 arm only, and `partial` is false.
#[tokio::test]
async fn a_query_embedding_is_ignored_and_the_answer_is_not_partial() {
    let Rig { memory, db, .. } = rig().await;
    db.search_answers(vec![hit("yadgar:memory:a", "s", 1.0, &[])]);
    let request = recall::SearchRequest {
        query_embedding: vec![0.1, 0.2, 0.3],
        query_embedding_checkpoint_sha256: "ab".repeat(32),
        ..borrow()
    };

    let answer = memory
        .search(Request::new(request))
        .await
        .expect("a search")
        .into_inner();

    assert_eq!(db.searches().len(), 1, "the BM25 arm only");
    assert_eq!(answer.candidates.len(), 1);
    assert_eq!(answer.candidates[0].score_kind(), recall::ScoreKind::Bm25);
    assert!(!answer.partial);
}

/// M12 criterion 3, in proto v7.0.0's shape (ADR-1799): each `TagIdSet` of
/// `require_tag_sets` reaches `SearchMemoriesRequest.require_tags` unchanged,
/// and `exclude_urns` reaches `exclude_ids`. The deprecated string
/// `require_tags` (field 6) is ignored, as recall.proto says. Criterion 6 as
/// well: `TagStub` receives no call.
#[tokio::test]
async fn tag_sets_and_exclusions_reach_search_memories_without_a_tag_call() {
    let Rig { memory, db, stub } = rig().await;
    let sets = vec![
        TagIdSet {
            ids: vec!["T1".into(), "T1-alias".into()],
        },
        TagIdSet {
            ids: vec!["T2".into()],
        },
    ];
    #[allow(deprecated)]
    let request = recall::SearchRequest {
        require_tag_sets: sets.clone(),
        require_tags: vec!["a-name".into()],
        exclude_urns: vec!["yadgar:memory:x".into(), "yadgar:memory:y".into()],
        ..borrow()
    };

    memory
        .search(Request::new(request))
        .await
        .expect("a search");

    let sent = db.searches();
    assert_eq!(sent[0].require_tags, sets);
    assert_eq!(sent[0].exclude_ids, ["yadgar:memory:x", "yadgar:memory:y"]);
    assert!(stub.calls().is_empty(), "{:?}", stub.calls());
}

/// M12 criterion 4: memory-db answering `DEADLINE_EXCEEDED`: `Search` returns
/// OK with no candidates and `partial = true`.
#[tokio::test]
async fn a_memory_db_deadline_is_a_partial_empty_answer() {
    let Rig { memory, db, .. } = rig().await;
    db.search_answers(vec![hit("yadgar:memory:a", "s", 1.0, &[])]);
    db.fail("SearchMemories", Code::DeadlineExceeded, "too slow");

    let answer = memory
        .search(Request::new(borrow()))
        .await
        .expect("a deadline is not a failure")
        .into_inner();

    assert!(answer.candidates.is_empty());
    assert!(answer.partial);
}

/// M12: the caller's deadline is passed through to memory-db (ADR-1019): a
/// `Search` with a 2 s `grpc-timeout` reaches `SearchMemories` with at most
/// 2 s.
#[tokio::test]
async fn the_callers_deadline_reaches_memory_db() {
    let Rig { memory, db, .. } = rig().await;
    let mut request = Request::new(borrow());
    request.set_timeout(Duration::from_secs(2));

    memory.search(request).await.expect("a search");

    let got = db
        .timeout_of("SearchMemories")
        .expect("memory-db gets a grpc-timeout");
    assert!(got <= Duration::from_secs(2), "{got:?}");
}

/// M12: any other memory-db refusal passes through unchanged, code and
/// message.
#[tokio::test]
async fn another_memory_db_refusal_passes_through() {
    let Rig { memory, db, .. } = rig().await;
    db.fail(
        "SearchMemories",
        Code::InvalidArgument,
        "query_text is empty",
    );

    let refused = memory
        .search(Request::new(borrow()))
        .await
        .expect_err("a refusal");

    assert_eq!(refused.code(), Code::InvalidArgument);
    assert_eq!(refused.message(), "query_text is empty");
}

/// M12 criterion 5: memory-db unreachable: `Search` returns `UNAVAILABLE`. The
/// port is bound and dropped, so nothing listens on it.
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
        .search(Request::new(borrow()))
        .await
        .expect_err("nothing answers");

    assert_eq!(refused.code(), Code::Unavailable, "{refused:?}");
}

/// M12 criterion 7: the server the binary builds (`service::routes`) serves
/// both `MemoryService` and `RetrievalProviderService` on one port. Each answers
/// over the same loopback port, and neither is `UNIMPLEMENTED`.
#[tokio::test]
async fn one_port_serves_both_services() {
    let Rig { memory, db, .. } = rig().await;
    let seeded = db.seed(&[]);
    db.search_answers(vec![hit(&seeded, "seeded", 1.0, &[])]);
    let (listener, addr) = loopback().await;
    tokio::spawn(async move {
        let _ = service::routes(&mut Server::builder(), memory)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    let port = channel(addr.port()).await;

    let found = RetrievalProviderServiceClient::new(port.clone())
        .search(borrow())
        .await
        .expect("RetrievalProviderService is served")
        .into_inner();
    let read = MemoryServiceClient::new(port)
        .read_memory(api::ReadMemoryRequest {
            scope: scope(),
            id: seeded.clone(),
        })
        .await
        .expect("MemoryService is served")
        .into_inner();

    assert_eq!(found.candidates[0].urn, seeded);
    assert_eq!(read.memory.unwrap().meta.unwrap().id, seeded);
}

/// A `Memory` over `db` whose memory-db ceiling is `ceiling`, and the tag stub
/// it points at. The caller keeps the stub alive for the test's length.
async fn memory_with_ceiling(
    db: &support::fake_db::FakeDb,
    ceiling: Duration,
) -> (Memory, yadgar_tag_contract::Stub) {
    let stub = yadgar_tag_contract::Stub::start().await.expect("tag stub");
    let addr = support::fake_db::serve(db.clone()).await;
    let memory = Memory::new(
        channel(addr.port()).await,
        ceiling,
        channel(port_of(&stub.endpoint())).await,
        CEILING,
        secret_scan(),
    );
    (memory, stub)
}

/// N2 (yaadgaar 1163): memory-db too slow and NO caller deadline: the ceiling
/// cuts the call, and `Search` returns OK with no candidates and
/// `partial = true`.
#[tokio::test]
async fn a_ceiling_cut_is_a_partial_empty_answer() {
    let db = support::fake_db::FakeDb::default();
    db.hold_searches();
    let (memory, _stub) = memory_with_ceiling(&db, Duration::from_millis(300)).await;

    let answer = memory
        .search(Request::new(borrow()))
        .await
        .expect("a ceiling cut is not a failure")
        .into_inner();

    assert_eq!(db.searches().len(), 1, "the call reached memory-db");
    assert!(answer.candidates.is_empty());
    assert!(answer.partial);
}

/// N4 (yaadgaar 1163): recall.proto caps `limit` at 50. `Search` clamps only
/// the top: 1 to 50 pass through, 51 and 1000 arrive as 50, and 0 (proto3
/// unset) arrives as 0 so memory-db applies its own default.
#[tokio::test]
async fn limit_above_fifty_is_clamped_and_zero_is_not() {
    let Rig { memory, db, .. } = rig().await;
    for (sent, want) in [(0, 0), (1, 1), (50, 50), (51, 50), (1000, 50)] {
        memory
            .search(Request::new(recall::SearchRequest {
                limit: sent,
                ..borrow()
            }))
            .await
            .expect("a search");
        let got = db.searches().last().expect("a call").limit;
        assert_eq!(got, want, "limit {sent}");
    }
}

/// N4: a negative `limit` is not changed. memory-db refuses it, and its
/// `INVALID_ARGUMENT` reaches the caller as before.
#[tokio::test]
async fn a_negative_limit_is_refused_invalid_argument() {
    let Rig { memory, db, .. } = rig().await;
    db.fail("SearchMemories", Code::InvalidArgument, "limit is negative");

    let refused = memory
        .search(Request::new(recall::SearchRequest {
            limit: -5,
            ..borrow()
        }))
        .await
        .expect_err("a refusal");

    assert_eq!(db.searches()[0].limit, -5, "sent unchanged");
    assert_eq!(refused.code(), Code::InvalidArgument);
}
