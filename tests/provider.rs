//! The retrieval provider: `RetrievalProviderService.Search` over memory-db's
//! `SearchMemories` (plans/the-memory-module.md, M12, M20's vector arm, and
//! M32's `partial` from memory-db's `stale_vectors`).
//!
//! The REAL handler runs over the fake `memory-db` and the D51 `TagStub`, both
//! on loopback. Each test names the M12 criterion it holds.

mod support;

use std::time::Duration;

use support::fake_db::{channel, loopback, port_of, rig, secret_scan, FakeDb, Rig, CEILING};
use support::fake_embed::{self, EmbedStub};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Code, Request};
use yadgar_memory::embedding::{Worker, MAX_BATCH_TEXTS};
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

/// ADR-1679 (proto v22.1.0, `Candidate` fields 8 and 9): a memory has no
/// sections, so its candidate carries no anchor and no heading path. Only a
/// wiki section hit sets them (recall.proto).
#[tokio::test]
async fn a_memory_candidate_carries_no_anchor_and_no_heading_path() {
    let Rig { memory, db, .. } = rig().await;
    db.search_answers(vec![hit("yadgar:memory:a", "s", 1.0, &["T1"])]);

    let answer = memory
        .search(Request::new(borrow()))
        .await
        .expect("a search")
        .into_inner();

    assert_eq!(answer.candidates[0].anchor, "");
    assert!(answer.candidates[0].heading_path.is_empty());
}

/// The checkpoints the M20 tests use.
const C1: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
const C2: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";

/// The query vector `Q`.
fn q() -> Vec<f32> {
    vec![0.1, 0.2, 0.3]
}

/// `borrow()` with `Q` and `checkpoint`.
fn with_vector(checkpoint: &str) -> recall::SearchRequest {
    recall::SearchRequest {
        query_embedding: q(),
        query_embedding_checkpoint_sha256: checkpoint.into(),
        ..borrow()
    }
}

/// A hit of this `score_kind`.
fn hit_of_kind(id: &str, kind: recall::ScoreKind) -> db::MemoryHit {
    db::MemoryHit {
        score_kind: kind.into(),
        ..hit(id, "s", 1.0, &[])
    }
}

/// The provider and the REAL embedding worker over one fake memory-db, with
/// `EmbedStub` answering `checkpoint`. The worker shares what it saw with the
/// provider (`Memory::with_space`); no cycle has run yet.
struct Vectors {
    memory: Memory,
    db: FakeDb,
    embed: EmbedStub,
    worker: Worker,
}

async fn vectors(checkpoint: &str) -> Vectors {
    let Rig { memory, db, .. } = rig().await;
    let embed = EmbedStub::answering(checkpoint, "m");
    let db_port = support::fake_db::serve(db.clone()).await.port();
    let embed_port = fake_embed::serve(embed.clone()).await;
    let worker = Worker::new(
        channel(db_port).await,
        CEILING,
        channel(embed_port).await,
        CEILING,
    );
    let memory = memory.with_space(worker.space());
    Vectors {
        memory,
        db,
        embed,
        worker,
    }
}

/// [`vectors`] after one idle cycle: the worker has seen `checkpoint` and
/// every row (none) is embedded under it.
async fn caught_up(checkpoint: &str) -> Vectors {
    let mut v = vectors(checkpoint).await;
    let cycle = v.worker.cycle().await;
    assert!(!cycle.failed, "{cycle:?}");
    v
}

async fn search(memory: &Memory, request: recall::SearchRequest) -> recall::SearchResponse {
    memory
        .search(Request::new(request))
        .await
        .expect("a search")
        .into_inner()
}

/// M20 criterion 1: `Search` with `Q` and `C2`, the checkpoint the worker
/// last saw, calls `SearchMemories` with `Q` and `C2`, and each
/// `Candidate.score_kind` is its hit's `score_kind` (`SCORE_KIND_UNSPECIFIED`
/// from an older memory-db read as `SCORE_KIND_BM25`).
#[tokio::test]
async fn a_matching_checkpoint_sends_the_vector_and_keeps_each_score_kind() {
    let v = caught_up(C2).await;
    v.db.search_answers(vec![
        hit_of_kind("yadgar:memory:a", recall::ScoreKind::Hybrid),
        hit_of_kind("yadgar:memory:b", recall::ScoreKind::Cosine),
        hit_of_kind("yadgar:memory:c", recall::ScoreKind::Bm25),
        hit_of_kind("yadgar:memory:d", recall::ScoreKind::Unspecified),
    ]);

    let answer = search(&v.memory, with_vector(C2)).await;

    let sent = v.db.searches();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].query_embedding, q());
    assert_eq!(sent[0].query_embedding_checkpoint_sha256, C2);
    let kinds: Vec<_> = answer.candidates.iter().map(|c| c.score_kind()).collect();
    assert_eq!(
        kinds,
        [
            recall::ScoreKind::Hybrid,
            recall::ScoreKind::Cosine,
            recall::ScoreKind::Bm25,
            recall::ScoreKind::Bm25,
        ]
    );
    assert!(!answer.partial);
}

/// M20 criterion 2: `Search` with `Q` and a checkpoint other than the one
/// the worker last saw from `embed` calls `SearchMemories` with an empty
/// `query_embedding` (and an empty checkpoint), and answers `partial = true`
/// with the BM25 arm's candidates (recall.proto, field 7).
#[tokio::test]
async fn another_checkpoint_drops_the_vector_and_answers_partial() {
    let v = caught_up(C1).await;
    v.db.search_answers(vec![hit("yadgar:memory:a", "s", 1.0, &[])]);

    let answer = search(&v.memory, with_vector(C2)).await;

    let sent = v.db.searches();
    assert!(sent[0].query_embedding.is_empty(), "{:?}", sent[0]);
    assert!(sent[0].query_embedding_checkpoint_sha256.is_empty());
    assert_eq!(answer.candidates.len(), 1, "the BM25 arm still answers");
    assert!(answer.partial);
}

/// M20 criterion 2, decided under ADR-1804: a `Memory` with no embedding
/// worker (no `embed.host`, ADR-1851 step 1) has seen no checkpoint, so no
/// query checkpoint matches it: the vector is dropped and the answer is
/// partial.
#[tokio::test]
async fn no_worker_means_no_checkpoint_matches() {
    let Rig { memory, db, .. } = rig().await;

    let answer = search(&memory, with_vector(C2)).await;

    assert!(db.searches()[0].query_embedding.is_empty());
    assert!(db.searches()[0]
        .query_embedding_checkpoint_sha256
        .is_empty());
    assert!(answer.partial);
}

/// M20 criterion 2: a worker that has not yet heard from `embed` has seen no
/// checkpoint either.
#[tokio::test]
async fn a_worker_that_has_not_heard_from_embed_matches_no_checkpoint() {
    let v = vectors(C2).await;

    let answer = search(&v.memory, with_vector(C2)).await;

    assert!(v.db.searches()[0].query_embedding.is_empty());
    assert!(answer.partial);
}

/// M20 criterion 3: `Search` with an empty `query_embedding` calls
/// `SearchMemories` with an empty one and answers `partial = false`, also
/// while a re-embed is in progress (the vector arm does not run, so it drops
/// nothing).
#[tokio::test]
async fn an_empty_query_embedding_is_never_partial() {
    let mut v = caught_up(C1).await;
    let id = v.db.seed_work("borrow");
    v.db.embedded_under(&id, C1);
    v.embed.switch_to(C2);
    assert!(!v.worker.cycle().await.failed, "the cycle that sees C2");

    let answer = search(&v.memory, borrow()).await;

    assert!(v.db.searches()[0].query_embedding.is_empty());
    assert!(v.db.searches()[0]
        .query_embedding_checkpoint_sha256
        .is_empty());
    assert!(!answer.partial);
}

/// M32 criterion 1 (yaadgaar #1440, ADR-1896): `Search` with `Q` and the
/// checkpoint the worker last saw, and memory-db answering
/// `stale_vectors = true`, answers `partial = true`. Some rows in the read set
/// carry another checkpoint, so the vector arm dropped them (ADR-1820
/// point 4). The vector still goes to memory-db.
#[tokio::test]
async fn stale_vectors_from_memory_db_make_the_answer_partial() {
    let v = caught_up(C2).await;
    v.db.search_answers(vec![hit("yadgar:memory:a", "s", 1.0, &[])]);
    v.db.search_stale(true);

    let answer = search(&v.memory, with_vector(C2)).await;

    assert_eq!(v.db.searches()[0].query_embedding, q());
    assert_eq!(v.db.searches()[0].query_embedding_checkpoint_sha256, C2);
    assert_eq!(answer.candidates.len(), 1);
    assert!(answer.partial, "memory-db said some rows are stale");
}

/// M32 criterion 2: memory-db answering `stale_vectors = false` gives
/// `partial = false`, even when the worker has just seen a checkpoint change
/// and rows it listed still carry the old one. memory-db's per-query answer
/// is the only source; the worker holds no re-embed flag.
#[tokio::test]
async fn no_stale_vectors_is_not_partial_after_a_checkpoint_change() {
    let mut v = caught_up(C1).await;
    let a = v.db.seed_work("borrow a");
    v.db.embedded_under(&a, C1);
    v.embed.switch_to(C2);
    assert!(!v.worker.cycle().await.failed, "the cycle that sees C2");
    v.db.search_stale(false);

    let answer = search(&v.memory, with_vector(C2)).await;

    assert_eq!(v.db.searches()[0].query_embedding, q());
    assert!(!answer.partial, "memory-db said no row is stale");
}

/// M32 criterion 2, the backlog case: a worker that boots into more new rows
/// than one page holds still has a backlog after its first cycle. Rows with no
/// vector are not stale (ADR-1639), and memory-db answers
/// `stale_vectors = false`, so the answer is `partial = false`.
#[tokio::test]
async fn no_stale_vectors_is_not_partial_with_a_backlog_of_new_rows() {
    let mut v = vectors(C2).await;
    for n in 0..=MAX_BATCH_TEXTS {
        v.db.seed_work(&format!("borrow {n}"));
    }
    let cycle = v.worker.cycle().await;
    assert_eq!(cycle.listed, MAX_BATCH_TEXTS, "a full page: {cycle:?}");
    v.db.search_stale(false);

    let answer = search(&v.memory, with_vector(C2)).await;

    assert_eq!(v.db.searches()[0].query_embedding_checkpoint_sha256, C2);
    assert!(!answer.partial, "new rows with no vector are not stale");
}

/// M32 criterion 3: `Search` with `Q` and a checkpoint other than the one the
/// worker last saw still sends an empty `query_embedding` and answers
/// `partial = true` (M20), whatever `stale_vectors` says.
#[tokio::test]
async fn another_checkpoint_is_partial_whatever_stale_vectors_says() {
    let v = caught_up(C1).await;
    v.db.search_stale(false);

    let answer = search(&v.memory, with_vector(C2)).await;

    assert!(v.db.searches()[0].query_embedding.is_empty());
    assert!(v.db.searches()[0]
        .query_embedding_checkpoint_sha256
        .is_empty());
    assert!(answer.partial);
}

/// M32 criterion 4: `Search` with an empty `query_embedding` answers
/// `partial = false`, and `stale_vectors` is not read: memory-db answering
/// `true` does not change it (memory.proto says it answers `false` there).
#[tokio::test]
async fn an_empty_query_embedding_does_not_read_stale_vectors() {
    let v = caught_up(C2).await;
    v.db.search_stale(true);

    let answer = search(&v.memory, borrow()).await;

    assert!(v.db.searches()[0].query_embedding.is_empty());
    assert!(!answer.partial, "no vector arm ran");
}

/// M20 criterion 5 (ADR-1639): a memory with no vector that matches
/// `query_text` is a BM25 hit, and it is returned as a `Candidate` when the
/// query carries a vector.
#[tokio::test]
async fn a_memory_with_no_vector_is_still_a_candidate() {
    let v = caught_up(C2).await;
    let id = v.db.seed_work("borrow, not embedded yet");
    v.db.search_answers(vec![hit_of_kind(&id, recall::ScoreKind::Bm25)]);

    let answer = search(&v.memory, with_vector(C2)).await;

    assert!(v.db.embedding_of(&id).is_none(), "no vector");
    assert_eq!(answer.candidates.len(), 1);
    assert_eq!(answer.candidates[0].urn, id);
    assert_eq!(answer.candidates[0].score_kind(), recall::ScoreKind::Bm25);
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

/// ADR-1919 (2) (yaadgaar 1163): memory-db too slow and the CALLER's deadline
/// (300 ms) smaller than the ceiling (14 s): the caller's own deadline cut the
/// call, so `Search` passes the cut through as `DEADLINE_EXCEEDED`, not a
/// partial answer.
#[tokio::test]
async fn a_cut_by_the_callers_deadline_passes_through_as_deadline_exceeded() {
    let db = support::fake_db::FakeDb::default();
    db.hold_searches();
    let (memory, _stub) = memory_with_ceiling(&db, CEILING).await;
    let mut request = Request::new(borrow());
    request.set_timeout(Duration::from_millis(300));

    let refused = memory
        .search(request)
        .await
        .expect_err("the caller's own deadline cut the call");

    assert_eq!(db.searches().len(), 1, "the call reached memory-db");
    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
}

/// ADR-1919 (2): less than dial's margin left (30 ms < 50 ms): dial refuses
/// before the call, and `Search` passes that through as `DEADLINE_EXCEEDED`.
/// memory-db is never called.
#[tokio::test]
async fn dials_refusal_below_the_margin_passes_through_as_deadline_exceeded() {
    let Rig { memory, db, .. } = rig().await;
    let mut request = Request::new(borrow());
    request.set_timeout(Duration::from_millis(30));

    let refused = memory
        .search(request)
        .await
        .expect_err("no time is left for memory-db");

    assert!(db.searches().is_empty(), "memory-db was not called");
    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
}

/// ADR-1919 (2): memory-db ANSWERED `DEADLINE_EXCEEDED` under a caller
/// deadline smaller than the ceiling. That is an upstream answer, not a cut by
/// the caller's deadline, so the answer stays OK, empty and partial.
#[tokio::test]
async fn a_memory_db_deadline_under_a_callers_deadline_is_still_partial() {
    let Rig { memory, db, .. } = rig().await;
    db.fail("SearchMemories", Code::DeadlineExceeded, "too slow");
    let mut request = Request::new(borrow());
    request.set_timeout(Duration::from_secs(2));

    let answer = memory
        .search(request)
        .await
        .expect("an upstream DEADLINE_EXCEEDED is a partial answer")
        .into_inner();

    assert!(answer.candidates.is_empty());
    assert!(answer.partial);
}

/// ADR-1919 (2): the ceiling (300 ms) smaller than the caller's deadline
/// (5 s): memory's own ceiling cut the call, so the answer stays OK, empty and
/// partial even though the caller set a deadline.
#[tokio::test]
async fn a_ceiling_cut_under_a_longer_callers_deadline_is_partial() {
    let db = support::fake_db::FakeDb::default();
    db.hold_searches();
    let (memory, _stub) = memory_with_ceiling(&db, Duration::from_millis(300)).await;
    let mut request = Request::new(borrow());
    request.set_timeout(Duration::from_secs(5));

    let answer = memory
        .search(request)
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
