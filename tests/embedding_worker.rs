//! The embedding worker (plans/the-memory-module.md M19; ADR-1639; MO5 (a),
//! MO16 (a); yaadgaar #1011, and #1345 for the byte cap).
//!
//! `EmbedStub` is an in-process `EmbedService`; `DbStub` (the stateful fake
//! `memory-db`, `support::fake_db::FakeDb`) records memory-db calls. The
//! REAL worker runs one `cycle()` at a time over both, on loopback.

mod support;

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use support::fake_db::{channel, loopback, rig, FakeDb, Rig, CEILING};
use support::fake_embed::{self, EmbedStub};
use support::tls::{pki, TempPem};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Code, Request};
use yadgar_memory::embedding::{Seen, Worker, FAILED, MAX_BATCH_BYTES, MAX_BATCH_TEXTS};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::embed::v1::EmbedKind;
use yadgar_memory::pb::yadgar::memory::v1::memory_db_service_server::MemoryDbServiceServer;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::upstream::{UpstreamTls, MEMORY_DB};

const C1: &str = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
const C2: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const MODEL: &str = "m";

/// The worker over `db` (cleartext, as `main` dials it with TLS off) and a
/// stub `embed` answering with `stub`'s checkpoint and model.
async fn worker_over(db: &FakeDb, stub: &EmbedStub) -> Worker {
    let db_port = support::fake_db::serve(db.clone()).await.port();
    let embed_port = fake_embed::serve(stub.clone()).await;
    Worker::new(
        channel(db_port).await,
        CEILING,
        channel(embed_port).await,
        CEILING,
    )
}

/// Given `DbStub` holding three rows of work and `EmbedStub` answering with
/// checkpoint `C2` and model `m`, when one worker cycle runs, then
/// `EmbedStub` receives one `Embed(EMBED_KIND_DOCUMENT, [the three texts])`,
/// and `DbStub` receives three `SetEmbedding` calls, each with `C2`, `m` and
/// the row's version as `for_version`.
///
/// The worker has read the checkpoint before (an idle cycle), so the cycle
/// under test makes exactly one `Embed` call, that one.
#[tokio::test]
async fn one_cycle_embeds_three_rows_in_one_document_call_and_sets_each() {
    let db = FakeDb::default();
    let stub = EmbedStub::answering(C2, MODEL);
    let mut worker = worker_over(&db, &stub).await;
    assert!(!worker.cycle().await.failed, "the idle cycle");
    let ids: Vec<String> = ["text of a", "text of b", "text of c"]
        .iter()
        .map(|t| db.seed_work(t))
        .collect();
    let before = stub.calls().len();

    let cycle = worker.cycle().await;

    assert!(!cycle.failed, "{cycle:?}");
    let calls = stub.calls().split_off(before);
    assert_eq!(calls.len(), 1, "exactly one Embed call: {calls:?}");
    assert_eq!(calls[0].kind(), EmbedKind::Document);
    assert_eq!(calls[0].texts, ["text of a", "text of b", "text of c"]);
    let sets = db.set_embeddings();
    assert_eq!(sets.len(), 3, "{sets:?}");
    for (set, id) in sets.iter().zip(&ids) {
        assert_eq!(&set.id, id);
        assert_eq!(set.checkpoint_sha256, C2);
        assert_eq!(set.model, MODEL);
        assert_eq!(set.for_version, 1, "the row's version");
        assert_eq!(set.embedding.len(), fake_embed::DIMENSIONS);
    }
}

/// A cold worker knows no checkpoint, and `ListEmbeddingWork` refuses an
/// empty one, so its first cycle reads it with one probe `Embed` (a QUERY of
/// one fixed text) before the DOCUMENT call; later cycles take it from each
/// answer.
#[tokio::test]
async fn a_cold_worker_probes_once_then_embeds() {
    let db = FakeDb::default();
    db.seed_work("a");
    let stub = EmbedStub::answering(C2, MODEL);
    let mut worker = worker_over(&db, &stub).await;

    assert!(!worker.cycle().await.failed);

    let calls = stub.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert_eq!(calls[0].kind(), EmbedKind::Query);
    assert_eq!(calls[0].texts, [yadgar_memory::embedding::PROBE_TEXT]);
    assert_eq!(calls[1].kind(), EmbedKind::Document);
    assert_eq!(db.embedding_work_lists()[0].checkpoint_sha256, C2);
}

/// Given `EmbedStub` answering `UNAVAILABLE`, when a cycle runs, then `DbStub`
/// receives no `SetEmbedding`, `yadgar_memory_embed_failed_total` rises by 1,
/// and the next cycle asks for the same work again. The recorder is
/// thread-local, so the runtime is current-thread.
#[test]
fn an_unavailable_embed_sets_nothing_counts_once_and_the_next_cycle_asks_again() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let failed = || {
        snapshotter
            .snapshot()
            .into_vec()
            .into_iter()
            .find(|(k, ..)| k.kind() == MetricKind::Counter && k.key().name() == FAILED)
            .map_or(0, |(.., v)| match v {
                DebugValue::Counter(n) => n,
                other => panic!("{FAILED} is not a counter: {other:?}"),
            })
    };
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let db = FakeDb::default();
            let stub = EmbedStub::answering(C2, MODEL);
            let mut worker = worker_over(&db, &stub).await;
            // The worker has read the checkpoint once (an idle cycle).
            assert!(!worker.cycle().await.failed);
            let ids: Vec<String> = ["a", "b", "c"].iter().map(|t| db.seed_work(t)).collect();
            stub.fail(Code::Unavailable);
            let before = failed();
            let lists_before = db.embedding_work_lists().len();

            let cycle = worker.cycle().await;

            assert!(cycle.failed, "{cycle:?}");
            assert!(db.set_embeddings().is_empty(), "{:?}", db.set_embeddings());
            assert_eq!(failed(), before + 1, "{FAILED} rises by 1");
            let asked = stub.document_batches();
            assert_eq!(asked, vec![vec!["a", "b", "c"]], "{asked:?}");

            worker.cycle().await;

            let lists = db.embedding_work_lists();
            assert_eq!(lists.len(), lists_before + 2, "{lists:?}");
            assert_eq!(lists[lists.len() - 1].checkpoint_sha256, C2);
            let asked = stub.document_batches();
            assert_eq!(asked.len(), 2, "{asked:?}");
            assert_eq!(asked[1], asked[0], "the same work, asked again");
            assert!(db.set_embeddings().is_empty());
            assert!(ids.iter().all(|id| db.embedding_of(id).is_none()));
        })
    });
}

/// Given `EmbedStub` switching from `C1` to `C2`, when cycles run, then
/// `ListEmbeddingWork` is called with `C2`, and every row stored under `C1` is
/// re-embedded with `C2`.
#[tokio::test]
async fn a_model_change_re_embeds_every_row_stored_under_the_old_checkpoint() {
    let db = FakeDb::default();
    let stub = EmbedStub::answering(C1, MODEL);
    let ids: Vec<String> = ["a", "b", "c"].iter().map(|t| db.seed_work(t)).collect();
    let mut worker = worker_over(&db, &stub).await;
    assert!(!worker.cycle().await.failed);
    assert!(ids
        .iter()
        .all(|id| db.embedding_of(id).unwrap().checkpoint == C1));

    stub.switch_to(C2);
    for _ in 0..3 {
        assert!(!worker.cycle().await.failed);
    }

    assert!(
        db.embedding_work_lists()
            .iter()
            .any(|l| l.checkpoint_sha256 == C2),
        "{:?}",
        db.embedding_work_lists()
    );
    for id in &ids {
        assert_eq!(db.embedding_of(id).unwrap().checkpoint, C2, "{id}");
    }
    assert_eq!(worker.checkpoint(), Some(C2));
}

/// M32 criterion 5 (yaadgaar #1440, ADR-1896): the `Space` the worker shares
/// with `Search` holds the last-seen checkpoint and nothing else. Across a
/// checkpoint change, and with rows still on the old checkpoint, it holds
/// only the new checkpoint: no re-embed flag (memory-db's `stale_vectors`
/// replaces it).
#[tokio::test]
async fn the_space_holds_only_the_last_seen_checkpoint() {
    let db = FakeDb::default();
    let stub = EmbedStub::answering(C1, MODEL);
    let id = db.seed_work("a");
    let mut worker = worker_over(&db, &stub).await;
    assert!(!worker.cycle().await.failed);
    assert_eq!(
        worker.space().seen(),
        Seen {
            checkpoint: Some(C1.into())
        }
    );

    stub.switch_to(C2);
    db.fail("SetEmbedding", Code::Unavailable, "memory-db is restarting");
    worker.cycle().await;
    worker.cycle().await;

    assert_eq!(db.embedding_of(&id).unwrap().checkpoint, C1, "still old");
    assert_eq!(
        worker.space().seen(),
        Seen {
            checkpoint: Some(C2.into())
        }
    );
}

/// Given `SetEmbedding` answering `written = false`, then the worker moves on
/// and does not retry that row in the same cycle.
#[tokio::test]
async fn written_false_moves_on_and_is_not_retried_in_the_same_cycle() {
    let db = FakeDb::default();
    let ids: Vec<String> = ["a", "b", "c"].iter().map(|t| db.seed_work(t)).collect();
    db.move_on(&ids[0]);
    let stub = EmbedStub::answering(C2, MODEL);
    let mut worker = worker_over(&db, &stub).await;

    let cycle = worker.cycle().await;

    let sets: Vec<String> = db.set_embeddings().into_iter().map(|s| s.id).collect();
    assert_eq!(sets, ids, "one SetEmbedding per row, none repeated");
    assert_eq!(db.embedding_work_lists().len(), 1, "no second list");
    assert_eq!(stub.document_batches().len(), 1, "no second embed");
    assert_eq!((cycle.written, cycle.not_written), (2, 1), "{cycle:?}");
    assert!(db.embedding_of(&ids[1]).is_some() && db.embedding_of(&ids[2]).is_some());
}

/// Given a cycle, then every `ListEmbeddingWork` and `SetEmbedding` call
/// carries a `Scope` with no user id and the cycle's `request_id` (MO16 (a)).
#[tokio::test]
async fn every_db_call_carries_a_scope_with_no_user_and_the_cycles_request_id() {
    let db = FakeDb::default();
    for t in ["a", "b"] {
        db.seed_work(t);
    }
    let stub = EmbedStub::answering(C2, MODEL);
    let mut worker = worker_over(&db, &stub).await;

    let first = worker.cycle().await;
    let calls_first = db.calls();
    db.seed_work("c");
    let second = worker.cycle().await;

    assert!(!first.request_id.is_empty());
    assert_ne!(first.request_id, second.request_id, "one id per cycle");
    let scopes = |from: usize, to: usize| -> Vec<common::Scope> {
        db.seen()[from..to]
            .iter()
            .filter_map(|s| match s {
                support::fake_db::Seen::EmbeddingWork(r) => r.scope.clone(),
                support::fake_db::Seen::SetEmbedding(r) => r.scope.clone(),
                _ => None,
            })
            .collect()
    };
    for (scopes, cycle, calls) in [
        (scopes(0, calls_first), &first, calls_first),
        (
            scopes(calls_first, db.calls()),
            &second,
            db.calls() - calls_first,
        ),
    ] {
        assert_eq!(scopes.len(), calls, "every call carries a Scope");
        for scope in scopes {
            assert_eq!(scope.user_id, "", "no user id");
            assert_eq!(scope.request_id, cycle.request_id);
        }
    }
    for call in stub.calls() {
        let scope = call.scope.expect("embed refuses an absent Scope");
        assert_eq!(scope.user_id, "");
    }
}

/// ... over `memory`'s client certificate (MO16 (a)): the worker dials
/// memory-db through the `MEMORY_DB_*` transport `main` builds, so every
/// `ListEmbeddingWork` and `SetEmbedding` arrives with memory's client leaf.
#[tokio::test]
async fn every_db_call_arrives_over_memorys_client_certificate() {
    let p = pki();
    let leaf = p.leaf("memory-caller");
    let (ca, cert, key) = (
        TempPem::with(&p.ca_pem),
        TempPem::with(&leaf.cert_pem),
        TempPem::with(&leaf.key_pem),
    );
    let db = FakeDb::default();
    db.seed_work("a");
    let (listener, addr) = loopback().await;
    let server_tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(&p.cert_pem, &p.key_pem))
        .client_ca_root(Certificate::from_pem(&p.ca_pem));
    let served = db.clone();
    tokio::spawn(async move {
        let _ = Server::builder()
            .tls_config(server_tls)
            .expect("server TLS")
            .add_service(MemoryDbServiceServer::new(served))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    let vars = [
        ("MEMORY_DB_TLS_ENABLED", "1".to_string()),
        ("MEMORY_DB_TLS_CA_FILE", ca.0.display().to_string()),
        ("MEMORY_DB_TLS_DOMAIN", "localhost".to_string()),
        (
            "MEMORY_DB_TLS_CLIENT_CERT_FILE",
            cert.0.display().to_string(),
        ),
        ("MEMORY_DB_TLS_CLIENT_KEY_FILE", key.0.display().to_string()),
    ];
    let tls = UpstreamTls::from_lookup(MEMORY_DB, |k| {
        vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
    })
    .expect("a complete configuration")
    .expect("TLS is on");
    let db_channel =
        yadgar_memory::upstream::connect("127.0.0.1", addr.port(), Some(&tls), CEILING)
            .await
            .expect("a TLS dial");
    let stub = EmbedStub::answering(C2, MODEL);
    let embed = channel(fake_embed::serve(stub.clone()).await).await;
    let mut worker = Worker::new(db_channel, CEILING, embed, CEILING);

    let cycle = worker.cycle().await;

    assert!(!cycle.failed, "{cycle:?}");
    let peers = db.embedding_peers();
    assert_eq!(peers.len(), 2, "one list and one set: {:?}", db.seen());
    for peer in peers {
        assert_eq!(peer.as_deref(), Some(leaf.cert_der.as_slice()));
    }
}

/// Given `EmbedStub` answering `UNAVAILABLE`, when `CreateMemory` and
/// `EditMemory` run, then both return OK, and the write path makes no `Embed`
/// call (ADR-1639: an unavailable embed never fails or blocks a write).
///
/// A worker cycle runs over the same memory-db at the same time and fails on
/// `embed`; the writes still answer OK, and no `Embed` call carries the
/// writes' `request_id`.
#[tokio::test]
async fn an_unavailable_embed_never_fails_or_blocks_create_or_edit() {
    let Rig { memory, db, .. } = rig().await;
    db.seed_work("an earlier memory");
    let stub = EmbedStub::answering(C2, MODEL);
    stub.fail(Code::Unavailable);
    let mut worker = worker_over(&db, &stub).await;
    let scope = Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        request_id: "req-m19".into(),
        ..Default::default()
    });

    let writes = async {
        let created = memory
            .create_memory(Request::new(api::CreateMemoryRequest {
                idempotency: Some(common::Idempotency { key: "k1".into() }),
                scope: scope.clone(),
                content: "the body".into(),
                ..Default::default()
            }))
            .await
            .expect("CreateMemory is OK with embed down")
            .into_inner();
        let id = created.meta.expect("a meta").id;
        memory
            .edit_memory(Request::new(api::EditMemoryRequest {
                idempotency: Some(common::Idempotency { key: "k2".into() }),
                scope,
                id,
                expect_version: 1,
                content: "a new body".into(),
                update_mask: Some(prost_types::FieldMask {
                    paths: vec!["content".into()],
                }),
                ..Default::default()
            }))
            .await
            .expect("EditMemory is OK with embed down");
    };
    let (cycle, ()) = tokio::join!(worker.cycle(), writes);

    assert!(cycle.failed, "embed is down: {cycle:?}");
    assert!(!stub.calls().is_empty(), "the worker did call embed");
    for call in stub.calls() {
        let scope = call.scope.expect("a Scope");
        assert_ne!(
            scope.request_id, "req-m19",
            "a write called embed: {scope:?}"
        );
    }
}

/// #1345: given `DbStub` returning one ~4 MiB text and three small ones, when
/// a cycle runs, then `EmbedStub` receives more than one `Embed` call, none
/// above the byte cap, and all four rows get `SetEmbedding`.
#[tokio::test]
async fn a_four_mib_text_is_sent_alone_under_the_byte_cap() {
    let db = FakeDb::default();
    // Over one call's room alone, yet the whole ListEmbeddingWork answer
    // stays under memory-db's 4,194,304-byte answer cap (proto#161).
    let big = "x".repeat(4_150_000);
    let ids = [
        db.seed_work("small one"),
        db.seed_work(&big),
        db.seed_work("small two"),
        db.seed_work("small three"),
    ];
    let stub = EmbedStub::answering(C2, MODEL);
    let mut worker = worker_over(&db, &stub).await;

    let cycle = worker.cycle().await;

    assert!(!cycle.failed, "{cycle:?}");
    let documents: Vec<_> = stub
        .calls()
        .into_iter()
        .filter(|c| c.kind() == EmbedKind::Document)
        .collect();
    assert!(documents.len() > 1, "{} DOCUMENT calls", documents.len());
    for call in &documents {
        let bytes = prost::Message::encoded_len(call);
        assert!(bytes <= MAX_BATCH_BYTES, "an Embed call of {bytes} bytes");
        assert!(call.texts.len() <= MAX_BATCH_TEXTS);
    }
    let sent: usize = documents.iter().map(|c| c.texts.len()).sum();
    assert_eq!(sent, 4, "each row's text is sent once");
    let set: Vec<String> = db.set_embeddings().into_iter().map(|s| s.id).collect();
    assert_eq!(set.len(), 4, "{set:?}");
    assert!(ids.iter().all(|id| set.contains(id)));
    // The big text is cut to the longest UTF-8 prefix that fits, never
    // dropped: embed cuts at the model's sequence limit anyway.
    let cut = documents
        .iter()
        .flat_map(|c| c.texts.iter())
        .find(|t| t.starts_with("xxx"))
        .expect("the big row was sent");
    assert!(cut.len() < big.len() && big.starts_with(cut.as_str()));
}
