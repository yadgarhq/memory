//! A read that names more than 500 distinct tag ids makes `ceil(n/500)`
//! `BatchGetTags` calls (D9; yaadgaar 1166; #1151 item 3). tag refuses a call
//! of more than 500 ids with `INVALID_ARGUMENT` (`tag.proto`), so one call per
//! read would fail open with no names for such a read. ADR-1799's fail-open
//! rule is unchanged.

mod support;

use std::time::Duration;

use support::fake_db::{memory_over, rig, FakeDb, Rig};
use support::fake_tag::FakeTag;
use tonic::Request;
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("yadgar:tag:{i:05}")).collect()
}

fn read(id: &str) -> Request<api::ReadMemoryRequest> {
    Request::new(api::ReadMemoryRequest {
        scope: Some(common::Scope {
            user_id: "yadgar:user:0193-the-caller".into(),
            project_id: "yadgar:project:0193-the-project".into(),
            request_id: "req-1".into(),
            ..Default::default()
        }),
        id: id.into(),
    })
}

async fn read_with(tags: &[String], fake: &FakeTag) -> api::ReadMemoryResponse {
    let db = FakeDb::default();
    let refs: Vec<&str> = tags.iter().map(String::as_str).collect();
    let id = db.seed(&refs);
    let memory = memory_over(&db, &fake.serve().await).await;
    memory
        .read_memory(read(&id))
        .await
        .expect("a read fails open")
        .into_inner()
}

/// The call count per tag count: 500 is one call, 501 and 1000 are two, 1001
/// is three. Each call holds at most 500 ids.
#[tokio::test]
async fn a_read_makes_one_call_per_500_ids() {
    for (n, calls) in [(1, 1), (500, 1), (501, 2), (1000, 2), (1001, 3)] {
        let fake = FakeTag::default();
        let answer = read_with(&ids(n), &fake).await;

        let sizes: Vec<usize> = fake.batch_ids().iter().map(Vec::len).collect();
        assert_eq!(sizes.len(), calls, "{n} ids: calls, sizes {sizes:?}");
        assert!(sizes.iter().all(|s| (1..=500).contains(s)), "{sizes:?}");
        assert_eq!(sizes.iter().sum::<usize>(), n, "every id is sent once");
        assert!(answer.warnings.is_empty(), "{n} ids: {:?}", answer.warnings);
    }
}

/// The merged answer is the union of the chunks' rows, in the order of the
/// ids as the read first met them, and the chunks hold consecutive ids.
#[tokio::test]
async fn the_merged_answer_keeps_the_ids_order() {
    let all = ids(1001);
    let fake = FakeTag::default();
    let answer = read_with(&all, &fake).await;

    let sent: Vec<String> = fake.batch_ids().concat();
    assert_eq!(sent, all, "chunks are consecutive slices of the id order");
    let got: Vec<String> = answer
        .tag_rows
        .iter()
        .map(|t| t.meta.as_ref().expect("a row has meta").id.clone())
        .collect();
    assert_eq!(got, all, "one row per id, in order, none twice");
}

/// A repeated id is sent once: 600 distinct ids stored twice over are 2
/// calls, not 3.
#[tokio::test]
async fn a_repeated_id_is_not_counted_twice() {
    let mut tags = ids(600);
    tags.extend(ids(600));
    let fake = FakeTag::default();
    read_with(&tags, &fake).await;

    let sizes: Vec<usize> = fake.batch_ids().iter().map(Vec::len).collect();
    assert_eq!(sizes, [500, 100]);
}

/// A failed chunk fails open (ADR-1799): OK, the ids, no rows, one warning.
/// No later chunk is sent, and the rows an earlier chunk returned are not
/// kept, so a read never shows a half-named page without saying so.
#[tokio::test]
async fn a_failed_chunk_fails_open() {
    for failing in [1, 2] {
        let fake = FakeTag::default().fail_batch_call(failing);
        let all = ids(1001);
        let answer = read_with(&all, &fake).await;

        assert_eq!(answer.memory.expect("the memory").tags, all);
        assert!(answer.tag_rows.is_empty(), "no rows after a failed chunk");
        assert_eq!(answer.warnings, ["TAG_NAMES_UNAVAILABLE: UNAVAILABLE"]);
        assert_eq!(
            fake.batch_ids().len(),
            failing,
            "no chunk after the failure"
        );
    }
}

/// Against the D51 stub, which fronts the real `Tag` and refuses more than
/// 500 ids: a read of 1000 ids is answered with no warning.
#[tokio::test]
async fn the_real_tag_accepts_every_chunk() {
    let Rig { memory, db, stub } = rig().await;
    let all = ids(1000);
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let id = db.seed(&refs);

    let answer = memory
        .read_memory(read(&id))
        .await
        .expect("a valid read")
        .into_inner();

    assert!(answer.warnings.is_empty(), "{:?}", answer.warnings);
    assert_eq!(stub.batch_get_calls().len(), 2);
}

/// The chunks share the caller's one deadline: each call carries a
/// `grpc-timeout` no larger than the caller's, and never grows.
#[tokio::test]
async fn the_chunks_share_the_callers_deadline() {
    let fake = FakeTag::default().delay(Duration::from_millis(150));
    let db = FakeDb::default();
    let all = ids(1001);
    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
    let id = db.seed(&refs);
    let memory = memory_over(&db, &fake.serve().await).await;
    let mut request = read(&id);
    request.set_timeout(Duration::from_secs(2));

    memory.read_memory(request).await.expect("a read");

    let times: Vec<Duration> = fake
        .calls()
        .iter()
        .map(|c| c.2.expect("a grpc-timeout"))
        .collect();
    assert_eq!(times.len(), 3);
    assert!(times[0] <= Duration::from_secs(2), "{times:?}");
    assert!(times[1] < times[0] && times[2] < times[1], "{times:?}");
}
