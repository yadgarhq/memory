//! The D51 contract test (tag S7, plans/the-memory-module.md M5): memory does
//! not ship without it.
//!
//! `assert_unknown_tag_proposed` writes a record through memory's OWN write
//! path with a fresh unknown tag, then asserts that `ResolveTags` received
//! that tag as a writing call with a key starting `memory:`, that the write's
//! response carries it as PROPOSED with the id the stub answered, and
//! (ADR-1796) that `read_back`, through memory's OWN `ReadMemory`, returns
//! exactly the ids the stub answered and no submitted string.

mod support;

use support::fake_db::{memory_over, FakeDb};
use tonic::Request;
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::service::Memory;
use yadgar_tag_contract::{assert_unknown_tag_proposed, Resolved, Target};

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        ..Default::default()
    })
}

fn key(k: &str) -> Option<common::Idempotency> {
    Some(common::Idempotency { key: k.to_string() })
}

fn resolved(tags: &[yadgar_memory::pb::yadgar::tag::v1::ResolvedTag]) -> Vec<Resolved> {
    tags.iter()
        .map(|t| Resolved::from_message(t).expect("a ResolvedTag decodes"))
        .collect()
}

/// The record's stored tag ids, read through `ReadMemory`.
async fn read_back(memory: Memory, id: String) -> Result<Vec<String>, tonic::Status> {
    let answer = memory
        .read_memory(Request::new(api::ReadMemoryRequest { scope: scope(), id }))
        .await?
        .into_inner();
    Ok(answer.memory.map(|m| m.tags).unwrap_or_default())
}

/// M5: `assert_unknown_tag_proposed("memory", create, read_back)` passes.
#[tokio::test]
async fn a_create_meets_the_d51_contract() {
    let db = FakeDb::default();
    assert_unknown_tag_proposed(
        "memory",
        |target: Target| {
            let db = db.clone();
            async move {
                let memory = memory_over(&db, &target.endpoint).await;
                let answer = memory
                    .create_memory(Request::new(api::CreateMemoryRequest {
                        idempotency: key("k1"),
                        scope: scope(),
                        content: "the body".into(),
                        tags: vec!["decision".into(), target.tag.clone()],
                        ..Default::default()
                    }))
                    .await?
                    .into_inner();
                let id = answer.meta.map(|m| m.id).unwrap_or_default();
                Ok::<_, tonic::Status>(((memory, id), resolved(&answer.tags)))
            }
        },
        |(memory, id)| read_back(memory, id),
    )
    .await;
}

/// M5: the same helper over `EditMemory` with mask `["tags"]` passes.
#[tokio::test]
async fn a_tags_edit_meets_the_d51_contract() {
    let db = FakeDb::default();
    let id = db.seed(&[]);
    assert_unknown_tag_proposed(
        "memory",
        |target: Target| {
            let db = db.clone();
            async move {
                let memory = memory_over(&db, &target.endpoint).await;
                let answer = memory
                    .edit_memory(Request::new(api::EditMemoryRequest {
                        idempotency: key("k1"),
                        scope: scope(),
                        id: id.clone(),
                        expect_version: 1,
                        tags: vec![target.tag.clone()],
                        update_mask: Some(prost_types::FieldMask {
                            paths: vec!["tags".into()],
                        }),
                        ..Default::default()
                    }))
                    .await?
                    .into_inner();
                Ok::<_, tonic::Status>(((memory, id), resolved(&answer.tags)))
            }
        },
        |(memory, id)| read_back(memory, id),
    )
    .await;
}
