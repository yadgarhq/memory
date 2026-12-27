//! **`write-caller` IS REFUSED ON EVERY `MemoryService` VERB** (yaadgaar
//! #1289; option (a), taken under ADR-1804).
//!
//! `write` reaches this port for `WriteSinkService.ApplyQueuedWrite`, and
//! `service::routes` serves `MemoryService` on the same port. Without this
//! gate a `write` pod could call `CreateMemory`, `EditMemory` or
//! `RemoveMemory` with any `Scope`, and the seal would never run.
//!
//! Every case stands up the REAL routes on a TLS listener (`support::tls`),
//! so the caller's name reaches the gate from a verified handshake, through
//! the trait method a network caller reaches. Each request is VALID, so a
//! gate placed after an upstream call would let that call reach the fake
//! memory-db or the tag stub, and the `no upstream call` assertion fails.
//!
//! `service::routes` also serves `RetrievalProviderService` on the port, so
//! `Search` refuses `write-caller` too: otherwise a `write` pod could search
//! any owner's memories with a forged `Scope`.
//!
//! `SubmitMemory` (gateway only, QU7), `AdjustHeat` and `ListHeatTargets`
//! (heat only, ADR-1834) already refused `write-caller`; their cases are here
//! so that every non-sink verb is proved in one place.
//!
//! The other side of the gate: a `gateway-caller` leaf and a connection with
//! no name (`clientAuth: off`) still pass, on one write verb and one read
//! verb.

mod support;

use support::fake_db::{rig, Rig};
use support::tls::{pki, serve_tls, Leaf, Pki, TempPem, SERVED_NAME};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};
use tonic::Code;
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_client::MemoryServiceClient;
use yadgar_memory::pb::yadgar::recall::v1 as recall;
use yadgar_memory::pb::yadgar::recall::v1::retrieval_provider_service_client::RetrievalProviderServiceClient;
use yadgar_memory::service::{GATEWAY_CALLER, WRITE_CALLER};

fn key() -> Option<common::Idempotency> {
    Some(common::Idempotency { key: "k1".into() })
}

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-owner".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        request_id: "req-1289".into(),
        ..Default::default()
    })
}

fn create() -> api::CreateMemoryRequest {
    api::CreateMemoryRequest {
        idempotency: key(),
        scope: scope(),
        content: "the body".into(),
        tags: vec!["decision".into()],
        ..Default::default()
    }
}

fn read(id: &str) -> api::ReadMemoryRequest {
    api::ReadMemoryRequest {
        scope: scope(),
        id: id.into(),
    }
}

/// A client of the routes on `port`, presenting `leaf` (none: no
/// certificate).
async fn client(port: u16, p: &Pki, leaf: Option<&Leaf>) -> MemoryServiceClient<Channel> {
    MemoryServiceClient::new(channel(port, p, leaf).await)
}

/// A TLS channel to the routes on `port`, presenting `leaf` (none: no
/// certificate).
async fn channel(port: u16, p: &Pki, leaf: Option<&Leaf>) -> Channel {
    let mut tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&p.ca_pem))
        .domain_name(SERVED_NAME);
    if let Some(leaf) = leaf {
        tls = tls.identity(Identity::from_pem(&leaf.cert_pem, &leaf.key_pem));
    }
    Endpoint::from_shared(format!("https://127.0.0.1:{port}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .expect("a TLS connection")
}

/// A rig with one seeded row, its routes on a `required` listener, and a
/// client that presents a leaf named `cn`. Answers the seeded id.
async fn as_leaf(cn: &str) -> (Rig, MemoryServiceClient<Channel>, String, [TempPem; 3]) {
    let r = rig().await;
    let id = r.db.seed(&[]);
    let p = pki();
    let (port, pems) = serve_tls(r.memory.clone(), &p, "required").await;
    let c = client(port, &p, Some(&p.leaf(cn))).await;
    (r, c, id, pems)
}

/// The refusal every write-caller case expects: PERMISSION_DENIED naming
/// `write-caller`, and NO call to memory-db or to tag.
fn assert_refused<T: std::fmt::Debug>(r: &Rig, verb: &str, answer: Result<T, tonic::Status>) {
    let refused = answer.expect_err(verb);
    assert_eq!(
        refused.code(),
        Code::PermissionDenied,
        "{verb}: {refused:?}"
    );
    assert!(
        refused.message().contains("write-caller"),
        "{verb}: {refused:?}"
    );
    assert_eq!(r.db.calls(), 0, "{verb}: memory-db was called");
    assert!(
        r.stub.calls().is_empty(),
        "{verb}: tag was called: {:?}",
        r.stub.calls()
    );
}

// ---------------------------------------------------------------------------
// write-caller: refused on every verb, before any upstream call.

#[tokio::test]
async fn write_caller_is_refused_on_create_memory() {
    let (r, mut c, ..) = as_leaf(WRITE_CALLER).await;
    let answer = c.create_memory(create()).await;
    assert_refused(&r, "CreateMemory", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_read_memory() {
    let (r, mut c, id, _) = as_leaf(WRITE_CALLER).await;
    let answer = c.read_memory(read(&id)).await;
    assert_refused(&r, "ReadMemory", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_batch_read_memories() {
    let (r, mut c, id, _) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .batch_read_memories(api::BatchReadMemoriesRequest {
            scope: scope(),
            ids: vec![id],
        })
        .await;
    assert_refused(&r, "BatchReadMemories", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_find_memories() {
    let (r, mut c, ..) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .find_memories(api::FindMemoriesRequest {
            scope: scope(),
            page_size: 10,
            ..Default::default()
        })
        .await;
    assert_refused(&r, "FindMemories", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_edit_memory() {
    let (r, mut c, id, _) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .edit_memory(api::EditMemoryRequest {
            idempotency: key(),
            scope: scope(),
            id,
            expect_version: 1,
            content: "a new body".into(),
            tags: vec!["decision".into()],
            update_mask: Some(prost_types::FieldMask {
                paths: vec!["content".into(), "tags".into()],
            }),
            ..Default::default()
        })
        .await;
    assert_refused(&r, "EditMemory", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_remove_memory() {
    let (r, mut c, id, _) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .remove_memory(api::RemoveMemoryRequest {
            idempotency: key(),
            scope: scope(),
            id,
            expect_version: 1,
        })
        .await;
    assert_refused(&r, "RemoveMemory", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_submit_memory() {
    let (r, mut c, ..) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .submit_memory(api::SubmitMemoryRequest {
            idempotency: key(),
            scope: scope(),
            content: "the body".into(),
            ..Default::default()
        })
        .await;
    assert_refused(&r, "SubmitMemory", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_adjust_heat() {
    let (r, mut c, id, _) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .adjust_heat(api::AdjustHeatRequest {
            idempotency: key(),
            scope: scope(),
            id,
            decay: 0.5,
            delta: 1.0,
        })
        .await;
    assert_refused(&r, "AdjustHeat", answer);
}

#[tokio::test]
async fn write_caller_is_refused_on_list_heat_targets() {
    let (r, mut c, ..) = as_leaf(WRITE_CALLER).await;
    let answer = c
        .list_heat_targets(api::ListHeatTargetsRequest {
            scope: scope(),
            page_size: 10,
            ..Default::default()
        })
        .await;
    assert_refused(&r, "ListHeatTargets", answer);
}

/// `RetrievalProviderService.Search` is served on the same port: write-caller
/// is refused there, with no memory-db call.
#[tokio::test]
async fn write_caller_is_refused_on_search() {
    let r = rig().await;
    let p = pki();
    let (port, _pems) = serve_tls(r.memory.clone(), &p, "required").await;
    let mut c =
        RetrievalProviderServiceClient::new(channel(port, &p, Some(&p.leaf(WRITE_CALLER))).await);
    let answer = c
        .search(recall::SearchRequest {
            scope: scope(),
            query_text: "runbook".into(),
            limit: 10,
            ..Default::default()
        })
        .await;
    assert_refused(&r, "Search", answer);
}

// ---------------------------------------------------------------------------
// Every other caller passes, as before: the gateway's leaf, and no name.

/// The gateway's leaf creates a memory and reads one: both reach memory-db.
#[tokio::test]
async fn the_gateway_leaf_still_creates_and_reads() {
    let (r, mut c, id, _) = as_leaf(GATEWAY_CALLER).await;
    c.create_memory(api::CreateMemoryRequest {
        tags: Vec::new(),
        ..create()
    })
    .await
    .expect("the gateway creates");
    assert_eq!(r.db.creates().len(), 1);
    let memory = c
        .read_memory(read(&id))
        .await
        .expect("the gateway reads")
        .into_inner()
        .memory
        .expect("the seeded row");
    assert_eq!(memory.content, "seeded");
}

/// `clientAuth: off`: no certificate, so no name, and no refusal. A create
/// and a read reach memory-db.
#[tokio::test]
async fn a_connection_with_no_name_still_creates_and_reads() {
    let r = rig().await;
    let id = r.db.seed(&[]);
    let p = pki();
    let (port, _pems) = serve_tls(r.memory.clone(), &p, "off").await;
    let mut c = client(port, &p, None).await;
    c.create_memory(api::CreateMemoryRequest {
        tags: Vec::new(),
        ..create()
    })
    .await
    .expect("no name creates");
    assert_eq!(r.db.creates().len(), 1);
    let memory = c
        .read_memory(read(&id))
        .await
        .expect("no name reads")
        .into_inner()
        .memory
        .expect("the seeded row");
    assert_eq!(memory.content, "seeded");
}
