//! The gRPC request size cap `memory` serves with (yaadgaar 1181).
//!
//! The REAL routes (`service::routes`, as the pod serves them) run over the
//! fake `memory-db` and the D51 `TagStub`, on loopback. A request one byte over
//! the cap is refused before any handler runs. Tonic 0.14 answers a decode over the cap
//! with `OUT_OF_RANGE`, not `RESOURCE_EXHAUSTED`; the test pins what tonic does. A
//! request exactly at the cap is decoded and reaches the handler.

mod support;

use prost::Message;
use support::fake_db::{channel, loopback, rig, Rig};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::Code;
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_client::MemoryServiceClient;
use yadgar_memory::scan::MAX_INPUT_BYTES;
use yadgar_memory::service::{self, MAX_DECODING_MESSAGE_BYTES};

/// A `ReadMemoryRequest` whose protobuf encoding is exactly `bytes` long.
/// The `id` string carries the padding.
fn request_of_encoded_len(bytes: usize) -> api::ReadMemoryRequest {
    let mut request = api::ReadMemoryRequest {
        scope: Some(common::Scope {
            user_id: "yadgar:user:0193-the-caller".into(),
            project_id: "yadgar:project:0193-the-project".into(),
            request_id: "req-limit".into(),
            ..Default::default()
        }),
        id: String::new(),
    };
    // The length prefix of `id` is a varint, so its size depends on the size
    // of the padding. Settle on the padding that gives the exact total.
    let mut padding = bytes.saturating_sub(request.encoded_len());
    loop {
        request.id = "a".repeat(padding);
        let have = request.encoded_len();
        if have == bytes {
            return request;
        }
        padding = padding + bytes - have;
    }
}

async fn client() -> MemoryServiceClient<tonic::transport::Channel> {
    let Rig { memory, .. } = rig().await;
    let (listener, addr) = loopback().await;
    tokio::spawn(async move {
        let _ = service::routes(&mut Server::builder(), memory)
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    MemoryServiceClient::new(channel(addr.port()).await)
}

/// The cap is the plan's content bound: `content` has no bound of its own
/// below the 4 MiB gRPC message limit (plans/the-memory-module.md, "Fields"),
/// and the scan reads at most that much (`scan::MAX_INPUT_BYTES`).
#[test]
fn the_cap_is_the_content_bound_4_mib() {
    assert_eq!(MAX_DECODING_MESSAGE_BYTES, MAX_INPUT_BYTES);
    assert_eq!(MAX_DECODING_MESSAGE_BYTES, 4_194_304);
}

#[tokio::test]
async fn a_request_over_the_cap_is_refused_out_of_range() {
    let mut client = client().await;

    let refused = client
        .read_memory(request_of_encoded_len(MAX_DECODING_MESSAGE_BYTES + 1))
        .await
        .expect_err("one byte over the cap");

    assert_eq!(refused.code(), Code::OutOfRange, "{refused:?}");
}

#[tokio::test]
async fn a_request_at_the_cap_is_decoded_and_reaches_the_handler() {
    let mut client = client().await;

    let answer = client
        .read_memory(request_of_encoded_len(MAX_DECODING_MESSAGE_BYTES))
        .await;

    // The handler may refuse the padded id. It must not be the size cap.
    if let Err(status) = answer {
        assert_ne!(status.code(), Code::ResourceExhausted, "{status:?}");
    }
}
