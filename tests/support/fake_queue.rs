//! An in-process fake `queue`, served on loopback (queue QU7).
//!
//! It records every `EnqueueWrite`, answers a job id, and keeps queue-db's
//! one rule that a producer can observe: while a job is pending, the same key
//! with the same fingerprint replays its job id, and with a different
//! fingerprint is `INVALID_ARGUMENT`. `finish` ends a job, as a settle does.
//! Any answer can be replaced by a chosen status, and `hold` never answers.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Code, Request, Response, Status};
use yadgar_memory::pb::yadgar::queueapi::v1 as q;
use yadgar_memory::pb::yadgar::queueapi::v1::queue_service_server::{
    QueueService, QueueServiceServer,
};

use super::fake_db::loopback;

#[derive(Default)]
struct State {
    enqueued: Vec<q::EnqueueWriteRequest>,
    /// Pending jobs: key -> (fingerprint, job id).
    pending: HashMap<String, (Vec<u8>, String)>,
    fault: Option<(Code, String)>,
    hold: bool,
    next: u64,
}

/// A handle on the fake's state, kept by the test.
#[derive(Clone, Default)]
pub struct FakeQueue(Arc<Mutex<State>>);

impl FakeQueue {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().expect("the fake queue's lock")
    }

    /// Every `EnqueueWrite` received, in arrival order.
    pub fn enqueued(&self) -> Vec<q::EnqueueWriteRequest> {
        self.state().enqueued.clone()
    }

    /// Answer every call with `code` and `message`.
    pub fn fail(&self, code: Code, message: &str) {
        self.state().fault = Some((code, message.to_string()));
    }

    /// Record every call and never answer it.
    pub fn hold(&self) {
        self.state().hold = true;
    }

    /// End the pending job under `key`, as `write` settling it does.
    pub fn finish(&self, key: &str) {
        self.state().pending.remove(key);
    }
}

#[tonic::async_trait]
impl QueueService for FakeQueue {
    async fn enqueue_write(
        &self,
        request: Request<q::EnqueueWriteRequest>,
    ) -> Result<Response<q::EnqueueWriteResponse>, Status> {
        let req = request.into_inner();
        let hold = {
            let mut state = self.state();
            state.enqueued.push(req.clone());
            if let Some((code, message)) = state.fault.clone() {
                return Err(Status::new(code, message));
            }
            state.hold
        };
        if hold {
            std::future::pending::<()>().await;
        }
        let mut state = self.state();
        let key = req.idempotency.map(|i| i.key).unwrap_or_default();
        if let Some((fingerprint, job)) = state.pending.get(&key) {
            if *fingerprint == req.request_fingerprint {
                return Ok(Response::new(q::EnqueueWriteResponse {
                    job_id: job.clone(),
                }));
            }
            return Err(Status::invalid_argument(
                "the idempotency key holds a pending job with a different payload (D9)",
            ));
        }
        state.next += 1;
        let job_id = format!("yadgar:write-job:{}", state.next);
        state
            .pending
            .insert(key, (req.request_fingerprint, job_id.clone()));
        Ok(Response::new(q::EnqueueWriteResponse { job_id }))
    }

    async fn claim_writes(
        &self,
        _request: Request<q::ClaimWritesRequest>,
    ) -> Result<Response<q::ClaimWritesResponse>, Status> {
        Err(Status::unimplemented("memory never claims"))
    }

    async fn settle_writes(
        &self,
        _request: Request<q::SettleWritesRequest>,
    ) -> Result<Response<q::SettleWritesResponse>, Status> {
        Err(Status::unimplemented("memory never settles"))
    }

    async fn deliver_notices(
        &self,
        _request: Request<q::DeliverNoticesRequest>,
    ) -> Result<Response<q::DeliverNoticesResponse>, Status> {
        Err(Status::unimplemented("memory never takes notices"))
    }
}

/// Serve `queue` on loopback and return its address.
pub async fn serve(queue: FakeQueue) -> SocketAddr {
    let (listener, addr) = loopback().await;
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(QueueServiceServer::new(queue).max_decoding_message_size(8 * 1024 * 1024))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    addr
}

/// A sealing key minted per run: never a key in the repository.
pub fn minted_key() -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    let mut out = Vec::with_capacity(32);
    while out.len() < 32 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_usize(out.len());
        out.extend_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// The real `memory` handlers as the producer and the sink: a fake
/// memory-db that keeps D9, a D51 `TagStub`, a fake `queue`, and a minted
/// sealing key with id 1.
pub struct Producer {
    pub memory: yadgar_memory::service::Memory,
    pub db: super::fake_db::FakeDb,
    pub stub: yadgar_tag_contract::Stub,
    pub queue: FakeQueue,
    /// The current key's id and bytes, for a test that recomputes a seal.
    pub key: (u8, Vec<u8>),
}

pub async fn producer() -> Producer {
    use super::fake_db::{channel, memory_over, FakeDb, CEILING};
    use yadgar_memory::service::seal::SealKeys;
    let db = FakeDb::default();
    db.keep_d9();
    let stub = yadgar_tag_contract::Stub::start()
        .await
        .expect("the tag stub starts");
    let queue = FakeQueue::default();
    let addr = serve(queue.clone()).await;
    let key = (1, minted_key());
    let memory = memory_over(&db, &stub.endpoint())
        .await
        .with_queue(channel(addr.port()).await, CEILING)
        .with_seal_keys(SealKeys::from_parts(key.clone(), None).expect("a minted key is valid"));
    Producer {
        memory,
        db,
        stub,
        queue,
        key,
    }
}
