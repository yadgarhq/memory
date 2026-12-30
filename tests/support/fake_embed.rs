//! `EmbedStub`: an in-process `EmbedService` on loopback, for the embedding
//! worker (plans/the-memory-module.md, M19).
//!
//! It answers each text with a 3-float vector, the model and the checkpoint
//! the test set, and records every request. Any status can be scripted in
//! place of the answer, and the checkpoint can be switched between calls, as
//! a model change on `embed` would switch it.

use std::sync::{Arc, Mutex};

use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Code, Request, Response, Status};
use yadgar_memory::pb::yadgar::embed::v1 as embed;
use yadgar_memory::pb::yadgar::embed::v1::embed_service_server::{
    EmbedService, EmbedServiceServer,
};

/// The width of every vector the stub answers.
pub const DIMENSIONS: usize = 3;

#[derive(Default)]
struct State {
    checkpoint: String,
    model: String,
    fault: Option<Code>,
    seen: Vec<embed::EmbedRequest>,
}

/// A handle on the stub's state, kept by the test.
#[derive(Clone, Default)]
pub struct EmbedStub(Arc<Mutex<State>>);

impl EmbedStub {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A stub that answers with this checkpoint and model.
    pub fn answering(checkpoint: &str, model: &str) -> Self {
        let stub = Self::default();
        stub.switch_to(checkpoint);
        stub.state().model = model.to_string();
        stub
    }

    /// Answer with this checkpoint from the next call on.
    pub fn switch_to(&self, checkpoint: &str) {
        self.state().checkpoint = checkpoint.to_string();
    }

    /// Answer every call with this status, until `recover`.
    pub fn fail(&self, code: Code) {
        self.state().fault = Some(code);
    }

    /// Answer again.
    pub fn recover(&self) {
        self.state().fault = None;
    }

    /// Every request so far.
    pub fn calls(&self) -> Vec<embed::EmbedRequest> {
        self.state().seen.clone()
    }

    /// The `EMBED_KIND_DOCUMENT` requests so far, as their texts.
    pub fn document_batches(&self) -> Vec<Vec<String>> {
        self.calls()
            .into_iter()
            .filter(|r| r.kind == embed::EmbedKind::Document as i32)
            .map(|r| r.texts)
            .collect()
    }

    /// The vector the stub answers for `text`: the same for the same text.
    pub fn vector_of(text: &str) -> Vec<f32> {
        let n = text.len() as f32;
        vec![n, 1.0, 0.5][..DIMENSIONS].to_vec()
    }
}

#[tonic::async_trait]
impl EmbedService for EmbedStub {
    async fn embed(
        &self,
        request: Request<embed::EmbedRequest>,
    ) -> Result<Response<embed::EmbedResponse>, Status> {
        let req = request.into_inner();
        let mut state = self.state();
        state.seen.push(req.clone());
        if let Some(code) = state.fault {
            return Err(Status::new(code, "embed is not available"));
        }
        Ok(Response::new(embed::EmbedResponse {
            embeddings: req
                .texts
                .iter()
                .map(|t| embed::Embedding {
                    values: Self::vector_of(t),
                    truncated: false,
                })
                .collect(),
            model: state.model.clone(),
            checkpoint_sha256: state.checkpoint.clone(),
            dimensions: DIMENSIONS as u32,
        }))
    }
}

/// Serve `stub` on loopback, with tonic's default 4 MiB decode limit as
/// `embed` serves it, and return its port.
pub async fn serve(stub: EmbedStub) -> u16 {
    let (listener, addr) = super::fake_db::loopback().await;
    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(EmbedServiceServer::new(stub))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    addr.port()
}
