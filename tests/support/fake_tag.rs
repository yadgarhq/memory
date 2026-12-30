//! A scripted `TagService` on loopback, for what the D51 `TagStub` cannot do:
//! answer after a delay, answer a chosen `ResolveTags` reply (two rows with
//! one id, as an alias does; no rows; an empty id), and record the
//! `grpc-timeout` each call arrived with.
//!
//! Unscripted, `ResolveTags` answers one PROPOSED row per name, with id
//! `yadgar:tag:<name>`, and `BatchGetTags` answers one row per id.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_memory::pb::yadgar::common::v1::{Meta, Scope};
use yadgar_memory::pb::yadgar::tag::v1::{ResolvedTag, Tag, TagStatus};
use yadgar_memory::pb::yadgar::tagapi::v1 as api;
use yadgar_memory::pb::yadgar::tagapi::v1::tag_service_server::{TagService, TagServiceServer};

#[derive(Default)]
struct State {
    delay: Duration,
    resolve: Option<Vec<ResolvedTag>>,
    /// The ids each `BatchGetTags` carried, in arrival order.
    batches: Vec<Vec<String>>,
    /// The 1-based `BatchGetTags` call that answers `UNAVAILABLE`.
    fail_batch: Option<usize>,
    /// Each call's RPC, its scope, and the time its `grpc-timeout` gave.
    calls: Vec<(&'static str, Option<Scope>, Option<Duration>)>,
}

/// A handle on the fake, kept by the test.
#[derive(Clone, Default)]
pub struct FakeTag(Arc<Mutex<State>>);

impl FakeTag {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Answer every call after `delay`.
    pub fn delay(self, delay: Duration) -> Self {
        self.state().delay = delay;
        self
    }

    /// Answer `ResolveTags` with exactly these rows.
    pub fn resolve_with(self, rows: Vec<ResolvedTag>) -> Self {
        self.state().resolve = Some(rows);
        self
    }

    /// Answer the `n`th `BatchGetTags` (counted from 1) with `UNAVAILABLE`.
    pub fn fail_batch_call(self, n: usize) -> Self {
        self.state().fail_batch = Some(n);
        self
    }

    /// The ids each `BatchGetTags` carried, in arrival order.
    pub fn batch_ids(&self) -> Vec<Vec<String>> {
        self.state().batches.clone()
    }

    /// Every call so far: its RPC, scope and `grpc-timeout`.
    pub fn calls(&self) -> Vec<(&'static str, Option<Scope>, Option<Duration>)> {
        self.state().calls.clone()
    }

    fn record<T>(&self, rpc: &'static str, request: &Request<T>, scope: Option<Scope>) -> Duration {
        let mut state = self.state();
        state
            .calls
            .push((rpc, scope, Deadline::of(request).remaining()));
        state.delay
    }

    /// Serve on loopback and return the endpoint, `http://127.0.0.1:<port>`.
    pub async fn serve(&self) -> String {
        let (listener, addr) = super::fake_db::loopback().await;
        let me = self.clone();
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(TagServiceServer::new(me))
                .serve_with_incoming(TcpListenerStream::new(listener))
                .await;
        });
        format!("http://{addr}")
    }
}

/// A row as tag answers it.
pub fn row(submitted: &str, id: &str) -> ResolvedTag {
    ResolvedTag {
        submitted: submitted.into(),
        canonical: submitted.to_lowercase(),
        status: TagStatus::Proposed as i32,
        id: id.into(),
        ..Default::default()
    }
}

fn refused(rpc: &str) -> Status {
    Status::unimplemented(format!("the fake tag does not serve {rpc}"))
}

#[tonic::async_trait]
impl TagService for FakeTag {
    async fn resolve_tags(
        &self,
        request: Request<api::ResolveTagsRequest>,
    ) -> Result<Response<api::ResolveTagsResponse>, Status> {
        let delay = self.record("ResolveTags", &request, request.get_ref().scope.clone());
        tokio::time::sleep(delay).await;
        let req = request.into_inner();
        let tags = self.state().resolve.clone().unwrap_or_else(|| {
            req.tags
                .iter()
                .map(|n| row(n, &format!("yadgar:tag:{n}")))
                .collect()
        });
        Ok(Response::new(api::ResolveTagsResponse { tags }))
    }

    async fn batch_get_tags(
        &self,
        request: Request<api::BatchGetTagsRequest>,
    ) -> Result<Response<api::BatchGetTagsResponse>, Status> {
        let delay = self.record("BatchGetTags", &request, request.get_ref().scope.clone());
        tokio::time::sleep(delay).await;
        let ids = request.into_inner().ids;
        let failing = {
            let mut state = self.state();
            state.batches.push(ids.clone());
            state.fail_batch == Some(state.batches.len())
        };
        if failing {
            return Err(Status::unavailable("the fake tag fails this batch"));
        }
        let tags = ids
            .into_iter()
            .map(|id| Tag {
                meta: Some(Meta {
                    id,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .collect();
        Ok(Response::new(api::BatchGetTagsResponse {
            tags,
            unknown_ids: Vec::new(),
        }))
    }

    async fn expand_tags(
        &self,
        _: Request<api::ExpandTagsRequest>,
    ) -> Result<Response<api::ExpandTagsResponse>, Status> {
        Err(refused("ExpandTags"))
    }

    async fn list_tags(
        &self,
        _: Request<api::ListTagsRequest>,
    ) -> Result<Response<api::ListTagsResponse>, Status> {
        Err(refused("ListTags"))
    }

    async fn promote_tag(
        &self,
        _: Request<api::PromoteTagRequest>,
    ) -> Result<Response<api::PromoteTagResponse>, Status> {
        Err(refused("PromoteTag"))
    }

    async fn alias_tag(
        &self,
        _: Request<api::AliasTagRequest>,
    ) -> Result<Response<api::AliasTagResponse>, Status> {
        Err(refused("AliasTag"))
    }

    async fn retire_tag(
        &self,
        _: Request<api::RetireTagRequest>,
    ) -> Result<Response<api::RetireTagResponse>, Status> {
        Err(refused("RetireTag"))
    }
}
