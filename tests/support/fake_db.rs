//! An in-process fake `memory-db`, served on loopback, and the wiring that
//! points the REAL `memory` handlers at it and at the D51 `TagStub`.
//!
//! **STATEFUL, NOT SCRIPTED.** `assert_unknown_tag_proposed` reads the written
//! record back through `memory`'s own `ReadMemory`, so a create must be
//! readable by id, and an edit with mask `["tags"]` must change what is read
//! back. The fake keeps rows in a map and applies a mask the way memory-db
//! does for the paths these tests use. What `memory` must be held to is what
//! it SENDS and what it does with the ANSWER, so every request is recorded,
//! and any RPC can be made to answer a chosen status.
//!
//! `memory-db` itself is NOT a dependency: it carries sqlx, and D4 keeps sqlx
//! out of this crate's tree, dev edges included (`tests/assembly.rs`).

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::{Channel, Server};
use tonic::{Code, Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_memory::pb::yadgar::common::v1::Meta;
use yadgar_memory::pb::yadgar::memory::v1 as db;
use yadgar_memory::pb::yadgar::memory::v1::memory_db_service_server::{
    MemoryDbService, MemoryDbServiceServer,
};
use yadgar_memory::scan::SecretScan;
use yadgar_memory::service::Memory;
use yadgar_tag_contract::Stub;

/// The ceiling each test channel is dialled with: dial's floor. Loopback
/// answers in microseconds, so it never cuts a call that is not meant to be.
pub const CEILING: Duration = Duration::from_secs(14);

/// Every request the fake received, in arrival order.
#[derive(Debug, Clone)]
pub enum Seen {
    Create(db::CreateMemoryRequest),
    Update(db::UpdateMemoryRequest),
    Get(db::GetMemoryRequest),
    BatchGet(db::BatchGetMemoriesRequest),
    List(db::ListMemoriesRequest),
    Delete(db::DeleteMemoryRequest),
    Search(db::SearchMemoriesRequest),
    AdjustHeat(db::AdjustHeatRequest),
    HeatTargets(db::ListHeatTargetsRequest),
    EmbeddingWork(db::ListEmbeddingWorkRequest),
    SetEmbedding(db::SetEmbeddingRequest),
}

/// A stored embedding, as memory-db's three columns hold it (M18).
#[derive(Debug, Clone, PartialEq)]
pub struct Stored {
    pub checkpoint: String,
    pub model: String,
    pub vector: Vec<f32>,
}

#[derive(Default)]
struct State {
    rows: BTreeMap<String, db::Memory>,
    seen: Vec<Seen>,
    /// Each call's RPC and the time its `grpc-timeout` gave, in arrival order.
    timeouts: Vec<(&'static str, Option<Duration>)>,
    faults: HashMap<&'static str, (Code, String)>,
    /// What `ListMemories` answers when set: summaries and a token, passed
    /// through as given.
    list: Option<(Vec<db::MemorySummary>, String)>,
    /// What `SearchMemories` answers (M12): the hits, passed through as given.
    hits: Vec<db::MemoryHit>,
    /// What `SearchMemories` answers as `stale_vectors` (M32), set by the test.
    stale_vectors: bool,
    /// When set, `SearchMemories` records the request and then never answers.
    hold_search: bool,
    /// When set, `AdjustHeat` records the request and then never answers.
    hold_adjust_heat: bool,
    /// What `ListHeatTargets` answers (M27): the page, passed through as given.
    heat_targets: db::ListHeatTargetsResponse,
    /// When set, `ListHeatTargets` records the request and then never answers.
    hold_heat_targets: bool,
    /// When set, `CreateMemory` keeps D9's claim as memory-db does (queue
    /// QU7): the same key with the same memory replays the first answer, and
    /// with a different memory is `INVALID_ARGUMENT`.
    d9: bool,
    /// The claims D9 keeps: key -> the memory as sent, and the answer.
    claims: HashMap<String, (db::Memory, Meta)>,
    next: u64,
    /// The embedding columns per row id (M18).
    embedded: HashMap<String, Stored>,
    /// Rows `SetEmbedding` answers `written = false` for, as a row an edit
    /// moved past `for_version` would be answered.
    moved_on: Vec<String>,
    /// The DER of the client leaf each embedding-verb call arrived with, in
    /// arrival order: `None` for a call with no peer certificate.
    embedding_peers: Vec<Option<Vec<u8>>>,
}

/// A handle on the fake's state, kept by the test.
#[derive(Clone, Default)]
pub struct FakeDb(Arc<Mutex<State>>);

impl FakeDb {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Every request so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.state().seen.clone()
    }

    /// How many requests reached the fake.
    pub fn calls(&self) -> usize {
        self.state().seen.len()
    }

    /// The `CreateMemory` requests so far.
    pub fn creates(&self) -> Vec<db::CreateMemoryRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Create(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// The `UpdateMemory` requests so far.
    pub fn updates(&self) -> Vec<db::UpdateMemoryRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Update(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// The `ListMemories` requests so far.
    pub fn lists(&self) -> Vec<db::ListMemoriesRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::List(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Answer `rpc` (`"CreateMemory"`, `"UpdateMemory"`, ...) with this status.
    pub fn fail(&self, rpc: &'static str, code: Code, message: &str) {
        self.state().faults.insert(rpc, (code, message.to_string()));
    }

    /// Forget every `fail` so far.
    /// Keep D9's claim on `CreateMemory`, as memory-db does.
    pub fn keep_d9(&self) {
        self.state().d9 = true;
    }

    /// How many rows the fake holds.
    pub fn rows(&self) -> usize {
        self.state().rows.len()
    }

    pub fn clear_faults(&self) {
        self.state().faults.clear();
    }

    /// Store a row as memory-db would have, and return its id.
    pub fn seed(&self, tags: &[&str]) -> String {
        let mut state = self.state();
        state.next += 1;
        let id = format!("yadgar:memory:seeded-{}", state.next);
        let memory = db::Memory {
            meta: Some(Meta {
                id: id.clone(),
                version: 1,
                ..Default::default()
            }),
            content: "seeded".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            ..Default::default()
        };
        state.rows.insert(id.clone(), memory);
        id
    }

    /// Make `ListMemories` answer these summaries and this token.
    pub fn list_answers(&self, summaries: Vec<db::MemorySummary>, token: &str) {
        self.state().list = Some((summaries, token.to_string()));
    }

    /// Make `SearchMemories` answer these hits.
    pub fn search_answers(&self, hits: Vec<db::MemoryHit>) {
        self.state().hits = hits;
    }

    /// Make `SearchMemories` answer `stale_vectors` as given (M32).
    pub fn search_stale(&self, stale_vectors: bool) {
        self.state().stale_vectors = stale_vectors;
    }

    /// Make `SearchMemories` hold: it records the request and never answers,
    /// so only a bound (the caller's deadline or the ceiling) ends the call.
    pub fn hold_searches(&self) {
        self.state().hold_search = true;
    }

    /// Every `SearchMemories` request so far.
    pub fn searches(&self) -> Vec<db::SearchMemoriesRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Search(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Set a stored row's heat, as memory-db's column would hold it.
    pub fn set_heat(&self, id: &str, heat: f64) {
        if let Some(row) = self.state().rows.get_mut(id) {
            row.heat = heat;
        }
    }

    /// A stored row's heat, or `None` when no row has that id.
    pub fn heat_of(&self, id: &str) -> Option<f64> {
        self.state().rows.get(id).map(|row| row.heat)
    }

    /// Make `AdjustHeat` hold: it records the request and never answers, so
    /// only a bound (the caller's deadline or the ceiling) ends the call.
    pub fn hold_adjust_heats(&self) {
        self.state().hold_adjust_heat = true;
    }

    /// Every `AdjustHeat` request so far (M15).
    pub fn adjust_heats(&self) -> Vec<db::AdjustHeatRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::AdjustHeat(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Make `ListHeatTargets` answer this page (M27).
    pub fn heat_targets_answer(&self, page: db::ListHeatTargetsResponse) {
        self.state().heat_targets = page;
    }

    /// Make `ListHeatTargets` hold: it records the request and never answers,
    /// so only a bound (the caller's deadline or the ceiling) ends the call.
    pub fn hold_heat_targets(&self) {
        self.state().hold_heat_targets = true;
    }

    /// Every `ListHeatTargets` request so far (M27).
    pub fn heat_target_lists(&self) -> Vec<db::ListHeatTargetsRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::HeatTargets(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Store a live row whose content is `content`, at version 1, with no
    /// embedding, and return its id.
    pub fn seed_work(&self, content: &str) -> String {
        let id = self.seed(&[]);
        if let Some(row) = self.state().rows.get_mut(&id) {
            row.content = content.to_string();
        }
        id
    }

    /// Mark a row as embedded under `checkpoint`, as an earlier model left it.
    pub fn embedded_under(&self, id: &str, checkpoint: &str) {
        self.state().embedded.insert(
            id.to_string(),
            Stored {
                checkpoint: checkpoint.to_string(),
                model: "an earlier model".into(),
                vector: vec![0.0; 3],
            },
        );
    }

    /// The embedding stored for a row, if any.
    pub fn embedding_of(&self, id: &str) -> Option<Stored> {
        self.state().embedded.get(id).cloned()
    }

    /// Answer `written = false` for this row from now on.
    pub fn move_on(&self, id: &str) {
        self.state().moved_on.push(id.to_string());
    }

    /// Every `ListEmbeddingWork` request so far (M19).
    pub fn embedding_work_lists(&self) -> Vec<db::ListEmbeddingWorkRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::EmbeddingWork(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Every `SetEmbedding` request so far (M19).
    pub fn set_embeddings(&self) -> Vec<db::SetEmbeddingRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::SetEmbedding(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// The client leaf (DER) each embedding-verb call arrived with.
    pub fn embedding_peers(&self) -> Vec<Option<Vec<u8>>> {
        self.state().embedding_peers.clone()
    }

    fn record_peer<T>(&self, request: &Request<T>) {
        let leaf = request
            .peer_certs()
            .and_then(|certs| certs.first().map(|c| c.to_vec()));
        self.state().embedding_peers.push(leaf);
    }

    /// The `grpc-timeout` the first call of `rpc` arrived with.
    pub fn timeout_of(&self, rpc: &str) -> Option<Duration> {
        self.state()
            .timeouts
            .iter()
            .find(|(r, _)| *r == rpc)
            .and_then(|(_, t)| *t)
    }

    /// Every `GetMemory` request so far.
    pub fn gets(&self) -> Vec<db::GetMemoryRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Get(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Every `BatchGetMemories` request so far.
    pub fn batch_gets(&self) -> Vec<db::BatchGetMemoriesRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::BatchGet(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    /// Every `DeleteMemory` request so far.
    pub fn deletes(&self) -> Vec<db::DeleteMemoryRequest> {
        self.seen()
            .into_iter()
            .filter_map(|s| match s {
                Seen::Delete(r) => Some(r),
                _ => None,
            })
            .collect()
    }

    fn record<T>(&self, rpc: &'static str, request: &Request<T>, seen: Seen) -> Result<(), Status> {
        let timeout = Deadline::of(request).remaining();
        let mut state = self.state();
        state.timeouts.push((rpc, timeout));
        state.seen.push(seen);
        match state.faults.get(rpc) {
            Some((code, message)) => Err(Status::new(*code, message.clone())),
            None => Ok(()),
        }
    }
}

/// Apply the masked fields of `from` to `to`, for the paths these tests use.
fn apply(to: &mut db::Memory, from: db::Memory, paths: &[String]) {
    for path in paths {
        match path.as_str() {
            "content" => to.content.clone_from(&from.content),
            "tags" => to.tags.clone_from(&from.tags),
            "source_path" => to.source_path.clone_from(&from.source_path),
            "provenance_agent" => to.provenance_agent.clone_from(&from.provenance_agent),
            "is_anchor" => to.is_anchor = from.is_anchor,
            "anchor_reason" => to.anchor_reason.clone_from(&from.anchor_reason),
            "valid_until" => to.valid_until = from.valid_until,
            _ => {}
        }
    }
}

fn summary(m: &db::Memory) -> db::MemorySummary {
    let meta = m.meta.clone().unwrap_or_default();
    db::MemorySummary {
        id: meta.id,
        version: meta.version,
        tags: m.tags.clone(),
        ..Default::default()
    }
}

#[tonic::async_trait]
impl MemoryDbService for FakeDb {
    async fn create_memory(
        &self,
        request: Request<db::CreateMemoryRequest>,
    ) -> Result<Response<db::CreateMemoryResponse>, Status> {
        self.record(
            "CreateMemory",
            &request,
            Seen::Create(request.get_ref().clone()),
        )?;
        let req = request.into_inner();
        let mut state = self.state();
        let key = req
            .idempotency
            .as_ref()
            .map(|i| i.key.clone())
            .unwrap_or_default();
        let sent = req.memory.clone().unwrap_or_default();
        if state.d9 && !key.is_empty() {
            if let Some((first, meta)) = state.claims.get(&key) {
                if *first == sent {
                    return Ok(Response::new(db::CreateMemoryResponse {
                        meta: Some(meta.clone()),
                    }));
                }
                return Err(Status::invalid_argument(
                    "the idempotency key was used before with a different payload (D9)",
                ));
            }
        }
        state.next += 1;
        let mut memory = req.memory.unwrap_or_default();
        let mut meta = memory.meta.take().unwrap_or_default();
        meta.id = format!("yadgar:memory:{}", state.next);
        meta.version = 1;
        memory.meta = Some(meta.clone());
        state.rows.insert(meta.id.clone(), memory);
        if state.d9 && !key.is_empty() {
            state.claims.insert(key, (sent, meta.clone()));
        }
        Ok(Response::new(db::CreateMemoryResponse { meta: Some(meta) }))
    }

    async fn update_memory(
        &self,
        request: Request<db::UpdateMemoryRequest>,
    ) -> Result<Response<db::UpdateMemoryResponse>, Status> {
        self.record(
            "UpdateMemory",
            &request,
            Seen::Update(request.get_ref().clone()),
        )?;
        let req = request.into_inner();
        let mut state = self.state();
        let row = state
            .rows
            .get_mut(&req.id)
            .ok_or_else(|| Status::failed_precondition("UPDATE_REFUSED"))?;
        let paths = req.update_mask.map(|m| m.paths).unwrap_or_default();
        apply(row, req.memory.unwrap_or_default(), &paths);
        let meta = row.meta.get_or_insert_with(Meta::default);
        meta.version += 1;
        let meta = meta.clone();
        if paths.iter().any(|p| p == "content") {
            // memory-db clears the embedding with the content (M18).
            state.embedded.remove(&req.id);
        }
        Ok(Response::new(db::UpdateMemoryResponse { meta: Some(meta) }))
    }

    async fn get_memory(
        &self,
        request: Request<db::GetMemoryRequest>,
    ) -> Result<Response<db::GetMemoryResponse>, Status> {
        self.record("GetMemory", &request, Seen::Get(request.get_ref().clone()))?;
        let req = request.into_inner();
        let memory = self
            .state()
            .rows
            .get(&req.id)
            .cloned()
            .ok_or_else(|| Status::not_found("no such memory"))?;
        Ok(Response::new(db::GetMemoryResponse {
            memory: Some(memory),
        }))
    }

    async fn batch_get_memories(
        &self,
        request: Request<db::BatchGetMemoriesRequest>,
    ) -> Result<Response<db::BatchGetMemoriesResponse>, Status> {
        self.record(
            "BatchGetMemories",
            &request,
            Seen::BatchGet(request.get_ref().clone()),
        )?;
        let req = request.into_inner();
        let state = self.state();
        let memories = req
            .ids
            .iter()
            .filter_map(|id| state.rows.get(id).cloned())
            .collect();
        Ok(Response::new(db::BatchGetMemoriesResponse { memories }))
    }

    async fn delete_memory(
        &self,
        request: Request<db::DeleteMemoryRequest>,
    ) -> Result<Response<db::DeleteMemoryResponse>, Status> {
        self.record(
            "DeleteMemory",
            &request,
            Seen::Delete(request.get_ref().clone()),
        )?;
        let req = request.into_inner();
        self.state().rows.remove(&req.id);
        Ok(Response::new(db::DeleteMemoryResponse {}))
    }

    async fn list_memories(
        &self,
        request: Request<db::ListMemoriesRequest>,
    ) -> Result<Response<db::ListMemoriesResponse>, Status> {
        self.record(
            "ListMemories",
            &request,
            Seen::List(request.get_ref().clone()),
        )?;
        let state = self.state();
        let (memories, next_page_token) = match &state.list {
            Some((summaries, token)) => (summaries.clone(), token.clone()),
            None => (state.rows.values().map(summary).collect(), String::new()),
        };
        Ok(Response::new(db::ListMemoriesResponse {
            memories,
            next_page_token,
        }))
    }

    async fn search_memories(
        &self,
        request: Request<db::SearchMemoriesRequest>,
    ) -> Result<Response<db::SearchMemoriesResponse>, Status> {
        self.record(
            "SearchMemories",
            &request,
            Seen::Search(request.get_ref().clone()),
        )?;
        if self.state().hold_search {
            std::future::pending::<()>().await;
        }
        let state = self.state();
        Ok(Response::new(db::SearchMemoriesResponse {
            hits: state.hits.clone(),
            stale_vectors: state.stale_vectors,
        }))
    }

    /// `heat = heat * decay + delta` on the stored row, as memory-db's one
    /// statement does (ADR-1637). The version does not move. A missing row is
    /// `NOT_FOUND`; every other refusal is scripted with `fail`.
    async fn adjust_heat(
        &self,
        request: Request<db::AdjustHeatRequest>,
    ) -> Result<Response<db::AdjustHeatResponse>, Status> {
        self.record(
            "AdjustHeat",
            &request,
            Seen::AdjustHeat(request.get_ref().clone()),
        )?;
        if self.state().hold_adjust_heat {
            std::future::pending::<()>().await;
        }
        let req = request.into_inner();
        let mut state = self.state();
        let row = state
            .rows
            .get_mut(&req.id)
            .ok_or_else(|| Status::not_found("no such memory"))?;
        row.heat = row.heat * req.decay + req.delta;
        Ok(Response::new(db::AdjustHeatResponse { heat: row.heat }))
    }

    /// The page set with `heat_targets_answer`, as given (M27). memory-db's
    /// paging, bounds and refusals are memory-db's tests (M26); what memory
    /// must be held to is what it sends and that it passes the answer on.
    async fn list_heat_targets(
        &self,
        request: Request<db::ListHeatTargetsRequest>,
    ) -> Result<Response<db::ListHeatTargetsResponse>, Status> {
        self.record(
            "ListHeatTargets",
            &request,
            Seen::HeatTargets(request.get_ref().clone()),
        )?;
        if self.state().hold_heat_targets {
            std::future::pending::<()>().await;
        }
        Ok(Response::new(self.state().heat_targets.clone()))
    }

    /// The live rows with no embedding under `checkpoint_sha256`, in id
    /// order, `limit` 0 as 64 and above 256 as 256 (M18's rules, which are
    /// memory-db's tests; what memory is held to is what it sends).
    async fn list_embedding_work(
        &self,
        request: Request<db::ListEmbeddingWorkRequest>,
    ) -> Result<Response<db::ListEmbeddingWorkResponse>, Status> {
        self.record_peer(&request);
        self.record(
            "ListEmbeddingWork",
            &request,
            Seen::EmbeddingWork(request.get_ref().clone()),
        )?;
        let req = request.into_inner();
        let limit = match req.limit {
            0 => 64,
            n => n.clamp(1, 256) as usize,
        };
        let state = self.state();
        let work = state
            .rows
            .iter()
            .filter(|(id, _)| {
                state
                    .embedded
                    .get(*id)
                    .is_none_or(|e| e.checkpoint != req.checkpoint_sha256)
            })
            .take(limit)
            .map(|(id, row)| db::EmbeddingWork {
                id: id.clone(),
                version: row.meta.as_ref().map_or(0, |m| m.version),
                content: row.content.clone(),
            })
            .collect();
        Ok(Response::new(db::ListEmbeddingWorkResponse { work }))
    }

    /// Stores the vector when the row is at `for_version` and was not moved
    /// on with `move_on`; `written = false` otherwise.
    async fn set_embedding(
        &self,
        request: Request<db::SetEmbeddingRequest>,
    ) -> Result<Response<db::SetEmbeddingResponse>, Status> {
        self.record_peer(&request);
        self.record(
            "SetEmbedding",
            &request,
            Seen::SetEmbedding(request.get_ref().clone()),
        )?;
        let req = request.into_inner();
        let mut state = self.state();
        let at_version = state
            .rows
            .get(&req.id)
            .and_then(|r| r.meta.as_ref())
            .is_some_and(|m| m.version == req.for_version);
        let written = at_version && !state.moved_on.contains(&req.id);
        if written {
            state.embedded.insert(
                req.id,
                Stored {
                    checkpoint: req.checkpoint_sha256,
                    model: req.model,
                    vector: req.embedding,
                },
            );
        }
        Ok(Response::new(db::SetEmbeddingResponse { written }))
    }

    /// Not used by `memory` until M22.
    async fn list_graph_outbox(
        &self,
        _: Request<db::ListGraphOutboxRequest>,
    ) -> Result<Response<db::ListGraphOutboxResponse>, Status> {
        Err(Status::unimplemented("ListGraphOutbox"))
    }

    /// Not used by `memory` until M22.
    async fn ack_graph_outbox(
        &self,
        _: Request<db::AckGraphOutboxRequest>,
    ) -> Result<Response<db::AckGraphOutboxResponse>, Status> {
        Err(Status::unimplemented("AckGraphOutbox"))
    }
}

/// Bind FIRST, then serve the bound listener: picking a port and reopening it
/// leaves a window in which something else takes it.
pub async fn loopback() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("a loopback port");
    let addr = listener.local_addr().expect("its address");
    (listener, addr)
}

/// Serve `db` on loopback and return its address.
pub async fn serve(db: FakeDb) -> SocketAddr {
    let (listener, addr) = loopback().await;
    tokio::spawn(async move {
        let _ = Server::builder()
            // Above tonic's 4 MiB default, so a queued job at the payload
            // bound reaches the fake whole (#1256). memory-db's own limit is
            // a follow-up, not this fake's.
            .add_service(MemoryDbServiceServer::new(db).max_decoding_message_size(8 * 1024 * 1024))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await;
    });
    addr
}

/// A cleartext channel to a loopback port, through the same
/// `upstream::connect` `main` uses.
pub async fn channel(port: u16) -> Channel {
    yadgar_memory::upstream::connect("127.0.0.1", port, None, CEILING)
        .await
        .expect("a loopback dial")
}

/// The secret scanner at the deadline `chart/values.yaml` ships (M23).
pub fn secret_scan() -> SecretScan {
    SecretScan::new(Duration::from_millis(1000)).expect("the scanner builds")
}

/// The port of a URI the contract stub hands out, `http://127.0.0.1:<port>`.
pub fn port_of(endpoint: &str) -> u16 {
    endpoint
        .rsplit(':')
        .next()
        .and_then(|p| p.parse().ok())
        .expect("the stub's endpoint ends in a port")
}

/// The real `memory` handlers over `db` and the tag service at `endpoint`.
pub async fn memory_over(db: &FakeDb, endpoint: &str) -> Memory {
    let addr = serve(db.clone()).await;
    Memory::new(
        channel(addr.port()).await,
        CEILING,
        channel(port_of(endpoint)).await,
        CEILING,
        secret_scan(),
    )
}

/// The real `memory` handlers, wired to a fresh fake memory-db and a fresh
/// D51 `TagStub`.
pub struct Rig {
    pub memory: Memory,
    pub db: FakeDb,
    pub stub: Stub,
}

pub async fn rig() -> Rig {
    let db = FakeDb::default();
    let stub = Stub::start().await.expect("the tag stub starts");
    let memory = memory_over(&db, &stub.endpoint()).await;
    Rig { memory, db, stub }
}
