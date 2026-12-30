//! The embedding worker (plans/the-memory-module.md M19; ADR-1639; MO5 (a)).
//!
//! **A WRITE NEVER WAITS FOR A VECTOR.** A memory write commits without an
//! embedding; this loop fills the vector afterwards. Nothing on the write
//! path calls `embed`, so an unavailable `embed` never fails or blocks a
//! write (ADR-1639). A memory with no vector is found by BM25 at once.
//!
//! **ONE CYCLE.**
//!
//! 1. Learn the configured model's checkpoint: the last one an `Embed` answer
//!    gave, or, when none is known yet, one probe `Embed` call.
//! 2. `ListEmbeddingWork(checkpoint)`: the live rows with no embedding, or
//!    one under another checkpoint. One query covers new rows and a model
//!    change.
//! 3. `Embed(EMBED_KIND_DOCUMENT, texts)`, in batches capped by count and by
//!    bytes (`batch`, #1345).
//! 4. `SetEmbedding(id, for_version, checkpoint, model, vector)` per row,
//!    with the checkpoint and model the answer named. memory-db writes only
//!    when the row is still at `for_version`, so a vector never lands on
//!    newer text; `written = false` moves on, and the row is not retried in
//!    the same cycle (the next `ListEmbeddingWork` returns it again if it
//!    still needs a vector).
//!
//! An idle cycle (no work) probes `embed` once, so a model change is seen
//! even when every row is embedded: the next cycle then lists under the new
//! checkpoint and re-embeds every row stored under the old one.
//!
//! **ACROSS OWNERS** (MO16 (a)). `ListEmbeddingWork` and `SetEmbedding` act
//! on every owner's rows. Their `Scope` is telemetry only: it names no user
//! and carries the cycle's `request_id`. memory-db admits them from `memory`'s
//! client certificate alone; the worker dials memory-db over the same
//! `MEMORY_DB_*` transport the handlers use, so that leaf is the one it
//! presents.
//!
//! **WHAT THE PROVIDER READS** (M20). The worker shares a [`Space`] with
//! `Search`: the checkpoint the last `Embed` answer named, and whether a
//! re-embed may be in progress. The flag is set whenever the checkpoint
//! changes, the first one a booting worker learns included, because nothing
//! tells it what the rows hold. It is cleared at the end of a cycle that
//! listed less than a full page under an unchanged checkpoint, with every
//! listed row embedded and every `SetEmbedding` answered: then no row is left
//! on an older checkpoint. memory-db does not say which checkpoint a work row
//! carries, so this is the worker's view, not memory-db's (see the PR's
//! Risk section, yaadgaar #1012).
//!
//! **IDEMPOTENT, SO NO LEASE** (ADR-1722 BGQ10). Every replica runs the loop.
//! Two replicas may embed the same row; both writes carry the same model and
//! converge.

mod batch;
mod config;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tonic::transport::Channel;
use tonic::{Request, Status};
use yadgar_dial::Deadline;

use crate::pb::yadgar::common::v1::Scope;
use crate::pb::yadgar::embed::v1::embed_service_client::EmbedServiceClient;
use crate::pb::yadgar::embed::v1::{EmbedKind, EmbedRequest, EmbedResponse};
use crate::pb::yadgar::memory::v1::memory_db_service_client::MemoryDbServiceClient;
use crate::pb::yadgar::memory::v1::{EmbeddingWork, ListEmbeddingWorkRequest, SetEmbeddingRequest};

pub use batch::{cut, MAX_BATCH_BYTES, MAX_BATCH_TEXTS};
pub use config::{Config, INTERVAL_CHART_KEY, INTERVAL_VARIABLE};

/// The counter of failed `Embed` calls (a probe or a batch), no labels.
pub const FAILED: &str = "yadgar_memory_embed_failed_total";

/// The text of the probe that reads the checkpoint when none is known.
pub const PROBE_TEXT: &str = "yadgar memory embedding checkpoint probe";

/// How many rows one `ListEmbeddingWork` asks for: one full `Embed` call.
const WORK_LIMIT: i32 = MAX_BATCH_TEXTS as i32;

/// What one cycle did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cycle {
    /// The `request_id` every call of the cycle carried.
    pub request_id: String,
    /// Rows `ListEmbeddingWork` returned.
    pub listed: usize,
    /// Rows `SetEmbedding` stored (`written = true`).
    pub written: usize,
    /// Rows `SetEmbedding` answered `written = false` for.
    pub not_written: usize,
    /// An `Embed` or `ListEmbeddingWork` call failed; the cycle stopped.
    pub failed: bool,
}

impl Cycle {
    /// A full page that made progress: the next cycle need not wait.
    fn more(&self) -> bool {
        !self.failed && self.listed == WORK_LIMIT as usize && self.written > 0
    }
}

/// What the worker last saw, shared with `Search` (M20). Cheap to clone: every
/// clone reads the same state.
#[derive(Clone, Debug, Default)]
pub struct Space(Arc<RwLock<Seen>>);

/// The state behind a [`Space`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The checkpoint the last `Embed` answer named; `None` before the first.
    pub checkpoint: Option<String>,
    /// Some rows may still carry another checkpoint (see the module comment).
    pub reembedding: bool,
}

impl Space {
    /// A copy of the state now.
    pub fn seen(&self) -> Seen {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// An `Embed` answer named `checkpoint`. A change sets `reembedding`.
    fn saw(&self, checkpoint: &str) {
        let mut seen = self.0.write().unwrap_or_else(|e| e.into_inner());
        if seen.checkpoint.as_deref() != Some(checkpoint) {
            seen.checkpoint = Some(checkpoint.to_string());
            seen.reembedding = true;
        }
    }

    /// No row is left on another checkpoint than `checkpoint`. Ignored when
    /// the checkpoint has moved since.
    fn caught_up(&self, checkpoint: &str) {
        let mut seen = self.0.write().unwrap_or_else(|e| e.into_inner());
        if seen.checkpoint.as_deref() == Some(checkpoint) {
            seen.reembedding = false;
        }
    }
}

/// The worker: memory-db and `embed`, each with its ceiling, and the
/// checkpoint the last `Embed` answer named.
pub struct Worker {
    db: MemoryDbServiceClient<Channel>,
    db_ceiling: Duration,
    embed: EmbedServiceClient<Channel>,
    embed_ceiling: Duration,
    checkpoint: Option<String>,
    space: Space,
    epoch: u64,
}

/// Cycles started in this process, for unique request ids.
static CYCLES: AtomicU64 = AtomicU64::new(0);

impl Worker {
    /// The worker over a memory-db channel and an `embed` channel, each with
    /// the ceiling it was dialled with.
    pub fn new(db: Channel, db_ceiling: Duration, embed: Channel, embed_ceiling: Duration) -> Self {
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        Self {
            db: MemoryDbServiceClient::new(db),
            db_ceiling,
            embed: EmbedServiceClient::new(embed),
            embed_ceiling,
            checkpoint: None,
            space: Space::default(),
            epoch: epoch ^ u64::from(std::process::id()),
        }
    }

    /// The checkpoint the last `Embed` answer named, if any.
    pub fn checkpoint(&self) -> Option<&str> {
        self.checkpoint.as_deref()
    }

    /// The [`Space`] this worker writes, for `Memory::with_space`.
    pub fn space(&self) -> Space {
        self.space.clone()
    }

    /// Run cycles forever, one per `interval`, and back to back while each
    /// fills a page and makes progress.
    pub async fn run(mut self, interval: Duration) {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            while self.cycle().await.more() {}
        }
    }

    /// One cycle (see the module comment).
    pub async fn cycle(&mut self) -> Cycle {
        let n = CYCLES.fetch_add(1, Ordering::Relaxed);
        let mut cycle = Cycle {
            request_id: format!("memory-embedding-{:x}-{n}", self.epoch),
            ..Default::default()
        };
        let scope = Scope {
            request_id: cycle.request_id.clone(),
            ..Default::default()
        };
        let probed = self.checkpoint.is_none();
        if probed && self.probe(&scope).await.is_err() {
            cycle.failed = true;
            return cycle;
        }
        let checkpoint = self.checkpoint.clone().unwrap_or_default();
        let work = match self.list(&scope, checkpoint.clone()).await {
            Ok(work) => work,
            Err(status) => {
                tracing::warn!(error = %status, "ListEmbeddingWork failed; the next cycle asks again");
                cycle.failed = true;
                return cycle;
            }
        };
        cycle.listed = work.len();
        if work.is_empty() {
            self.space.caught_up(&checkpoint);
            if !probed {
                cycle.failed = self.probe(&scope).await.is_err();
            }
            return cycle;
        }
        let mut answered = true;
        for batch in batch::batches(work, &scope) {
            let Ok(answer) = self.embed(batch.request).await else {
                cycle.failed = true;
                return cycle;
            };
            answered &= self.store(&scope, batch.rows, answer, &mut cycle).await;
        }
        if answered && cycle.listed < WORK_LIMIT as usize {
            self.space.caught_up(&checkpoint);
        }
        cycle
    }

    /// Read the checkpoint with one small `Embed` call.
    async fn probe(&mut self, scope: &Scope) -> Result<(), ()> {
        self.embed(EmbedRequest {
            scope: Some(scope.clone()),
            kind: EmbedKind::Query.into(),
            texts: vec![PROBE_TEXT.to_string()],
        })
        .await
        .map(|_| ())
    }

    /// One `Embed` call. A refusal, or an answer that names no checkpoint or
    /// does not hold one vector per text, counts on [`FAILED`].
    async fn embed(&mut self, request: EmbedRequest) -> Result<EmbedResponse, ()> {
        let texts = request.texts.len();
        let mut client = self.embed.clone();
        let answer = Deadline::none()
            .call(self.embed_ceiling, Request::new(request), |r| async move {
                client.embed(r).await
            })
            .await
            .map(tonic::Response::into_inner)
            .and_then(|a| {
                if a.checkpoint_sha256.is_empty() || a.embeddings.len() != texts {
                    Err(Status::internal(format!(
                        "embed answered {} vectors for {texts} texts, checkpoint {:?}",
                        a.embeddings.len(),
                        a.checkpoint_sha256
                    )))
                } else {
                    Ok(a)
                }
            });
        match answer {
            Ok(a) => {
                self.checkpoint = Some(a.checkpoint_sha256.clone());
                self.space.saw(&a.checkpoint_sha256);
                Ok(a)
            }
            Err(status) => {
                metrics::counter!(FAILED).increment(1);
                tracing::warn!(error = %status, "Embed failed; the next cycle asks again");
                Err(())
            }
        }
    }

    async fn list(&self, scope: &Scope, checkpoint: String) -> Result<Vec<EmbeddingWork>, Status> {
        let mut client = self.db.clone();
        let request = ListEmbeddingWorkRequest {
            scope: Some(scope.clone()),
            checkpoint_sha256: checkpoint,
            limit: WORK_LIMIT,
        };
        Deadline::none()
            .call(self.db_ceiling, Request::new(request), |r| async move {
                client.list_embedding_work(r).await
            })
            .await
            .map(|a| a.into_inner().work)
    }

    /// One `SetEmbedding` per row, each once. False when any call failed.
    async fn store(
        &self,
        scope: &Scope,
        rows: Vec<EmbeddingWork>,
        answer: EmbedResponse,
        cycle: &mut Cycle,
    ) -> bool {
        let mut answered = true;
        for (row, vector) in rows.into_iter().zip(answer.embeddings) {
            let mut client = self.db.clone();
            let request = SetEmbeddingRequest {
                scope: Some(scope.clone()),
                id: row.id,
                for_version: row.version,
                checkpoint_sha256: answer.checkpoint_sha256.clone(),
                model: answer.model.clone(),
                embedding: vector.values,
            };
            let id = request.id.clone();
            match Deadline::none()
                .call(self.db_ceiling, Request::new(request), |r| async move {
                    client.set_embedding(r).await
                })
                .await
            {
                Ok(a) if a.get_ref().written => cycle.written += 1,
                Ok(_) => cycle.not_written += 1,
                Err(status) => {
                    answered = false;
                    tracing::warn!(%id, error = %status, "SetEmbedding failed; a later cycle asks again");
                }
            }
        }
        answered
    }
}
