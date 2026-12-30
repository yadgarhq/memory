//! `RetrievalProviderService`, memory's side of recall's fan-out
//! (`yadgar.recall.v1`, plans/the-memory-module.md, M12).
//!
//! **`write`'S LEAF IS REFUSED FIRST** (yaadgaar #1289). `service::routes`
//! serves this service on the port `write` reaches for `ApplyQueuedWrite`,
//! so `Search` refuses the `write-caller` client certificate with
//! `PERMISSION_DENIED` before the memory-db call (`service::caller::refuse`).
//! No name and every other name pass.
//!
//! **ONE CALL, NO TAG HOP.** `Search` is one `SearchMemories` on memory-db,
//! inside the caller's deadline and the memory-db ceiling (ADR-1019), and
//! nothing else:
//!
//! - scope and text go through as sent. `limit` goes through as sent up to
//!   recall.proto's cap of 50 and is clamped to 50 above it; 0 and negative
//!   values are not changed; `exclude_urns` becomes
//!   `exclude_ids`;
//! - each `TagIdSet` of `require_tag_sets` becomes a `require_tags` set
//!   unchanged. recall resolved the names once (ADR-1799), so `tag` is never
//!   called. The deprecated string `require_tags` is ignored, as recall.proto
//!   says;
//! - `query_embedding` is ignored: memory has only the BM25 arm until M20, and
//!   the answer is not partial for it;
//! - each hit becomes a `Candidate`: the memory id as `urn`, the snippet, the
//!   BM25 score as `provider_score` with `SCORE_KIND_BM25` (ADR-1638), the
//!   provider name `memory`, and the stored tag ids unchanged (ADR-1665).
//!
//! **THE ONE REFUSAL TURNED INTO AN ANSWER.** memory-db answering
//! `DEADLINE_EXCEEDED`, or the bound cutting the call, is OK with no
//! candidates and `partial = true`: recall wants partial results, not a
//! failure (recall.proto `SearchResponse.partial`). Every other refusal
//! reaches the caller unchanged; an unreachable memory-db is `UNAVAILABLE`.
//! A partial answer stays outcome `OK` on `yadgar_calls_total` (ADR-0558: every
//! outcome label is a `status_name` value, and the ScaledObject scales on
//! `outcome="OK"`). It logs at WARN and counts on [`PARTIAL`].

use tonic::{Code, Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_lifecycle::serve_tls::caller_common_name;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::pb::yadgar::memory::v1 as db;
use crate::pb::yadgar::recall::v1::retrieval_provider_service_server::RetrievalProviderService;
use crate::pb::yadgar::recall::v1::{Candidate, ScoreKind, SearchRequest, SearchResponse};
use crate::service::{observed, refuse, tel_scope, Memory, SERVICE, WRITE_CALLER};

/// The name every candidate carries in `Candidate.provider`, and the one
/// recall registers this provider under.
pub const PROVIDER: &str = "memory";

/// The counter of partial answers, no labels. A degraded provider shows here;
/// the call record stays `OK`.
pub const PARTIAL: &str = "yadgar_memory_search_partial_total";

/// recall.proto `SearchRequest.limit`: "recall sends the per-provider cap, 1 to
/// 50." `Search` clamps into this range, so memory-db never sees a value
/// above it (memory-db's own clamp is 200). Only the top is clamped: 0 (proto3
/// unset) goes through as 0 so memory-db applies its own default, and a
/// negative value goes through so memory-db refuses it as before.
const LIMIT_MAX: i32 = 50;

/// The `SearchMemories` request a `Search` sends.
fn search_memories(req: SearchRequest) -> db::SearchMemoriesRequest {
    db::SearchMemoriesRequest {
        scope: req.scope,
        query_text: req.query_text,
        limit: req.limit.min(LIMIT_MAX),
        exclude_ids: req.exclude_urns,
        require_tags: req.require_tag_sets,
        // The vector arm is M20's: until then memory sends no query vector,
        // so memory-db runs its BM25 arm alone.
        query_embedding: Vec::new(),
        query_embedding_checkpoint_sha256: String::new(),
    }
}

/// One hit as recall's candidate.
fn candidate(hit: db::MemoryHit) -> Candidate {
    Candidate {
        urn: hit.id,
        snippet: hit.snippet,
        provider_score: hit.score,
        score_kind: ScoreKind::Bm25.into(),
        provider: PROVIDER.to_string(),
        attributes: Default::default(),
        tags: hit.tags,
    }
}

fn candidates(r: &SearchResponse) -> usize {
    r.candidates.len()
}

#[tonic::async_trait]
impl RetrievalProviderService for Memory {
    async fn search(
        &self,
        request: Request<SearchRequest>,
    ) -> Result<Response<SearchResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(SERVICE, "Search", Kind::Read, tel_scope(req.scope.as_ref()));
        observed(call, candidates, async move {
            refuse("Search", WRITE_CALLER, caller.as_deref())?;
            let sent = search_memories(req);
            let answer = self
                .db(deadline, "SearchMemories", sent, |mut c, r| async move {
                    c.search_memories(r).await
                })
                .await;
            match answer {
                Ok(found) => Ok(SearchResponse {
                    candidates: found.hits.into_iter().map(candidate).collect(),
                    partial: false,
                }),
                Err(status) if status.code() == Code::DeadlineExceeded => {
                    tracing::warn!("memory-db ran out of time; answering partial");
                    metrics::counter!(PARTIAL).increment(1);
                    Ok(SearchResponse {
                        candidates: Vec::new(),
                        partial: true,
                    })
                }
                Err(status) => Err(status),
            }
        })
        .await
    }
}
