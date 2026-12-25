//! `RetrievalProviderService`, memory's side of recall's fan-out
//! (`yadgar.recall.v1`, plans/the-memory-module.md, M12).
//!
//! **ONE CALL, NO TAG HOP.** `Search` is one `SearchMemories` on memory-db,
//! inside the caller's deadline and the memory-db ceiling (ADR-1019), and
//! nothing else:
//!
//! - scope, text and limit go through as sent; `exclude_urns` becomes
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

use tonic::{Code, Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::pb::yadgar::memory::v1 as db;
use crate::pb::yadgar::recall::v1::retrieval_provider_service_server::RetrievalProviderService;
use crate::pb::yadgar::recall::v1::{Candidate, ScoreKind, SearchRequest, SearchResponse};
use crate::service::{observed, tel_scope, Memory, SERVICE};

/// The name every candidate carries in `Candidate.provider`, and the one
/// recall registers this provider under.
pub const PROVIDER: &str = "memory";

/// The `SearchMemories` request a `Search` sends.
fn search_memories(req: SearchRequest) -> db::SearchMemoriesRequest {
    db::SearchMemoriesRequest {
        scope: req.scope,
        query_text: req.query_text,
        limit: req.limit,
        exclude_ids: req.exclude_urns,
        require_tags: req.require_tag_sets,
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
        let req = request.into_inner();
        let call = Call::start(SERVICE, "Search", Kind::Read, tel_scope(req.scope.as_ref()));
        observed(call, candidates, async move {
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
                    tracing::info!("memory-db ran out of time; answering partial");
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
