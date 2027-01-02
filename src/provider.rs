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
//! - each hit becomes a `Candidate`: the memory id as `urn`, the snippet, the
//!   score as `provider_score` with the hit's `score_kind` (MO7 (a); an
//!   older memory-db's `SCORE_KIND_UNSPECIFIED` is `SCORE_KIND_BM25`,
//!   ADR-1638), the provider name `memory`, and the stored tag ids unchanged
//!   (ADR-1665).
//!
//! **THE VECTOR ARM** (M20; recall.proto `SearchRequest` field 7; ADR-1664,
//! ADR-1820). The embedding worker shares what it last saw from `embed`
//! (`embedding::Space`):
//!
//! - an empty `query_embedding` goes as an empty one, with no checkpoint, and
//!   the answer is not partial: no vector arm runs, so it drops nothing;
//! - `query_embedding` with the checkpoint the worker last saw goes to
//!   memory-db with that checkpoint, and memory-db fuses both arms. When
//!   memory-db answers `stale_vectors` (some rows in the read set carry
//!   another checkpoint), the answer is partial: the vector arm cannot see
//!   those rows (ADR-1820 point 4, yaadgaar #1156). memory-db's answer is the
//!   only source of that signal (M32, yaadgaar #1440, ADR-1896);
//! - `query_embedding` with any other checkpoint, or with none, or while the
//!   worker has seen none (it is off, or `embed` has not answered yet), is
//!   not used: memory-db gets an empty one and the BM25 arm answers alone,
//!   partial, whatever `stale_vectors` says;
//! - with an empty `query_embedding`, `stale_vectors` is not read.
//!
//! **THE ONE REFUSAL TURNED INTO AN ANSWER** (ADR-1919 (2)). memory-db
//! answering `DEADLINE_EXCEEDED`, or memory's own memory-db ceiling cutting the
//! call, is OK with no candidates and `partial = true`: recall wants partial
//! results, not a failure (recall.proto `SearchResponse.partial`). A cut by
//! the CALLER's own deadline (its `grpc-timeout` was the smaller bound), and
//! dial's refusal to send when no more than its margin is left, pass through
//! as `DEADLINE_EXCEEDED`: recall counts that status at its bound as the
//! bound (recall step 7). Every other refusal reaches the caller unchanged;
//! an unreachable memory-db is `UNAVAILABLE`.
//! A partial answer stays outcome `OK` on `yadgar_calls_total` (ADR-0558: every
//! outcome label is a `status_name` value, and the ScaledObject scales on
//! `outcome="OK"`). It logs at WARN and counts on [`PARTIAL`].

use tonic::{Code, Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_lifecycle::serve_tls::caller_common_name;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use crate::embedding::Seen;
use crate::pb::yadgar::memory::v1 as db;
use crate::pb::yadgar::recall::v1::retrieval_provider_service_server::RetrievalProviderService;
use crate::pb::yadgar::recall::v1::{Candidate, ScoreKind, SearchRequest, SearchResponse};
use crate::service::{observed, refuse, tel_scope, Failed, Memory, SERVICE, WRITE_CALLER};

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

/// What a `Search` made of the vector arm (see the module comment).
#[derive(Clone, Copy)]
struct Arm {
    /// The query carried a vector on another checkpoint, or on none: memory-db
    /// gets an empty one, and the answer is partial.
    dropped: bool,
    /// memory-db gets the query's vector.
    sent: bool,
}

impl Arm {
    /// Whether memory-db's answer makes the search partial: a dropped vector,
    /// or `stale_vectors` on a search that sent one.
    fn partial(self, found: &db::SearchMemoriesResponse) -> bool {
        self.dropped || (self.sent && found.stale_vectors)
    }
}

/// The `SearchMemories` request a `Search` sends, and what it made of the
/// vector arm. `seen` is what the embedding worker last saw; `None` when no
/// worker runs.
fn search_memories(req: SearchRequest, seen: Option<Seen>) -> (db::SearchMemoriesRequest, Arm) {
    let (query_embedding, query_embedding_checkpoint_sha256, dropped) =
        if req.query_embedding.is_empty() {
            (Vec::new(), String::new(), false)
        } else {
            match seen {
                Some(Seen {
                    checkpoint: Some(current),
                }) if current == req.query_embedding_checkpoint_sha256 => {
                    (req.query_embedding, current, false)
                }
                _ => (Vec::new(), String::new(), true),
            }
        };
    let arm = Arm {
        dropped,
        sent: !query_embedding.is_empty(),
    };
    let request = db::SearchMemoriesRequest {
        scope: req.scope,
        query_text: req.query_text,
        limit: req.limit.min(LIMIT_MAX),
        exclude_ids: req.exclude_urns,
        require_tags: req.require_tag_sets,
        query_embedding,
        query_embedding_checkpoint_sha256,
    };
    (request, arm)
}

/// One hit as recall's candidate.
fn candidate(hit: db::MemoryHit) -> Candidate {
    // The hit's kind as sent, except an older memory-db's unset kind, which
    // is BM25 (memory.proto `MemoryHit.score_kind`).
    let score_kind = match hit.score_kind {
        0 => ScoreKind::Bm25.into(),
        kind => kind,
    };
    Candidate {
        urn: hit.id,
        snippet: hit.snippet,
        provider_score: hit.score,
        score_kind,
        provider: PROVIDER.to_string(),
        attributes: Default::default(),
        tags: hit.tags,
        // A memory has no sections: no anchor and no heading path. Only a wiki
        // section hit sets them (ADR-1679, recall.proto `Candidate`).
        anchor: String::new(),
        heading_path: Vec::new(),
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
            let (sent, arm) = search_memories(req, self.space.as_ref().map(|s| s.seen()));
            let answer = self
                .db_classified(deadline, "SearchMemories", sent, |mut c, r| async move {
                    c.search_memories(r).await
                })
                .await;
            match answer {
                Ok(found) => {
                    let partial = arm.partial(&found);
                    if partial {
                        tracing::warn!(
                            dropped = arm.dropped,
                            "the vector arm could not see every row; answering partial"
                        );
                        metrics::counter!(PARTIAL).increment(1);
                    }
                    Ok(SearchResponse {
                        candidates: found.hits.into_iter().map(candidate).collect(),
                        partial,
                    })
                }
                Err(Failed::CeilingCut(_)) => {
                    tracing::warn!("memory-db ran past its ceiling; answering partial");
                    metrics::counter!(PARTIAL).increment(1);
                    Ok(SearchResponse {
                        candidates: Vec::new(),
                        partial: true,
                    })
                }
                Err(Failed::Answered(status)) if status.code() == Code::DeadlineExceeded => {
                    tracing::warn!("memory-db ran out of time; answering partial");
                    metrics::counter!(PARTIAL).increment(1);
                    Ok(SearchResponse {
                        candidates: Vec::new(),
                        partial: true,
                    })
                }
                Err(failed) => Err(failed.into_status()),
            }
        })
        .await
    }
}
