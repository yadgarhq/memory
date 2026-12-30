//! The tag flow (D51, ADR-1796, ADR-1799; plans/the-memory-module.md, "Tags").
//!
//! **A WRITE RESOLVES, THEN STORES IDS.** On Create, and on Edit when the mask
//! holds `tags`, `memory` calls `ResolveTags` with the submitted names,
//! `reject_unknown = false` and key `memory:<key>` (ADR-1643). memory-db
//! receives the returned ids, distinct, in first-occurrence order, never the
//! submitted strings. When `ResolveTags` fails, the write fails with its
//! status and memory-db is not called (ADR-1644). A write with no tags makes no
//! tag call.
//!
//! **A READ NAMES, AND FAILS OPEN.** A read whose records carry tags takes the
//! distinct stored ids of every record in the response and sends them to
//! `BatchGetTags` in chunks of at most [`TAG_MAX_IDS`], in order, one call at
//! a time: `ceil(n/500)` calls (D9). It returns tag's rows beside the records,
//! the chunks' rows joined in chunk order. When a call fails with any status,
//! the read still answers OK, with the ids, no rows (rows from earlier chunks
//! are dropped), and the warning `TAG_NAMES_UNAVAILABLE: <code>`. No later
//! chunk is sent.
//!
//! **ONE DEADLINE.** Every chunk uses the caller's one `Deadline`, an absolute
//! point. Each call is bounded by the lesser of tag's ceiling and the time the
//! caller has left (ADR-1019), so the chunks together never outlast the
//! caller. The ceiling applies to each call, not to the sum.

use std::collections::HashSet;

use tonic::Status;
use yadgar_dial::Deadline;
use yadgar_telemetry::grpc::status_name;

use super::{Memory, TAG_KEY_PREFIX};
use crate::pb::yadgar::common::v1::{Idempotency, Scope};
use crate::pb::yadgar::tag::v1::{ResolvedTag, Tag};
use crate::pb::yadgar::tagapi::v1 as api;

/// The warning a read carries when its tag names could not be fetched.
pub const TAG_NAMES_UNAVAILABLE: &str = "TAG_NAMES_UNAVAILABLE";

/// The most ids one `BatchGetTags` takes: `tag.proto` says "1-500 ids", and
/// tag answers more with `INVALID_ARGUMENT`.
pub const TAG_MAX_IDS: usize = 500; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — tag.proto states it.

/// What a write stores and what it answers.
#[derive(Debug, Default)]
pub(super) struct Resolved {
    /// The ids memory-db stores: distinct, in first-occurrence order.
    pub ids: Vec<String>,
    /// tag's `ResolvedTag` rows, as it returned them.
    pub tags: Vec<ResolvedTag>,
}

/// What a read returns beside its records.
#[derive(Debug, Default)]
pub(super) struct Named {
    pub tag_rows: Vec<Tag>,
    pub warnings: Vec<String>,
}

/// `ids` without repeats, in first-occurrence order.
pub(super) fn distinct<'a>(ids: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut seen: HashSet<&'a str> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for id in ids {
        if seen.insert(id.as_str()) {
            out.push(id.clone());
        }
    }
    out
}

/// tag's `ResolveTags` answer, checked before anything is stored. tag answers
/// one row per DISTINCT normalised name, so fewer rows than names is normal
/// (`Decision` and `decision` are one row). No rows at all for a non-empty
/// list, or a row with no id, is a contract break by tag: storing the write
/// would store it without its tags, the silent drop ADR-1644 forbids. So it is
/// refused `INTERNAL` and memory-db is not called.
fn check_answer(names: usize, tags: &[ResolvedTag]) -> Result<(), Status> {
    if tags.is_empty() {
        tracing::error!(names, "tag answered ResolveTags with no rows");
        return Err(Status::internal(
            "the tag service answered with no tags for a tagged write; nothing was stored",
        ));
    }
    if let Some(tag) = tags.iter().find(|t| t.id.is_empty()) {
        tracing::error!(submitted = %tag.submitted, "tag answered ResolveTags with an empty id");
        return Err(Status::internal(
            "the tag service answered a tag with no id; nothing was stored",
        ));
    }
    Ok(())
}

impl Memory {
    /// Resolve a write's tag names (D51). No names, no call.
    pub(super) async fn resolve(
        &self,
        deadline: Deadline,
        scope: Option<Scope>,
        key: &str,
        names: Vec<String>,
    ) -> Result<Resolved, Status> {
        if names.is_empty() {
            return Ok(Resolved::default());
        }
        let count = names.len();
        let request = api::ResolveTagsRequest {
            idempotency: Some(Idempotency {
                key: format!("{TAG_KEY_PREFIX}{key}"),
            }),
            scope,
            tags: names,
            reject_unknown: false,
        };
        let answer = self
            .tag(deadline, "ResolveTags", request, |mut c, r| async move {
                c.resolve_tags(r).await
            })
            .await?;
        check_answer(count, &answer.tags)?;
        Ok(Resolved {
            ids: distinct(answer.tags.iter().map(|t| &t.id)),
            tags: answer.tags,
        })
    }

    /// Name a read's stored tag ids, failing open (MO18, ADR-1799). No ids,
    /// no call.
    pub(super) async fn name(
        &self,
        deadline: Deadline,
        scope: Option<Scope>,
        ids: Vec<String>,
    ) -> Named {
        if ids.is_empty() {
            return Named::default();
        }
        let mut tag_rows = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(TAG_MAX_IDS) {
            let request = api::BatchGetTagsRequest {
                scope: scope.clone(),
                ids: chunk.to_vec(),
            };
            match self
                .tag(deadline, "BatchGetTags", request, |mut c, r| async move {
                    c.batch_get_tags(r).await
                })
                .await
            {
                Ok(answer) => tag_rows.extend(answer.tags),
                Err(status) => {
                    return Named {
                        tag_rows: Vec::new(),
                        warnings: vec![unavailable(&status)],
                    }
                }
            }
        }
        Named {
            tag_rows,
            warnings: Vec::new(),
        }
    }
}

/// `TAG_NAMES_UNAVAILABLE: <code>`, the code as gRPC names it.
pub(super) fn unavailable(status: &Status) -> String {
    format!("{TAG_NAMES_UNAVAILABLE}: {}", status_name(status))
}
