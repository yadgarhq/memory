//! **`SubmitMemory`: THE PRODUCER HALF OF THE QUEUED CREATE** (queue QU7;
//! ADR-1701 QQ3; plans/the-queue-module.md, "Behaviour (`memory`, the
//! producer)").
//!
//! In order, each step before any upstream call but the last:
//!
//! 1. The caller gate: the gateway's leaf alone ([`GATEWAY_CALLER`]). It is
//!    the one caller that attests a `Scope`; `write` is refused here.
//! 2. The checks that need no corpus and no store: the key, `anchor_reason`'s
//!    bound, non-empty `content`, the visibility and the team rule
//!    (memory-db's request-only refusals, `src/write/validate.rs`). A
//!    failure is `INVALID_ARGUMENT` and nothing is queued.
//! 3. The shared secret scan (ADR-1702 QQ6) over `content`,
//!    `anchor_reason`, each tag, `source_path` and `provenance_agent` (#1182,
//!    the coordinator decision of 2026-12-24). The same `SecretScan`, so the
//!    same four-permit bound. Tags are resolved only at apply, after the scan
//!    passed.
//! 4. The seal (ADR-1703 QQ13, `seal`), then `EnqueueWrite` bounded by the
//!    caller's deadline and `queue.requestTimeoutSeconds`. `OK` answers
//!    `{idempotency_key, job_id}`. `RESOURCE_EXHAUSTED` and
//!    `INVALID_ARGUMENT` pass through, code and message. Every other failure,
//!    a cut-off included, is `UNAVAILABLE`: nothing was accepted.
//!
//! No `tag` and no memory-db call is made. A log line names a field, a code
//! or a token, never content, a key or a seal (#1247).

use std::future::Future;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tonic::transport::Channel;
use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use super::caller::{admit_only, GATEWAY_CALLER};
use super::seal::SealKeys;
use super::{
    check_anchor_reason, observed, one, scanned_fields, tel_scope, write_key, Bound, Hop, Memory,
    SERVICE,
};
use crate::pb::yadgar::common::v1::{Scope, Visibility};
use crate::pb::yadgar::memoryapi::v1 as api;
use crate::pb::yadgar::queue::v1::WriteTarget;
use crate::pb::yadgar::queueapi::v1 as queueapi;
use crate::pb::yadgar::queueapi::v1::queue_service_client::QueueServiceClient;

/// The prefix of a job's summary: what a notice says was attempted.
pub const SUMMARY_PREFIX: &str = "create_memory: ";

/// How many characters of `content` a summary keeps (the plan, "The
/// notice"). Characters, not bytes: a byte cut would split a code point.
pub const SUMMARY_CHARS: usize = 120; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — the plan's summary length; 15 + 120 x 4 bytes fits queue-db's 512.

/// The summary a notice shows for `content`.
pub fn summary(content: &str) -> String {
    let head: String = content.chars().take(SUMMARY_CHARS).collect();
    format!("{SUMMARY_PREFIX}{head}")
}

/// D9's fingerprint of a create (the memory plan, "Idempotency":
/// memoryapi `CreateMemory`, "as memory-db's, over the request's own
/// fields"): SHA-256 over content, the tags as submitted and in order,
/// source_path, provenance_agent, is_anchor, anchor_reason, valid_until,
/// visibility as sent and team_id. `scope` and `idempotency` are excluded.
///
/// The encoding is memory-db's (`src/write/payload.rs`): a tag byte per
/// field, every string with its length, every optional with a presence byte,
/// so `["ab"]` and `["a", "b"]` differ and an absent `source_path` differs
/// from an empty one. `queue-db` compares it only with another fingerprint
/// `memory` computed, so it need not equal memory-db's digest.
pub fn fingerprint(req: &api::SubmitMemoryRequest) -> [u8; 32] {
    let mut out = Vec::new();
    string(&mut out, 1, &req.content);
    out.push(2);
    out.extend_from_slice(&(req.tags.len() as u64).to_le_bytes());
    for tag in &req.tags {
        string(&mut out, 3, tag);
    }
    optional(&mut out, 4, req.source_path.as_deref());
    optional(&mut out, 5, req.provenance_agent.as_deref());
    out.push(6);
    out.push(u8::from(req.is_anchor));
    optional(&mut out, 7, req.anchor_reason.as_deref());
    out.push(8);
    match &req.valid_until {
        Some(t) => {
            out.push(1);
            out.extend_from_slice(&t.seconds.to_le_bytes());
            out.extend_from_slice(&t.nanos.to_le_bytes());
        }
        None => out.push(0),
    }
    out.push(9);
    out.extend_from_slice(&req.visibility.to_le_bytes());
    string(&mut out, 10, &req.team_id);
    Sha256::digest(&out).into()
}

fn string(out: &mut Vec<u8>, tag: u8, value: &str) {
    out.push(tag);
    out.extend_from_slice(&(value.len() as u64).to_le_bytes());
    out.extend_from_slice(value.as_bytes());
}

fn optional(out: &mut Vec<u8>, tag: u8, value: Option<&str>) {
    match value {
        Some(v) => {
            out.push(1);
            string(out, tag, v);
        }
        None => {
            out.push(0);
            out.push(tag);
        }
    }
}

/// The refusal of empty content, shared by `SubmitMemory` and `CreateMemory`
/// so the queued and the synchronous path give one answer.
pub(super) fn check_content(content: &str) -> Result<(), Status> {
    if content.is_empty() {
        return Err(Status::invalid_argument(
            "content is empty; a memory holds text",
        ));
    }
    Ok(())
}

/// The request-only refusals memory-db makes on a create, made here so a
/// queued job does not carry them to a notice: non-empty content, a known
/// visibility, PROJECT with a project, and the team rule.
fn check_create(scope: Option<&Scope>, req: &api::SubmitMemoryRequest) -> Result<(), Status> {
    check_content(&req.content)?;
    let team_ids = scope.map_or(&[][..], |s| s.team_ids.as_slice());
    let project = scope.map_or("", |s| s.project_id.as_str());
    let visibility = Visibility::try_from(req.visibility).map_err(|_| {
        Status::invalid_argument(format!("visibility {} is not a Visibility", req.visibility))
    })?;
    match visibility {
        Visibility::Project if project.is_empty() => Err(Status::invalid_argument(
            "visibility PROJECT needs a scope.project_id; there is no project",
        )),
        Visibility::Team if req.team_id.is_empty() => Err(Status::invalid_argument(
            "team_id is required when visibility is TEAM",
        )),
        Visibility::Team if !team_ids.contains(&req.team_id) => Err(Status::invalid_argument(
            format!("team_id {} is not one of the caller's teams", req.team_id),
        )),
        Visibility::Team => Ok(()),
        _ if !req.team_id.is_empty() => Err(Status::invalid_argument(format!(
            "team_id must be empty unless visibility is TEAM; it is {} with visibility {}",
            req.team_id,
            visibility.as_str_name()
        ))),
        _ => Ok(()),
    }
}

/// `queue`'s answer as `SubmitMemory` returns it: `RESOURCE_EXHAUSTED` and
/// `INVALID_ARGUMENT` unchanged, everything else `UNAVAILABLE`.
fn enqueue_failed(status: Status) -> Status {
    match status.code() {
        tonic::Code::ResourceExhausted | tonic::Code::InvalidArgument => status,
        code => {
            tracing::warn!(?code, "EnqueueWrite failed; nothing was queued");
            Status::unavailable(format!(
                "the write was not queued: queue answered {code:?}; retry with the same key"
            ))
        }
    }
}

impl Memory {
    /// The same `memory`, enqueueing through a `queue` channel dialled with
    /// `ceiling` (queue QU7).
    #[must_use]
    pub fn with_queue(mut self, queue: Channel, ceiling: Duration) -> Self {
        self.queue = Some((QueueServiceClient::new(queue), ceiling));
        self
    }

    /// The same `memory`, sealing and verifying with `keys` (ADR-1703 QQ13).
    #[must_use]
    pub fn with_seal_keys(mut self, keys: SealKeys) -> Self {
        self.seal = Some(std::sync::Arc::new(keys));
        self
    }

    /// Send one request to `queue`.
    async fn queue<Q, R, F, Fut>(
        &self,
        deadline: Deadline,
        rpc: &'static str,
        request: Q,
        send: F,
    ) -> Result<R, Status>
    where
        F: FnOnce(QueueServiceClient<Channel>, Request<Q>) -> Fut,
        Fut: Future<Output = Result<Response<R>, Status>>,
    {
        let Some((client, ceiling)) = self.queue.clone() else {
            return Err(Status::unavailable(
                "memory has no queue hop configured, so nothing can be queued",
            ));
        };
        let bound = Bound {
            hop: Hop::Queue,
            ceiling,
            deadline,
        };
        bound.send(rpc, client, request, send).await
    }

    /// `SubmitMemory` as `caller`: the gate, the checks, the scan, the seal,
    /// then `EnqueueWrite`.
    ///
    /// Public so `tests/submit.rs` can drive it with a chosen name. The trait
    /// method is the only path a network caller has, and it always passes
    /// the handshake's name.
    pub async fn submit_memory_as(
        &self,
        caller: Option<&str>,
        request: Request<api::SubmitMemoryRequest>,
    ) -> Result<Response<api::SubmitMemoryResponse>, Status> {
        let call = Call::start(
            SERVICE,
            "SubmitMemory",
            Kind::Write,
            tel_scope(request.get_ref().scope.as_ref()),
        );
        let deadline = Deadline::of(&request);
        let req = request.into_inner();
        observed(call, one, async move {
            admit_only(
                "SubmitMemory",
                GATEWAY_CALLER,
                "the gateway only (queue QU7)",
                caller,
            )?;
            let key = write_key(req.idempotency.as_ref())?.to_string();
            check_anchor_reason(req.anchor_reason.as_ref())?;
            check_create(req.scope.as_ref(), &req)?;
            let mut fields =
                scanned_fields(&req.content, req.anchor_reason.as_ref(), &req.tags, |_| {
                    true
                });
            if let Some(path) = &req.source_path {
                fields.push("source_path", path);
            }
            if let Some(agent) = &req.provenance_agent {
                fields.push("provenance_agent", agent);
            }
            self.scan.check(deadline, fields).await?;
            let Some(keys) = self.seal.as_ref() else {
                tracing::warn!(
                    "SubmitMemory refused: no sealing key is mounted (sealKey.secretName)"
                );
                return Err(Status::unavailable(
                    "memory has no sealing key (sealKey.secretName), so nothing can be queued",
                ));
            };
            let scope = req.scope.clone().unwrap_or_default();
            let payload = prost::Message::encode_to_vec(&req);
            let sent = queueapi::EnqueueWriteRequest {
                idempotency: req.idempotency.clone(),
                seal: keys.seal(&scope, &key, &payload),
                scope: Some(scope),
                target: WriteTarget::MemoryCreate as i32,
                request_fingerprint: fingerprint(&req).to_vec(),
                summary: summary(&req.content),
                payload,
            };
            let answer = self
                .queue(deadline, "EnqueueWrite", sent, |mut c, r| async move {
                    c.enqueue_write(r).await
                })
                .await
                .map_err(enqueue_failed)?;
            Ok(api::SubmitMemoryResponse {
                idempotency_key: key,
                job_id: answer.job_id,
            })
        })
        .await
    }
}
