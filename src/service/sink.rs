//! **`WriteSinkService.ApplyQueuedWrite`: THE SINK HALF OF THE QUEUED
//! CREATE** (queue QU7; plans/the-queue-module.md, "Behaviour (`memory`, the
//! producer)" and "The seal").
//!
//! In order:
//!
//! 1. The caller gate: `write`'s leaf alone ([`WRITE_CALLER`]), and no name
//!    is a refusal (fail closed). `PERMISSION_DENIED`, which `write` retries
//!    and counts as misconfigured, never a notice.
//! 2. The target: a job whose `target` is not `MEMORY_CREATE` is
//!    `INVALID_ARGUMENT`, before the seal verify (yaadgaar #1289). The seal
//!    does not cover `target`, so with one Secret reused for memory and wiki
//!    a misrouted job would otherwise verify.
//! 3. The seal, over the job's `Scope`, key and RAW payload, before anything
//!    reads the payload (ADR-1703 QQ13). A seal that does not verify is
//!    `INVALID_ARGUMENT` `SEAL_INVALID:`, counted on
//!    `yadgar_memory_seal_refused_total`, and nothing else runs. With no key
//!    mounted (ADR-1851 step 1) the answer is `UNAVAILABLE`, so `write`
//!    retries and nothing is applied unverified.
//! 4. The payload decodes as `CreateMemoryRequest`, else `INVALID_ARGUMENT`.
//! 5. Its `scope` and `idempotency` are REPLACED by the job's, and the
//!    `CreateMemory` path runs unchanged (`Memory::create`): the scan, then
//!    `ResolveTags`, then memory-db. Its status is the answer. On success the
//!    answer is `{}` (D48).
//!
//! **A RETRY IS A REPLAY (D9, ADR-1852).** `write` drains at least once, so
//! the same job can arrive twice. The job's KEY, not its id, reaches tag and
//! memory-db, so the second apply replays at memory-db and writes nothing
//! new. The job's `Scope` carries the `request_id` of the `SubmitMemory`
//! call, so every apply records under it (D67).

use prost::Message;
use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_lifecycle::serve_tls::caller_common_name;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use super::caller::{admit_only, WRITE_CALLER};
use super::seal::{SEAL_INVALID, SEAL_REFUSED};
use super::{observed, one, tel_scope, Memory, SERVICE};
use crate::pb::yadgar::memoryapi::v1 as api;
use crate::pb::yadgar::queue::v1::WriteTarget;
use crate::pb::yadgar::queueapi::v1 as queueapi;
use crate::pb::yadgar::queueapi::v1::write_sink_service_server::WriteSinkService;

impl Memory {
    /// `ApplyQueuedWrite` as `caller`: the gate, the seal, the decode, then
    /// the `CreateMemory` path under the job's `Scope` and key.
    ///
    /// Public so `tests/sink.rs` can drive it with a chosen name. The trait
    /// method is the only path a network caller has, and it always passes
    /// the handshake's name.
    pub async fn apply_queued_write_as(
        &self,
        caller: Option<&str>,
        request: Request<queueapi::ApplyQueuedWriteRequest>,
    ) -> Result<Response<queueapi::ApplyQueuedWriteResponse>, Status> {
        let call = Call::start(
            SERVICE,
            "ApplyQueuedWrite",
            Kind::Write,
            tel_scope(request.get_ref().scope.as_ref()),
        );
        let deadline = Deadline::of(&request);
        let job = request.into_inner();
        observed(call, one, async move {
            admit_only(
                "ApplyQueuedWrite",
                WRITE_CALLER,
                "the write module only (queue QU7)",
                caller,
            )?;
            if job.target != WriteTarget::MemoryCreate as i32 {
                tracing::warn!(job_target = job.target, "refused a job for another target");
                return Err(Status::invalid_argument(format!(
                    "memory applies MEMORY_CREATE jobs only, and this job's target is {}",
                    job.target
                )));
            }
            let Some(keys) = self.seal.as_ref() else {
                tracing::warn!(
                    "ApplyQueuedWrite refused: no sealing key is mounted (sealKey.secretName)"
                );
                return Err(Status::unavailable(
                    "memory has no sealing key (sealKey.secretName), so no job can be verified",
                ));
            };
            let scope = job.scope.unwrap_or_default();
            let key = job.idempotency.map(|i| i.key).unwrap_or_default();
            if !keys.verify(&job.seal, &scope, &key, &job.payload) {
                metrics::counter!(SEAL_REFUSED).increment(1);
                tracing::warn!(
                    token = "SEAL_INVALID",
                    seal_bytes = job.seal.len(),
                    "refused a queued job whose seal does not verify"
                );
                return Err(Status::invalid_argument(SEAL_INVALID));
            }
            let mut req =
                api::CreateMemoryRequest::decode(job.payload.as_slice()).map_err(|e| {
                    tracing::warn!(field = "payload", "a sealed job's payload does not decode");
                    Status::invalid_argument(format!(
                        "the job's payload does not decode as a CreateMemoryRequest: {e}"
                    ))
                })?;
            req.scope = Some(scope);
            req.idempotency = Some(crate::pb::yadgar::common::v1::Idempotency { key });
            self.create(deadline, req).await?;
            Ok(queueapi::ApplyQueuedWriteResponse {})
        })
        .await
    }
}

#[tonic::async_trait]
impl WriteSinkService for Memory {
    /// The peer's verified common name is read here, before the request is
    /// consumed, and the gate decides.
    async fn apply_queued_write(
        &self,
        request: Request<queueapi::ApplyQueuedWriteRequest>,
    ) -> Result<Response<queueapi::ApplyQueuedWriteResponse>, Status> {
        self.apply_queued_write_as(caller_common_name(&request).as_deref(), request)
            .await
    }
}
