//! The nine `MemoryService` handlers. Split out of `service.rs` along the seam
//! its `mod handlers;` documents: the trait implementation is here, and
//! everything it calls stayed there, in `tags`, or in `caller` (`AdjustHeat`, `ListHeatTargets`).
//!
//! Each handler refuses `write`'s client leaf first (yaadgaar #1289), checks
//! what the logic tier refuses before any upstream call, then makes its calls
//! under one `Deadline` (ADR-1019).

use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_lifecycle::serve_tls::caller_common_name;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use super::caller::{refuse, WRITE_CALLER};
use super::submit::check_content;
use super::tags::distinct;
use super::{
    check_anchor_reason, check_mask, check_page_size, observed, one, scanned_fields, tel_scope,
    write_key, Memory, SERVICE,
};
use crate::pb::yadgar::common::v1::Meta;
use crate::pb::yadgar::memory::v1 as db;
use crate::pb::yadgar::memoryapi::v1 as api;
use crate::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;

/// Refuse `write`'s client leaf on `rpc` (yaadgaar #1289). `write` reaches
/// this port for `ApplyQueuedWrite` alone; every `MemoryService` verb that
/// does not already admit one other name runs this first.
fn refuse_write(rpc: &'static str, caller: Option<&str>) -> Result<(), Status> {
    refuse(rpc, WRITE_CALLER, caller)
}

#[tonic::async_trait]
impl MemoryService for Memory {
    async fn create_memory(
        &self,
        request: Request<api::CreateMemoryRequest>,
    ) -> Result<Response<api::CreateMemoryResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(
            SERVICE,
            "CreateMemory",
            Kind::Write,
            tel_scope(req.scope.as_ref()),
        );
        observed(call, one, async move {
            refuse_write("CreateMemory", caller.as_deref())?;
            self.create(deadline, req).await
        })
        .await
    }

    /// Queues a create (queue QU7). The peer's verified common name is read
    /// here, before the request is consumed, and the gate in `caller`
    /// decides.
    async fn submit_memory(
        &self,
        request: Request<api::SubmitMemoryRequest>,
    ) -> Result<Response<api::SubmitMemoryResponse>, Status> {
        self.submit_memory_as(caller_common_name(&request).as_deref(), request)
            .await
    }

    async fn read_memory(
        &self,
        request: Request<api::ReadMemoryRequest>,
    ) -> Result<Response<api::ReadMemoryResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(
            SERVICE,
            "ReadMemory",
            Kind::Read,
            tel_scope(req.scope.as_ref()),
        );
        observed(call, one, async move {
            refuse_write("ReadMemory", caller.as_deref())?;
            let sent = db::GetMemoryRequest {
                scope: req.scope.clone(),
                id: req.id,
            };
            let answer = self
                .db(deadline, "GetMemory", sent, |mut c, r| async move {
                    c.get_memory(r).await
                })
                .await?;
            let ids = distinct(answer.memory.iter().flat_map(|m| &m.tags));
            let named = self.name(deadline, req.scope, ids).await;
            Ok(api::ReadMemoryResponse {
                memory: answer.memory,
                tag_rows: named.tag_rows,
                warnings: named.warnings,
            })
        })
        .await
    }

    async fn batch_read_memories(
        &self,
        request: Request<api::BatchReadMemoriesRequest>,
    ) -> Result<Response<api::BatchReadMemoriesResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(
            SERVICE,
            "BatchReadMemories",
            Kind::Read,
            tel_scope(req.scope.as_ref()),
        );
        observed(
            call,
            |r: &api::BatchReadMemoriesResponse| r.memories.len(),
            async move {
                refuse_write("BatchReadMemories", caller.as_deref())?;
                let sent = db::BatchGetMemoriesRequest {
                    scope: req.scope.clone(),
                    ids: req.ids,
                };
                let answer = self
                    .db(deadline, "BatchGetMemories", sent, |mut c, r| async move {
                        c.batch_get_memories(r).await
                    })
                    .await?;
                let ids = distinct(answer.memories.iter().flat_map(|m| &m.tags));
                let named = self.name(deadline, req.scope, ids).await;
                Ok(api::BatchReadMemoriesResponse {
                    memories: answer.memories,
                    tag_rows: named.tag_rows,
                    warnings: named.warnings,
                })
            },
        )
        .await
    }

    async fn find_memories(
        &self,
        request: Request<api::FindMemoriesRequest>,
    ) -> Result<Response<api::FindMemoriesResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(
            SERVICE,
            "FindMemories",
            Kind::Read,
            tel_scope(req.scope.as_ref()),
        );
        observed(
            call,
            |r: &api::FindMemoriesResponse| r.memories.len(),
            async move {
                refuse_write("FindMemories", caller.as_deref())?;
                check_page_size(req.page_size)?;
                let sent = db::ListMemoriesRequest {
                    scope: req.scope.clone(),
                    page_size: req.page_size,
                    page_token: req.page_token,
                };
                let answer = self
                    .db(deadline, "ListMemories", sent, |mut c, r| async move {
                        c.list_memories(r).await
                    })
                    .await?;
                let ids = distinct(answer.memories.iter().flat_map(|m| &m.tags));
                let named = self.name(deadline, req.scope, ids).await;
                Ok(api::FindMemoriesResponse {
                    memories: answer.memories,
                    next_page_token: answer.next_page_token,
                    tag_rows: named.tag_rows,
                    warnings: named.warnings,
                })
            },
        )
        .await
    }

    async fn edit_memory(
        &self,
        request: Request<api::EditMemoryRequest>,
    ) -> Result<Response<api::EditMemoryResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(
            SERVICE,
            "EditMemory",
            Kind::Write,
            tel_scope(req.scope.as_ref()),
        );
        observed(call, one, async move {
            refuse_write("EditMemory", caller.as_deref())?;
            let key = write_key(req.idempotency.as_ref())?.to_string();
            check_anchor_reason(req.anchor_reason.as_ref())?;
            let paths = req
                .update_mask
                .as_ref()
                .map_or(&[][..], |m| m.paths.as_slice());
            check_mask(paths)?;
            // A memory holds text: an edit that writes `content` writes text.
            if paths.iter().any(|p| p == "content") {
                check_content(&req.content)?;
            }
            // M23: only the scanned fields the mask writes, before ResolveTags.
            let fields = scanned_fields(
                &req.content,
                req.anchor_reason.as_ref(),
                &req.tags,
                |field| paths.iter().any(|p| p == field),
            );
            self.scan.check(deadline, fields).await?;
            // Tags are resolved only when the edit writes them.
            let names = if paths.iter().any(|p| p == "tags") {
                req.tags
            } else {
                Vec::new()
            };
            let resolved = self
                .resolve(deadline, req.scope.clone(), &key, names)
                .await?;
            let sent = db::UpdateMemoryRequest {
                idempotency: req.idempotency,
                scope: req.scope,
                id: req.id,
                expect_version: req.expect_version,
                memory: Some(db::Memory {
                    content: req.content,
                    tags: resolved.ids,
                    source_path: req.source_path,
                    provenance_agent: req.provenance_agent,
                    is_anchor: req.is_anchor,
                    valid_until: req.valid_until,
                    anchor_reason: req.anchor_reason,
                    ..Default::default()
                }),
                update_mask: req.update_mask,
            };
            let answer = self
                .db(deadline, "UpdateMemory", sent, |mut c, r| async move {
                    c.update_memory(r).await
                })
                .await?;
            Ok(api::EditMemoryResponse {
                meta: answer.meta,
                tags: resolved.tags,
            })
        })
        .await
    }

    async fn remove_memory(
        &self,
        request: Request<api::RemoveMemoryRequest>,
    ) -> Result<Response<api::RemoveMemoryResponse>, Status> {
        let deadline = Deadline::of(&request);
        let caller = caller_common_name(&request);
        let req = request.into_inner();
        let call = Call::start(
            SERVICE,
            "RemoveMemory",
            Kind::Write,
            tel_scope(req.scope.as_ref()),
        );
        observed(call, one, async move {
            refuse_write("RemoveMemory", caller.as_deref())?;
            write_key(req.idempotency.as_ref())?;
            let sent = db::DeleteMemoryRequest {
                idempotency: req.idempotency,
                scope: req.scope,
                id: req.id,
                expect_version: req.expect_version,
            };
            self.db(deadline, "DeleteMemory", sent, |mut c, r| async move {
                c.delete_memory(r).await
            })
            .await?;
            Ok(api::RemoveMemoryResponse {})
        })
        .await
    }

    /// The peer's verified common name is read here, before the request is
    /// consumed, and the gate in `caller` decides (ADR-1834).
    async fn adjust_heat(
        &self,
        request: Request<api::AdjustHeatRequest>,
    ) -> Result<Response<api::AdjustHeatResponse>, Status> {
        self.adjust_heat_as(caller_common_name(&request).as_deref(), request)
            .await
    }

    /// The same gate as `adjust_heat`, with the same constant (M27,
    /// ADR-1834): the name is read here, before the request is consumed.
    async fn list_heat_targets(
        &self,
        request: Request<api::ListHeatTargetsRequest>,
    ) -> Result<Response<api::ListHeatTargetsResponse>, Status> {
        self.list_heat_targets_as(caller_common_name(&request).as_deref(), request)
            .await
    }
}

impl Memory {
    /// The `CreateMemory` path (M5, M23): the logic tier's refusals, the
    /// secret scan, `ResolveTags`, then memory-db. `CreateMemory` runs it for
    /// the gateway and `ApplyQueuedWrite` for `write`, with the job's `Scope`
    /// and key (queue QU7), so the two cannot drift.
    pub(super) async fn create(
        &self,
        deadline: Deadline,
        req: api::CreateMemoryRequest,
    ) -> Result<api::CreateMemoryResponse, Status> {
        let key = write_key(req.idempotency.as_ref())?.to_string();
        check_content(&req.content)?;
        check_anchor_reason(req.anchor_reason.as_ref())?;
        // M23: the scan before any upstream call, ResolveTags included.
        let every = |_: &str| true;
        let fields = scanned_fields(&req.content, req.anchor_reason.as_ref(), &req.tags, every);
        self.scan.check(deadline, fields).await?;
        let resolved = self
            .resolve(deadline, req.scope.clone(), &key, req.tags)
            .await?;
        // Only the two Meta fields the caller may state (ADR-1621);
        // memory-db assigns every other one.
        let sent = db::CreateMemoryRequest {
            idempotency: req.idempotency,
            scope: req.scope,
            memory: Some(db::Memory {
                meta: Some(Meta {
                    visibility: req.visibility,
                    team_id: req.team_id,
                    ..Default::default()
                }),
                content: req.content,
                tags: resolved.ids,
                source_path: req.source_path,
                provenance_agent: req.provenance_agent,
                is_anchor: req.is_anchor,
                valid_until: req.valid_until,
                anchor_reason: req.anchor_reason,
                ..Default::default()
            }),
        };
        let answer = self
            .db(deadline, "CreateMemory", sent, |mut c, r| async move {
                c.create_memory(r).await
            })
            .await?;
        Ok(api::CreateMemoryResponse {
            meta: answer.meta,
            tags: resolved.tags,
        })
    }
}
