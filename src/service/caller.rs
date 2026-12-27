//! **THE CALLER GATE ON `AdjustHeat` AND `ListHeatTargets` (ADR-1834): memory
//! admits the heat module's leaf, and nobody else, on these two verbs.**
//!
//! memory's per-caller certificate gate. Every other `MemoryService` verb is
//! the gateway's to call. Those verbs admit every caller but one: they
//! refuse `write`'s leaf (see below). `AdjustHeat` moves heat, which
//! no caller may write (memoryapi.proto header), so it is the heat module's
//! alone (ADR-1720). `ListHeatTargets` returns the ids and owners of every
//! owner's live memories for heat's decay pass, so it is heat's alone too
//! (M27, MO19, ADR-1842). Both verbs use the ONE constant [`HEAT_CALLER`].
//!
//! mTLS says "one of ours", not "which one". Every module's client leaf
//! verifies against the same internal authority, so verification alone would
//! let the gateway, or any pod holding a leaf, move heat. The verified leaf's
//! common name is the identity, as iam's gate reads it (ADR-0972).
//!
//! **NO NAME IS A REFUSAL.** `caller_common_name` answers `None` for a
//! cleartext listener, a listener running `clientAuth: "off"` or `optional`
//! with no certificate presented, and a leaf whose subject carries no single
//! common name. Each of those is refused: fail closed.
//!
//! **THE GATE IS FIRST (memoryapi.proto, "Precedence").** A refused caller
//! gets `PERMISSION_DENIED` before any other check, an empty key included,
//! and before any upstream call.
//!
//! **THE SEAMS ARE `adjust_heat_as(caller, req)` AND
//! `list_heat_targets_as(caller, req)`, AND THEY ARE THE ONLY PATHS.** Each
//! trait method reads the name off the request, before anything consumes it,
//! because the peer chain lives on its extensions, and hands it here. There is
//! no test-only bypass in the gate: a test drives a seam with the name a
//! handshake would have produced.
//!
//! **THE OTHER VERBS REFUSE `write`'S LEAF, AND ADMIT EVERY OTHER CALLER**
//! (yaadgaar #1289; option (a), taken under ADR-1804). `write` must reach
//! this port for `ApplyQueuedWrite`, and `service::routes` serves
//! `MemoryService` and `RetrievalProviderService` on the same port. So
//! without this refusal a `write` pod could call `CreateMemory`,
//! `EditMemory` or `RemoveMemory` with any `Scope`, and the seal would never
//! run. The read verbs and `Search` (`crate::provider`) refuse it too,
//! because they would leak any owner's memories. [`refuse`] runs first in
//! each of those handlers, before any upstream call and before any state
//! change. A call with no name, or with any other name, passes as before: an
//! install with `clientAuth` off, or a caller that presents no certificate
//! under `optional`, carries no name, so it needs no staged rollout. `SubmitMemory`, `AdjustHeat` and `ListHeatTargets` admit one
//! other name only, so they refuse `write`'s leaf already.
//!
//! **`Call::start` IS THE FIRST STATEMENT OF EACH SEAM**, so no path through
//! it, the refusal included, avoids its telemetry record
//! (`observe-coverage`).

use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_telemetry::observe::Call;
use yadgar_telemetry::pb::yadgar::telemetry::v1::Kind;

use super::{observed, one, tel_scope, write_key, Memory, SERVICE};
use crate::pb::yadgar::memory::v1 as db;
use crate::pb::yadgar::memoryapi::v1 as api;

/// The one client-certificate common name memory admits on `AdjustHeat` and
/// `ListHeatTargets` (ADR-1834; M27 uses this constant, not a second one).
///
/// **A CONSTANT, NOT A KNOB**, after iam's `GATEWAY_CALLER` (ADR-0972). Which
/// workload may write heat is a decision the ADR records, not a deployment's
/// choice: a chart value would let a values file widen who may write heat.
/// The heat module's leaf must carry exactly this name.
pub const HEAT_CALLER: &str = "heat-caller";

/// The counter every gate refusal increments, labelled `caller` with the
/// presented common name or [`NO_CALLER`].
///
/// **ITS OWN SERIES, BECAUSE `PERMISSION_DENIED` IS NOT A USABLE SIGNAL.**
/// memory passes upstream refusals through unchanged, so the call records'
/// `PERMISSION_DENIED` cannot say "the gate refused somebody". This series
/// rises only when THIS gate refuses.
///
/// **THE LABEL IS BOUNDED (D67).** A presented name reaches it only after the
/// handshake verified the leaf against the internal authority, so its values
/// are the leaves `platform` issued, plus `none`.
pub const CALLER_REFUSED: &str = "yadgar_memory_caller_refused_total";

/// The `caller` label value for a call that presented no common name.
pub const NO_CALLER: &str = "none";

/// The gateway's client leaf (ADR-0972): the one caller admitted on
/// `SubmitMemory` (queue QU7). It attests the caller's `Scope`.
pub const GATEWAY_CALLER: &str = "gateway-caller";

/// The `write` module's client leaf (queue QU7, P7): the one caller admitted
/// on `WriteSinkService.ApplyQueuedWrite`.
pub const WRITE_CALLER: &str = "write-caller";

/// Admit [`HEAT_CALLER`] on `rpc` and refuse everything else, `None`
/// included (ADR-1834).
fn admit(rpc: &'static str, caller: Option<&str>) -> Result<(), Status> {
    admit_only(rpc, HEAT_CALLER, "the heat module only (ADR-1834)", caller)
}

/// Admit `expected` on `rpc` and refuse everything else, `None` included:
/// fail closed (ADR-0972's shape).
///
/// The name is compared EXACTLY: no prefix, no case folding, because
/// `platform` issues it exactly. The refusal is counted on
/// [`CALLER_REFUSED`] and logged with the verb, because the one reader who
/// sees it is an operator chasing a misissued leaf.
pub(super) fn admit_only(
    rpc: &'static str,
    expected: &'static str,
    who: &'static str,
    caller: Option<&str>,
) -> Result<(), Status> {
    if caller == Some(expected) {
        return Ok(());
    }
    let label = caller.unwrap_or(NO_CALLER);
    metrics::counter!(CALLER_REFUSED, "caller" => label.to_string()).increment(1);
    tracing::warn!(
        rpc,
        caller = label,
        expected,
        "refused a call from a client certificate this verb does not admit"
    );
    Err(Status::permission_denied(format!(
        "{rpc} admits {who}: the client certificate must name {expected:?}, and this one \
         names {}",
        caller.map_or_else(|| "no caller".to_string(), |c| format!("{c:?}"))
    )))
}

/// Refuse `refused` on `rpc` and admit everything else, `None` included
/// (yaadgaar #1289). The opposite of [`admit_only`]: it closes one name out
/// and leaves the verb open to every other caller.
///
/// The name is compared EXACTLY, as in [`admit_only`]. The refusal is counted
/// on [`CALLER_REFUSED`] and logged with the verb.
pub(crate) fn refuse(
    rpc: &'static str,
    refused: &'static str,
    caller: Option<&str>,
) -> Result<(), Status> {
    if caller != Some(refused) {
        return Ok(());
    }
    metrics::counter!(CALLER_REFUSED, "caller" => refused).increment(1);
    tracing::warn!(
        rpc,
        caller = refused,
        "refused a call from a client certificate this verb refuses"
    );
    Err(Status::permission_denied(format!(
        "{rpc} refuses the client certificate named {refused:?} (yaadgaar #1289)"
    )))
}

impl Memory {
    /// `AdjustHeat` as `caller`: the gate, then the key, then memory-db.
    ///
    /// After the gate: an empty or over-long key answers `INVALID_ARGUMENT`
    /// before any upstream call (`write_key`). memory adds no check on decay
    /// or delta: every other refusal, NOT_FOUND, INVALID_ARGUMENT on decay or
    /// delta and FAILED_PRECONDITION, is memory-db's and passes through
    /// unchanged. A cut by the caller's deadline or by the memory-db ceiling
    /// answers `DEADLINE_EXCEEDED` (ADR-1019). Tags are not touched.
    ///
    /// Public so the gate tests in `tests/heat.rs` can drive it with a chosen
    /// name over the fake memory-db. The trait method is the only path a
    /// network caller has, and it always passes the handshake's name.
    pub async fn adjust_heat_as(
        &self,
        caller: Option<&str>,
        request: Request<api::AdjustHeatRequest>,
    ) -> Result<Response<api::AdjustHeatResponse>, Status> {
        let call = Call::start(
            SERVICE,
            "AdjustHeat",
            Kind::Write,
            tel_scope(request.get_ref().scope.as_ref()),
        );
        let deadline = Deadline::of(&request);
        let req = request.into_inner();
        observed(call, one, async move {
            admit("AdjustHeat", caller)?;
            write_key(req.idempotency.as_ref())?;
            let sent = db::AdjustHeatRequest {
                idempotency: req.idempotency,
                scope: req.scope,
                id: req.id,
                decay: req.decay,
                delta: req.delta,
            };
            let answer = self
                .db(deadline, "AdjustHeat", sent, |mut c, r| async move {
                    c.adjust_heat(r).await
                })
                .await?;
            Ok(api::AdjustHeatResponse { heat: answer.heat })
        })
        .await
    }

    /// `ListHeatTargets` as `caller`: the gate, then memory-db (M27).
    ///
    /// After the gate, memory adds no check: the page bounds, the token and
    /// every refusal are memory-db's (M26) and pass through unchanged, code
    /// and message. The request goes to memory-db as given and the page comes
    /// back as given, `HeatTarget.scope` included. A cut by the caller's
    /// deadline or by the memory-db ceiling answers `DEADLINE_EXCEEDED`
    /// (ADR-1019). Tags are not touched.
    ///
    /// Public so the gate tests in `tests/heat_targets.rs` can drive it with a
    /// chosen name over the fake memory-db. The trait method is the only path
    /// a network caller has, and it always passes the handshake's name.
    pub async fn list_heat_targets_as(
        &self,
        caller: Option<&str>,
        request: Request<api::ListHeatTargetsRequest>,
    ) -> Result<Response<api::ListHeatTargetsResponse>, Status> {
        let call = Call::start(
            SERVICE,
            "ListHeatTargets",
            Kind::Read,
            tel_scope(request.get_ref().scope.as_ref()),
        );
        let deadline = Deadline::of(&request);
        let req = request.into_inner();
        observed(call, targets, async move {
            admit("ListHeatTargets", caller)?;
            let sent = db::ListHeatTargetsRequest {
                scope: req.scope,
                page_size: req.page_size,
                page_token: req.page_token,
            };
            let answer = self
                .db(deadline, "ListHeatTargets", sent, |mut c, r| async move {
                    c.list_heat_targets(r).await
                })
                .await?;
            Ok(api::ListHeatTargetsResponse {
                targets: answer
                    .targets
                    .into_iter()
                    .map(|t| api::HeatTarget {
                        id: t.id,
                        scope: t.scope,
                    })
                    .collect(),
                next_page_token: answer.next_page_token,
            })
        })
        .await
    }
}

/// The rows a `ListHeatTargets` page carries, for its telemetry record.
fn targets(page: &api::ListHeatTargetsResponse) -> usize {
    page.targets.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_name_is_refused() {
        let refused = refuse("R", WRITE_CALLER, Some(WRITE_CALLER)).unwrap_err();
        assert_eq!(refused.code(), tonic::Code::PermissionDenied);
        assert!(refused.message().contains(WRITE_CALLER), "{refused:?}");
        for caller in [
            None,
            Some(GATEWAY_CALLER),
            Some(HEAT_CALLER),
            Some("write-caller "),
            Some("Write-Caller"),
            Some("write-caller-2"),
            Some(""),
        ] {
            assert!(refuse("R", WRITE_CALLER, caller).is_ok(), "{caller:?}");
        }
    }
}
