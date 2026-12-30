//! `MemoryService`, the memory module's logic API (`yadgar.memoryapi.v1`).
//! Storage over the `-db` API (`MemoryDbService`), never directly (D4); tags
//! through `TagService` (D51).
//!
//! **WHAT `memory` DECIDES, AND NOTHING ELSE** (plans/the-memory-module.md,
//! M5):
//!
//! - the refusals the plan gives the logic tier, each `INVALID_ARGUMENT` before
//!   any upstream call: an empty idempotency key on a write, a key over 255
//!   characters, an `anchor_reason` over 1,024 bytes, an edit mask naming
//!   `heat` or `stability`, and a negative `page_size`;
//! - the secret scan (M23, `crate::scan`): on Create, and on Edit for the
//!   scanned fields its mask names, after those refusals and BEFORE any
//!   upstream call, `ResolveTags` included. A flagged write calls neither
//!   `tag` nor memory-db;
//! - the tag flow (`tags`): a tagged write resolves its names through `tag`
//!   with key `memory:<key>` and sends memory-db the returned ids, distinct, in
//!   first-occurrence order (ADR-1796); a read names the stored ids with one
//!   `BatchGetTags` and fails open (ADR-1799).
//!
//! - the caller gate on `AdjustHeat` and `ListHeatTargets` (`caller`,
//!   ADR-1834, M27): only the client leaf named `heat-caller` is admitted, and
//!   every other caller gets `PERMISSION_DENIED` before any other check;
//! - the queued create (queue QU7, ADR-1701 QQ3): `SubmitMemory` (`submit`)
//!   checks, scans, seals and enqueues a job through `queue`, and
//!   `WriteSinkService.ApplyQueuedWrite` (`sink`) verifies the seal and runs
//!   the `CreateMemory` path for `write`. Each admits one client leaf
//!   (`caller`);
//! - the `write-caller` refusal (yaadgaar #1289): every other `MemoryService`
//!   verb, and `RetrievalProviderService.Search` (`crate::provider`), refuse
//!   `write`'s client leaf before any upstream call (`caller`).
//!
//! Every other answer, and every refusal `memory-db` or `tag` makes, reaches
//! the caller UNCHANGED, code and message (`forwarded`).
//!
//! **THE DEADLINE (ADR-1019).** Each handler reads the caller's `grpc-timeout`
//! once, with `Deadline::of`, and every inner call is bounded by the smaller of
//! what is left and that hop's chart ceiling. A write's tag call and its
//! memory-db call share the one deadline, so the memory-db call gets only what
//! the tag call left. When the caller's deadline cuts a call it answers
//! `DEADLINE_EXCEEDED`; when the ceiling cuts it, also `DEADLINE_EXCEEDED`, naming
//! the hop's chart key (`Hop::cut`), as task v0.8.42 answers.

use std::future::Future;
use std::time::{Duration, Instant};

use tonic::transport::server::Router;
use tonic::transport::{Channel, Server};
use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;
use yadgar_telemetry::estimator::Class;
use yadgar_telemetry::grpc::status_name;
use yadgar_telemetry::observe::{Call, Outcome};

use crate::pb::yadgar::common::v1::{Idempotency, Scope};
use crate::pb::yadgar::memory::v1::memory_db_service_client::MemoryDbServiceClient;
use crate::pb::yadgar::memoryapi::v1::memory_service_server::MemoryServiceServer;
use crate::pb::yadgar::queueapi::v1::queue_service_client::QueueServiceClient;
use crate::pb::yadgar::queueapi::v1::write_sink_service_server::WriteSinkServiceServer;
use crate::pb::yadgar::recall::v1::retrieval_provider_service_server::RetrievalProviderServiceServer;
use crate::pb::yadgar::tagapi::v1::tag_service_client::TagServiceClient;
use crate::scan::{Fields, SecretScan};

/// The caller gate on `AdjustHeat` and `ListHeatTargets` (ADR-1834) and the
/// two verbs behind it, and the `write-caller` refusal (yaadgaar #1289).
mod caller;
pub(crate) use caller::refuse;
pub use caller::{CALLER_REFUSED, GATEWAY_CALLER, HEAT_CALLER, NO_CALLER, WRITE_CALLER};

/// The seal on a queued job (queue QU7, ADR-1703 QQ13).
pub mod seal;
/// `SubmitMemory`: the producer half of the queued create (queue QU7).
mod submit;
pub use submit::{fingerprint, summary, SUMMARY_CHARS, SUMMARY_PREFIX};
/// `WriteSinkService.ApplyQueuedWrite`: the sink half (queue QU7).
mod sink;

/// The eight `MemoryService` handlers. A child module, so it reaches `Memory`'s
/// private fields and this file's helpers without widening them.
mod handlers;
/// The tag flow: resolve on a write, name on a read.
mod tags;

/// The service name every telemetry record carries.
pub(crate) const SERVICE: &str = "memory";

/// The longest idempotency key, in characters (plans/the-memory-module.md,
/// "Idempotency" and Schema 2).
pub const MAX_KEY_CHARS: usize = 255; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — memoryapi.proto states it.

/// The longest `anchor_reason`, in bytes (ADR-1637).
pub const MAX_ANCHOR_REASON_BYTES: usize = 1024; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — memoryapi.proto states it.

/// The mask paths an edit may not name: heat and stability are not
/// caller-writable (memoryapi.proto header). memory-db refuses every other
/// unknown path itself.
const SERVER_OWNED_PATHS: [&str; 2] = ["heat", "stability"];

/// The prefix `memory` puts before the caller's key on a `ResolveTags`
/// (ADR-1643).
pub const TAG_KEY_PREFIX: &str = "memory:";

/// Copy the scope fields a telemetry record needs, before the request is
/// consumed. The request id is capped by the shared
/// `yadgar_telemetry::request_id::capped` (D67's join key, bounded the same
/// way on every hop), never by a copy of it. An absent scope yields empty
/// strings: telemetry must never be the thing that fails a request (D67).
pub(crate) fn tel_scope(scope: Option<&Scope>) -> yadgar_telemetry::observe::Scope {
    yadgar_telemetry::observe::Scope {
        request_id: scope
            .map(|s| yadgar_telemetry::request_id::capped(&s.request_id).into_owned())
            .unwrap_or_default(),
        instance_id: scope.map(|s| s.instance_id.clone()).unwrap_or_default(),
        user_id: scope.map(|s| s.user_id.clone()).unwrap_or_default(),
        project_id: scope.map(|s| s.project_id.clone()).unwrap_or_default(),
    }
}

/// The write's idempotency key, checked: present, non-empty, at most
/// [`MAX_KEY_CHARS`] characters (D9 as amended).
fn write_key(idempotency: Option<&Idempotency>) -> Result<&str, Status> {
    let key = idempotency.map_or("", |i| i.key.as_str());
    if key.is_empty() {
        return Err(Status::invalid_argument(
            "every memory write needs an idempotency key (D9): send the same key when you \
             retry the same write",
        ));
    }
    let chars = key.chars().count();
    if chars > MAX_KEY_CHARS {
        return Err(Status::invalid_argument(format!(
            "the idempotency key is {chars} characters; a key is at most {MAX_KEY_CHARS}"
        )));
    }
    Ok(key)
}

/// An `anchor_reason`, checked: at most [`MAX_ANCHOR_REASON_BYTES`] bytes.
fn check_anchor_reason(reason: Option<&String>) -> Result<(), Status> {
    match reason {
        Some(reason) if reason.len() > MAX_ANCHOR_REASON_BYTES => {
            Err(Status::invalid_argument(format!(
                "anchor_reason is {} bytes; it is at most {MAX_ANCHOR_REASON_BYTES} (ADR-1637)",
                reason.len()
            )))
        }
        _ => Ok(()),
    }
}

/// An edit mask, checked for the paths only the server writes.
fn check_mask(paths: &[String]) -> Result<(), Status> {
    match paths
        .iter()
        .find(|p| SERVER_OWNED_PATHS.contains(&p.as_str()))
    {
        Some(path) => Err(Status::invalid_argument(format!(
            "the update_mask path {path:?} is not caller-writable: heat and stability are \
             set by the server"
        ))),
        None => Ok(()),
    }
}

/// A `FindMemories` page size, checked: 0 and up (proto v5.0.0).
fn check_page_size(page_size: i32) -> Result<(), Status> {
    if page_size < 0 {
        return Err(Status::invalid_argument(format!(
            "page_size is {page_size}; it is 0 (the default) or more"
        )));
    }
    Ok(())
}

/// The fields a write scans (MO11 (a)), in the crate plan's order: `content`,
/// `anchor_reason`, then each tag. `scanned(path)` says whether the write
/// stores that field: always on Create, by the mask on Edit.
fn scanned_fields<'a>(
    content: &'a str,
    anchor_reason: Option<&'a String>,
    tags: &'a [String],
    scanned: impl Fn(&str) -> bool,
) -> Fields<'a> {
    let mut fields = Fields::default();
    if scanned("content") {
        fields.push("content", content);
    }
    if let Some(reason) = anchor_reason.filter(|_| scanned("anchor_reason")) {
        fields.push("anchor_reason", reason);
    }
    if scanned("tags") {
        fields.push_tags(tags);
    }
    fields
}

/// The two upstreams, for the bound and the log line a call gets.
#[derive(Debug, Clone, Copy)]
enum Hop {
    MemoryDb,
    Tag,
    Queue,
}

impl Hop {
    fn name(self) -> &'static str {
        match self {
            Hop::MemoryDb => "memory-db",
            Hop::Tag => "tag",
            Hop::Queue => "queue",
        }
    }

    fn chart_key(self) -> &'static str {
        match self {
            Hop::MemoryDb => "memoryDb.requestTimeoutSeconds",
            Hop::Tag => "tag.requestTimeoutSeconds",
            Hop::Queue => "queue.requestTimeoutSeconds",
        }
    }

    /// The status a call cut by a bound answers: `DEADLINE_EXCEEDED` either
    /// way, as task v0.8.42 answers it (ADR-1019). A cut by the CALLER'S
    /// deadline keeps dial's status. A cut by this hop's CEILING names the hop
    /// and the chart key, so an operator sees which ceiling fired. An
    /// upstream that ANSWERS `UNAVAILABLE` is not a cut and passes through as
    /// `UNAVAILABLE` (`forwarded`).
    fn cut(self, status: Status, rpc: &'static str, bound: Duration, ceiling: Duration) -> Status {
        if bound < ceiling {
            tracing::info!(
                rpc,
                hop = self.name(),
                ?bound,
                "the caller's deadline cut the call"
            );
            return status;
        }
        tracing::warn!(
            rpc,
            hop = self.name(),
            ?ceiling,
            "no answer within the request ceiling"
        );
        Status::deadline_exceeded(format!(
            "{} did not answer within {}",
            self.name(),
            self.chart_key()
        ))
    }
}

/// An upstream refusal, passed on UNCHANGED: code and message. memory-db's
/// refusals (the CAS text, D9's key refusals, the team rule) and tag's (a tag
/// outside the charset) are the caller's to read. Logged, so an operator sees
/// which call failed without the caller's help.
fn forwarded(status: Status, hop: Hop, rpc: &'static str) -> Status {
    tracing::warn!(
        rpc,
        hop = hop.name(),
        code = ?status.code(),
        upstream_message = status.message(),
        "the upstream returned an error"
    );
    status
}

/// Whether a failed call was cut by its bound rather than answered: a deadline
/// or cancellation code once the bound has run out. A caller deadline that had
/// already passed is cut at once, with a zero bound.
fn cut(status: &Status, started: Instant, bound: Duration) -> bool {
    matches!(
        status.code(),
        tonic::Code::DeadlineExceeded | tonic::Code::Cancelled
    ) && started.elapsed() >= bound
}

/// One bounded call: which hop, under which ceiling, inside which deadline.
#[derive(Clone, Copy)]
struct Bound {
    hop: Hop,
    ceiling: Duration,
    deadline: Deadline,
}

impl Bound {
    /// Send one request inside the caller's deadline and this hop's ceiling.
    async fn send<C, Q, R, F, Fut>(
        self,
        rpc: &'static str,
        client: C,
        request: Q,
        send: F,
    ) -> Result<R, Status>
    where
        F: FnOnce(C, Request<Q>) -> Fut,
        Fut: Future<Output = Result<Response<R>, Status>>,
    {
        let bound = self.deadline.bound(self.ceiling);
        let started = Instant::now();
        match self
            .deadline
            .call(self.ceiling, Request::new(request), |r| send(client, r))
            .await
        {
            Ok(response) => Ok(response.into_inner()),
            Err(status) if cut(&status, started, bound) => {
                Err(self.hop.cut(status, rpc, bound, self.ceiling))
            }
            Err(status) => Err(forwarded(status, self.hop, rpc)),
        }
    }
}

/// The `MemoryService` implementation.
#[derive(Clone)]
pub struct Memory {
    db: MemoryDbServiceClient<Channel>,
    tag: TagServiceClient<Channel>,
    /// The ceilings the channels were dialled with (ADR-1019). The effective
    /// bound of a call is the smaller of its ceiling and what the caller's own
    /// deadline has left.
    db_ceiling: Duration,
    tag_ceiling: Duration,
    /// The shared secret scanner, built once at boot (M23).
    scan: SecretScan,
    /// The `queue` hop `SubmitMemory` enqueues through, with its ceiling
    /// (queue QU7). `None` until [`Memory::with_queue`]: `SubmitMemory` then
    /// answers `UNAVAILABLE`.
    queue: Option<(QueueServiceClient<Channel>, Duration)>,
    /// The sealing keys (ADR-1703 QQ13). `None` while `sealKey.secretName`
    /// is unset (ADR-1851 step 1): `SubmitMemory` and `ApplyQueuedWrite` then
    /// answer `UNAVAILABLE`, so nothing is queued or applied unsealed.
    seal: Option<std::sync::Arc<seal::SealKeys>>,
    /// What the embedding worker last saw (M20). `None` while no worker runs
    /// (no `embed.host`, ADR-1851 step 1): no query checkpoint then matches.
    pub(crate) space: Option<crate::embedding::Space>,
}

impl Memory {
    /// `memory` over a `memory-db` channel and a `tag` channel, each with the
    /// ceiling it was dialled with, and the secret scanner every write passes.
    pub fn new(
        db: Channel,
        db_ceiling: Duration,
        tag: Channel,
        tag_ceiling: Duration,
        scan: SecretScan,
    ) -> Self {
        Self {
            db: MemoryDbServiceClient::new(db),
            tag: TagServiceClient::new(tag),
            db_ceiling,
            tag_ceiling,
            scan,
            queue: None,
            seal: None,
            space: None,
        }
    }

    /// `memory` reading the embedding worker's [`crate::embedding::Space`],
    /// so `Search` can check a query's checkpoint (M20).
    pub fn with_space(mut self, space: crate::embedding::Space) -> Self {
        self.space = Some(space);
        self
    }

    /// Send one request to `memory-db`.
    pub(crate) async fn db<Q, R, F, Fut>(
        &self,
        deadline: Deadline,
        rpc: &'static str,
        request: Q,
        send: F,
    ) -> Result<R, Status>
    where
        F: FnOnce(MemoryDbServiceClient<Channel>, Request<Q>) -> Fut,
        Fut: Future<Output = Result<Response<R>, Status>>,
    {
        let bound = Bound {
            hop: Hop::MemoryDb,
            ceiling: self.db_ceiling,
            deadline,
        };
        bound.send(rpc, self.db.clone(), request, send).await
    }

    /// Send one request to `tag`.
    async fn tag<Q, R, F, Fut>(
        &self,
        deadline: Deadline,
        rpc: &'static str,
        request: Q,
        send: F,
    ) -> Result<R, Status>
    where
        F: FnOnce(TagServiceClient<Channel>, Request<Q>) -> Fut,
        Fut: Future<Output = Result<Response<R>, Status>>,
    {
        let bound = Bound {
            hop: Hop::Tag,
            ceiling: self.tag_ceiling,
            deadline,
        };
        bound.send(rpc, self.tag.clone(), request, send).await
    }
}

/// The largest request either service decodes, in bytes: the content bound.
///
/// `content` has no bound of its own below the gRPC message limit, 4 MiB
/// (plans/the-memory-module.md, "Fields"), and every scanned field arrives in
/// one request, so [`crate::scan::MAX_INPUT_BYTES`] is that bound. It is set
/// here so the cap is a written value and not tonic's default, which a
/// dependency bump could change. A request over it is refused with
/// `OUT_OF_RANGE` (tonic 0.14's code for it) before any handler runs. The gateway caps an HTTP body
/// at 1 MiB, which a direct caller does not meet.
///
/// There is no encoding cap: a reply holds at most what a request held.
pub const MAX_DECODING_MESSAGE_BYTES: usize = crate::scan::MAX_INPUT_BYTES;

/// The largest `ApplyQueuedWriteRequest` the sink decodes, in bytes (#1256):
/// the 4,194,304-byte payload bound `queue-db` enforces, plus 65,536 bytes
/// for the `Scope`, the key, the job id and the seal around it. At tonic's
/// default of 4 MiB a valid job at the payload bound would answer
/// `OUT_OF_RANGE`, which `write` settles `REFUSED`: a notice instead of a
/// write.
pub const SINK_MAX_DECODING_MESSAGE_BYTES: usize = 4_194_304 + 65_536; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — queue-db's payload bound plus the envelope (#1256).

/// The services this binary serves, on the one listener `server` binds
/// (M12, QU7): `MemoryService`, recall's `RetrievalProviderService` and
/// queue's `WriteSinkService`, over the
/// same `Memory` and so the same channels and ceilings. The binary's boot and
/// `tests/provider.rs` both build their router here, so the test serves what
/// the pod serves.
pub fn routes(server: &mut Server, memory: Memory) -> Router {
    server
        .add_service(
            MemoryServiceServer::new(memory.clone())
                .max_decoding_message_size(MAX_DECODING_MESSAGE_BYTES),
        )
        .add_service(
            RetrievalProviderServiceServer::new(memory.clone())
                .max_decoding_message_size(MAX_DECODING_MESSAGE_BYTES),
        )
        .add_service(
            WriteSinkServiceServer::new(memory)
                .max_decoding_message_size(SINK_MAX_DECODING_MESSAGE_BYTES),
        )
}

/// Run a handler body under the telemetry record its handler opened. The
/// `Call` records on drop, so every way out of the body is recorded.
pub(crate) async fn observed<R, Fut>(
    call: Call,
    rows: fn(&R) -> usize,
    body: Fut,
) -> Result<Response<R>, Status>
where
    R: prost::Message + std::fmt::Debug,
    Fut: Future<Output = Result<R, Status>>,
{
    call.run(
        body,
        |r| Outcome {
            status: "OK",
            payload: format!("{r:?}"),
            encoded_bytes: Some(prost::Message::encoded_len(r) as u64),
            class: Class::Envelope,
            rows: u32::try_from(rows(r)).unwrap_or(u32::MAX),
            ..Default::default()
        },
        status_name,
    )
    .await
    .map(Response::new)
}

fn one<R>(_: &R) -> usize {
    1
}

#[cfg(test)]
mod tests;
