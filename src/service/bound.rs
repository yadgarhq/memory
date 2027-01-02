//! One bounded upstream call (ADR-1019): the hop, its ceiling and the
//! caller's deadline, and which bound cut a call that did not answer
//! (ADR-1919 (1) and (2)).

use std::future::Future;
use std::time::{Duration, Instant};

use tonic::{Request, Response, Status};
use yadgar_dial::Deadline;

/// The two upstreams, for the bound and the log line a call gets.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Hop {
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
    ///
    /// The caller's deadline cut the call when it was the smaller bound:
    /// `bound < ceiling`. That covers dial's refusal before the call when no
    /// more than [`yadgar_dial::DEADLINE_MARGIN`] was left (a zero bound).
    /// The two cuts come back apart ([`Failed`]) because the retrieval
    /// provider answers them differently (ADR-1919 (2)).
    pub(crate) fn cut(
        self,
        status: Status,
        rpc: &'static str,
        bound: Duration,
        ceiling: Duration,
    ) -> Failed {
        if bound < ceiling {
            tracing::info!(
                rpc,
                hop = self.name(),
                ?bound,
                "the caller's deadline cut the call"
            );
            return Failed::CallerCut(status);
        }
        tracing::warn!(
            rpc,
            hop = self.name(),
            ?ceiling,
            "no answer within the request ceiling"
        );
        Failed::CeilingCut(Status::deadline_exceeded(format!(
            "{} did not answer within {}",
            self.name(),
            self.chart_key()
        )))
    }
}

/// Why a bounded call gave no answer (ADR-1919 (2)). Every caller but the
/// retrieval provider takes the status alone ([`Failed::into_status`]).
#[derive(Debug)]
pub(crate) enum Failed {
    /// The caller's own deadline cut the call, or left no time to send it:
    /// dial's `DEADLINE_EXCEEDED`, unchanged.
    CallerCut(Status),
    /// This hop's own ceiling cut the call: `DEADLINE_EXCEEDED` naming the hop
    /// and its chart key.
    CeilingCut(Status),
    /// The upstream, or the transport to it, answered this status.
    Answered(Status),
}

impl Failed {
    /// The status the caller gets.
    pub(crate) fn into_status(self) -> Status {
        match self {
            Failed::CallerCut(status) | Failed::CeilingCut(status) | Failed::Answered(status) => {
                status
            }
        }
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
pub(crate) struct Bound {
    pub(crate) hop: Hop,
    pub(crate) ceiling: Duration,
    pub(crate) deadline: Deadline,
}

impl Bound {
    /// Send one request inside the caller's deadline and this hop's ceiling.
    pub(crate) async fn send<C, Q, R, F, Fut>(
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
        self.send_classified(rpc, client, request, send)
            .await
            .map_err(Failed::into_status)
    }

    /// [`Bound::send`], telling a cut by the caller's deadline from a cut by
    /// this hop's ceiling and from an answered refusal.
    pub(crate) async fn send_classified<C, Q, R, F, Fut>(
        self,
        rpc: &'static str,
        client: C,
        request: Q,
        send: F,
    ) -> Result<R, Failed>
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
            Err(status) => Err(Failed::Answered(forwarded(status, self.hop, rpc))),
        }
    }
}
