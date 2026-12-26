//! The secret scan on the synchronous writes (plans/the-memory-module.md, M23;
//! ADR-1672, ADR-1702 QQ6).
//!
//! **THE SCANNER IS THE SHARED CRATE, `yadgar-secret-scan`.** This file holds
//! no rule set: it names the fields, maps the crate's verdict to a gRPC status
//! (the crate plan's "The refusal" table), counts the refusal and logs it.
//!
//! - A finding is `INVALID_ARGUMENT` with the crate's message unchanged:
//!   `SECRET_DETECTED: field <field> matches secret rule <rule> at bytes ..`.
//! - A scan the crate cannot finish (`InputTooLarge`, or its own deadline,
//!   `secretScan.deadlineMs`) is `RESOURCE_EXHAUSTED` with
//!   `SECRET_SCAN_INCOMPLETE: ..`. It is not a statement about the content,
//!   and it still refuses: no path stores text that was not scanned.
//! - A scan cut by the CALLER'S deadline is `DEADLINE_EXCEEDED`, as an
//!   upstream call cut by it is (ADR-1019).
//!
//! **WHERE IT RUNS** (the crate plan, "Thread"): inline when the fields add up
//! to 16,384 bytes or less, else on the blocking pool, because the scan is
//! synchronous CPU work.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;
use tonic::Status;
use yadgar_dial::Deadline;
use yadgar_secret_scan::{BuildError, Field, Limits, Refusal, ScanError, Scanner, Verdict};

/// The variable the scan's own deadline is read from, in whole milliseconds.
pub const DEADLINE_VARIABLE: &str = "MEMORY_SECRET_SCAN_DEADLINE_MS";

/// The chart key that renders [`DEADLINE_VARIABLE`].
pub const DEADLINE_CHART_KEY: &str = "secretScan.deadlineMs";

/// The bound on the fields one scan reads, in bytes: tonic's default decoding
/// limit for a request, 4 MiB. `content` has no bound of its own below it
/// (plans/the-memory-module.md, "Fields"), and every scanned field arrives in
/// one decoded request, so their sum cannot pass it.
pub const MAX_INPUT_BYTES: usize = 4_194_304; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — the crate plan's `Limits` rule; the gRPC message limit binds.

/// Fields that add up to more bytes than this are scanned on the blocking pool.
pub const INLINE_MAX_BYTES: usize = 16_384; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — the crate plan's thread rule.

/// How many scans may run on the blocking pool at once.
///
/// A fixed number, not a chart knob. A scan is CPU work: the pod asks for 50m
/// CPU, so more than a few at once only make each one slower and push every
/// scan toward its own deadline. Each running scan holds a copy of its fields,
/// up to 4 MiB, against a 128 MiB pod limit: 4 scans keep THE COPIES to 16 MiB.
/// The copy is made after the permit is taken, so a request that waits holds
/// only its borrowed request, not a second copy. The tokio pool
/// (512 threads, an unbounded queue) is not a bound. The crate plan's consumer
/// contract states this number; the wiki consumer (W5, QU11) binds to it too.
pub const MAX_BLOCKING_SCANS: usize = 4; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — named in the crate plan's consumer contract.

/// The counter of refusals, labelled `rule` and `token` (the crate plan, "False
/// positives", rule 5).
pub const REFUSALS: &str = "yadgar_memory_secret_scan_refusals_total";

/// The `rule` label of an incomplete scan, which names no rule.
pub const NO_RULE: &str = "none";

/// The highest `secretScan.deadlineMs`: the longest request ceiling the pinned
/// dial admits. A scan given longer than any caller waits is never answered.
pub fn max_deadline() -> Duration {
    yadgar_dial::max_request_timeout()
}

/// `secretScan.deadlineMs`, read through `lookup`: a whole number of
/// milliseconds, 1 up to [`max_deadline`].
///
/// **NO COMPILED-IN DEFAULT (ADR-0569).** Unset, empty, not a number, zero or
/// over the maximum refuses the boot, naming the variable and the chart key.
pub fn deadline_from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Duration, String> {
    let refuse = |why: String| {
        format!("{DEADLINE_VARIABLE} {why}. It has no compiled-in default (ADR-0569); the chart renders it from `{DEADLINE_CHART_KEY}`.")
    };
    let raw = match lookup(DEADLINE_VARIABLE) {
        None => return Err(refuse("is NOT SET".into())),
        Some(raw) if raw.is_empty() => return Err(refuse("is set but EMPTY".into())),
        Some(raw) => raw,
    };
    let ms: u64 = raw.parse().map_err(|e| {
        refuse(format!(
            "is {raw:?}, not a whole number of milliseconds ({e})"
        ))
    })?;
    let max = u64::try_from(max_deadline().as_millis()).unwrap_or(u64::MAX);
    if ms == 0 || ms > max {
        return Err(refuse(format!("is {ms}; it is 1 to {max}")));
    }
    Ok(Duration::from_millis(ms))
}

/// [`deadline_from_lookup`] over the process environment.
pub fn deadline_from_env() -> Result<Duration, String> {
    deadline_from_lookup(|key| std::env::var(key).ok())
}

/// The fields one write scans, in the order the crate plan's table gives:
/// `content`, `anchor_reason`, `tags[i]`.
///
/// The texts are borrowed: the inline path scans them where they are. The
/// blocking path needs `'static` data for its thread, so it copies them there
/// ([`Fields::into_owned`]).
#[derive(Debug, Default)]
pub struct Fields<'a>(Vec<(String, Cow<'a, str>)>);

impl<'a> Fields<'a> {
    /// Add one field. `name` is a constant or `tags[i]`, never user text,
    /// because the refusal repeats it.
    pub fn push(&mut self, name: &str, text: &'a str) {
        self.0.push((name.to_string(), Cow::Borrowed(text)));
    }

    /// Add each tag as its own field, `tags[0]`, `tags[1]`, ...
    pub fn push_tags(&mut self, tags: &'a [String]) {
        for (i, tag) in tags.iter().enumerate() {
            self.push(&format!("tags[{i}]"), tag);
        }
    }

    /// The same fields with their texts copied, for the blocking thread.
    fn into_owned(self) -> Fields<'static> {
        Fields(
            self.0
                .into_iter()
                .map(|(name, text)| (name, Cow::Owned(text.into_owned())))
                .collect(),
        )
    }

    fn bytes(&self) -> usize {
        self.0.iter().map(|(_, text)| text.len()).sum()
    }

    fn scan(&self, scanner: &Scanner) -> Result<Verdict, ScanError> {
        let fields: Vec<Field<'_>> = self
            .0
            .iter()
            .map(|(name, text)| Field { name, text })
            .collect();
        scanner.scan(&fields)
    }
}

/// The scanner, built once at boot and shared: each build leaks the rule ids
/// (the crate's README), so a scanner per request would grow the process.
#[derive(Clone)]
pub struct SecretScan {
    scanner: Arc<Scanner>,
    /// The scan's own deadline: how long a blocking scan may wait for a permit.
    deadline: Duration,
    /// [`MAX_BLOCKING_SCANS`] permits. A permit goes with the scan onto its
    /// thread and returns when the scan ends, not when the caller leaves: a
    /// scan cannot be stopped, so a caller cut must not free its slot early.
    blocking: Arc<Semaphore>,
    /// Test seam: a blocking scan locks this before it scans, so a test that
    /// holds the lock holds the scan open, permit taken.
    gate: Option<Arc<std::sync::Mutex<()>>>,
}

impl SecretScan {
    /// The scanner `main` builds: [`MAX_INPUT_BYTES`] and the chart's deadline.
    pub fn new(deadline: Duration) -> Result<Self, BuildError> {
        Self::with_limits(Limits {
            max_input_bytes: MAX_INPUT_BYTES,
            deadline,
        })
    }

    /// A scanner with stated limits. Tests use it to reach the incomplete arm.
    pub fn with_limits(limits: Limits) -> Result<Self, BuildError> {
        Self::with_limits_and_permits(limits, MAX_BLOCKING_SCANS)
    }

    /// [`SecretScan::with_limits`] with a stated number of blocking-scan
    /// permits. Tests use it to exhaust them; `main` never does.
    pub fn with_limits_and_permits(limits: Limits, permits: usize) -> Result<Self, BuildError> {
        let deadline = limits.deadline;
        Ok(Self {
            scanner: Arc::new(Scanner::new(limits)?),
            deadline,
            blocking: Arc::new(Semaphore::new(permits)),
            gate: None,
        })
    }

    /// Hold every blocking scan open while `gate` is locked. For tests.
    pub fn with_gate(mut self, gate: Arc<std::sync::Mutex<()>>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// The blocking-scan permits free now. For tests.
    pub fn available_permits(&self) -> usize {
        self.blocking.available_permits()
    }

    /// Scan `fields` and refuse the write when the crate does not pass them.
    /// No fields, no scan.
    pub async fn check(&self, deadline: Deadline, fields: Fields<'_>) -> Result<(), Status> {
        if fields.0.is_empty() {
            return Ok(());
        }
        // The caller's time, less dial's margin, as an upstream hop sees it.
        // Zero: the caller has given up, so no scan runs.
        let left = deadline.bound(Duration::MAX);
        if left.is_zero() {
            return Err(caller_cut());
        }
        let result = if fields.bytes() <= INLINE_MAX_BYTES {
            fields.scan(&self.scanner)
        } else {
            let scanner = Arc::clone(&self.scanner);
            let blocking = Arc::clone(&self.blocking);
            let budget = self.deadline;
            let gate = self.gate.clone();
            // One bound, the caller's, covers the wait for a permit and the
            // scan. Inside it the wait has the scan's own deadline too, so a
            // caller with no deadline cannot wait for ever. A wait that ends
            // there is a scan the crate could not finish: the same arm and
            // token as the crate's own deadline. WORST CASE LATENCY: the
            // permit wait plus the scan, so 2 x `secretScan.deadlineMs` when
            // the caller sends no deadline.
            //
            // The copy for the blocking thread is made AFTER the permit: a
            // request that waits holds no second copy of its fields. `run` is
            // awaited here, so it may borrow `fields`.
            let run = async move {
                let permit = match tokio::time::timeout(budget, blocking.acquire_owned()).await {
                    Ok(permit) => permit.expect("the semaphore is never closed"),
                    Err(_) => {
                        tracing::warn!("no blocking-scan permit within the scan deadline");
                        return Ok(Err(ScanError::DeadlineExceeded {
                            deadline_ms: u64::try_from(budget.as_millis()).unwrap_or(u64::MAX),
                        }));
                    }
                };
                let fields = fields.into_owned();
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    if let Some(gate) = gate {
                        drop(gate.lock());
                    }
                    fields.scan(&scanner)
                })
                .await
            };
            let joined = tokio::time::timeout(left, run)
                .await
                .map_err(|_| caller_cut())?;
            joined.map_err(|e| task_failed(&e))?
        };
        match result {
            Ok(Verdict::Clean) => Ok(()),
            Ok(Verdict::Flagged(findings)) => {
                let refusal = Refusal::from_findings(&findings);
                if let Some(first) = findings.first() {
                    tracing::warn!(
                        field = %first.field,
                        rule = first.rule_id,
                        range = ?first.range,
                        findings = findings.len(),
                        "the secret scan refused a write"
                    );
                }
                count(
                    findings.first().map_or(NO_RULE, |f| f.rule_id),
                    refusal.token,
                );
                Err(Status::invalid_argument(refusal.message))
            }
            Err(error) => {
                let refusal = Refusal::from_error(&error);
                tracing::warn!(%error, "the secret scan did not complete; the write is refused");
                count(NO_RULE, refusal.token);
                Err(Status::resource_exhausted(refusal.message))
            }
        }
    }
}

/// One refusal on [`REFUSALS`].
fn count(rule: &'static str, token: &'static str) {
    metrics::counter!(REFUSALS, "rule" => rule, "token" => token).increment(1);
}

/// The answer when a scan task panics or is cancelled. It logs THAT it
/// panicked and the task id, never `%e`: tokio's Display for a JoinError
/// repeats the panic payload, and a payload can hold input text.
fn task_failed(error: &tokio::task::JoinError) -> Status {
    tracing::error!(
        is_panic = error.is_panic(),
        task_id = %error.id(),
        "the secret scan task did not finish"
    );
    Status::internal("the secret scan did not finish; nothing was stored")
}

/// The answer when the caller's deadline ends the scan (ADR-1019).
fn caller_cut() -> Status {
    tracing::info!("the caller's deadline cut the secret scan");
    Status::deadline_exceeded("the caller's deadline passed before the secret scan finished")
}

#[cfg(test)]
mod tests;
