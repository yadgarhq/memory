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

use std::sync::Arc;
use std::time::Duration;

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
#[derive(Debug, Default)]
pub struct Fields(Vec<(String, String)>);

impl Fields {
    /// Add one field. `name` is a constant or `tags[i]`, never user text,
    /// because the refusal repeats it.
    pub fn push(&mut self, name: &str, text: &str) {
        self.0.push((name.to_string(), text.to_string()));
    }

    /// Add each tag as its own field, `tags[0]`, `tags[1]`, ...
    pub fn push_tags(&mut self, tags: &[String]) {
        for (i, tag) in tags.iter().enumerate() {
            self.push(&format!("tags[{i}]"), tag);
        }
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
        Ok(Self {
            scanner: Arc::new(Scanner::new(limits)?),
        })
    }

    /// Scan `fields` and refuse the write when the crate does not pass them.
    /// No fields, no scan.
    pub async fn check(&self, deadline: Deadline, fields: Fields) -> Result<(), Status> {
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
            let blocking = tokio::task::spawn_blocking(move || fields.scan(&scanner));
            let joined = tokio::time::timeout(left, blocking)
                .await
                .map_err(|_| caller_cut())?;
            joined.map_err(|e| {
                tracing::error!(error = %e, "the secret scan task did not finish");
                Status::internal("the secret scan did not finish; nothing was stored")
            })?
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

/// The answer when the caller's deadline ends the scan (ADR-1019).
fn caller_cut() -> Status {
    tracing::info!("the caller's deadline cut the secret scan");
    Status::deadline_exceeded("the caller's deadline passed before the secret scan finished")
}

#[cfg(test)]
mod tests;
