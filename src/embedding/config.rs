//! The worker's configuration: the `embed` hop and the cycle interval.
//!
//! **ADR-1851 STEP 1, AS THE `queue` HOP.** `embed.host` and `embed.port` have
//! no default and are not yet schema-required: the parent chart deploys no
//! `embed` yet. With every one of the four variables absent, the worker is
//! off and `memory` boots: a memory with no vector is still found by BM25
//! (ADR-1639). Once any one of them is set, each of the others is required
//! and an unset one refuses the boot by name (ADR-0569), so a half-configured
//! hop never runs.

use std::time::Duration;

use crate::upstream::{UpstreamTls, EMBED, EMBED_TIMEOUT};

/// The variable the cycle interval is read from.
pub const INTERVAL_VARIABLE: &str = "EMBEDDING_INTERVAL_SECONDS";

/// The chart key that renders [`INTERVAL_VARIABLE`].
pub const INTERVAL_CHART_KEY: &str = "embedding.intervalSeconds";

/// The interval's bounds, in seconds, the same as the schema's.
const INTERVAL_SECONDS: std::ops::RangeInclusive<u64> = 1..=3600; // ADR-0569-EXCEPTION(CB): a validation bound, not a default; `chart/values.schema.json` states the same range.

const HOST: &str = "EMBED_HOST";
const PORT: &str = "EMBED_PORT";

/// The four variables any one of which turns the worker on.
const NAMED: [&str; 4] = [HOST, PORT, EMBED_TIMEOUT.variable, INTERVAL_VARIABLE];

/// The `embed` hop and the cycle interval, read and checked.
#[derive(Debug, Clone)]
pub struct Config {
    host: String,
    port: u16,
    tls: Option<UpstreamTls>,
    ceiling: Duration,
    interval: Duration,
}

fn required(lookup: &impl Fn(&str) -> Option<String>, key: &str) -> Result<String, String> {
    match lookup(key).map(|v| v.trim().to_string()) {
        Some(v) if !v.is_empty() => Ok(v),
        Some(_) => Err(format!(
            "{key} is set but EMPTY. It has no compiled-in default (ADR-0569). The chart \
             renders it from the `embed` and `embedding` blocks once `embed.host` is set."
        )),
        None => Err(format!(
            "{key} is NOT SET. Another of the embedding worker's variables is set, so the \
             worker is configured and this one is required: this process refuses to start \
             rather than invent a value (ADR-0569). The chart renders the four together once \
             `embed.host` is set."
        )),
    }
}

impl Config {
    /// Read the configuration through `lookup`. `Ok(None)`: the worker is off.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        if NAMED.iter().all(|k| lookup(k).is_none()) {
            return Ok(None);
        }
        let host = required(&lookup, HOST)?;
        let port = required(&lookup, PORT)?
            .parse()
            .map_err(|e| format!("{PORT} is not a port number: {e}"))?;
        let ceiling = EMBED_TIMEOUT
            .from_lookup(&lookup)
            .map_err(|e| e.to_string())?;
        let interval = interval(
            &required(&lookup, INTERVAL_VARIABLE)
                .map_err(|e| format!("{e} Its chart key is `{INTERVAL_CHART_KEY}`."))?,
        )?;
        let tls = UpstreamTls::from_lookup(EMBED, &lookup).map_err(|e| e.to_string())?;
        Ok(Some(Self {
            host,
            port,
            tls,
            ceiling,
            interval,
        }))
    }

    /// [`Config::from_lookup`] over the process environment.
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The hop's transport; `None` is cleartext (`EMBED_TLS_ENABLED=0`).
    pub fn tls(&self) -> Option<&UpstreamTls> {
        self.tls.as_ref()
    }

    /// The ceiling on each `Embed` call.
    pub fn ceiling(&self) -> Duration {
        self.ceiling
    }

    /// The time between cycles.
    pub fn interval(&self) -> Duration {
        self.interval
    }
}

fn interval(value: &str) -> Result<Duration, String> {
    match value.parse::<u64>() {
        Ok(n) if INTERVAL_SECONDS.contains(&n) => Ok(Duration::from_secs(n)),
        _ => Err(format!(
            "{INTERVAL_VARIABLE} is {value:?}; it must be a whole number of seconds from {} to \
             {}. Set `{INTERVAL_CHART_KEY}`.",
            INTERVAL_SECONDS.start(),
            INTERVAL_SECONDS.end()
        )),
    }
}
