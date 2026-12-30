//! Wiring, and one decision worth naming: this service does NOT wait for
//! `memory-db` or `tag` to be reachable before reporting ready. Both are
//! dialled lazily (ADR-0532), and an absent one fails the request, not the
//! boot. The paragraphs below were written for `tag`'s one upstream and hold
//! for each of `memory`'s two.
//!
//! **THAT SENTENCE WAS FALSE UNTIL `dial` v0.2.0, and the pin move is what made
//! it true.** The twin's own boot is gated — probe, migrate, then listen (D69) —
//! so a `-db` that is not ready has no DNS endpoint behind the headless Service;
//! `yadgar_dial::connect` returned `BalanceError::Dns` for that — CoreDNS
//! answers NXDOMAIN for a headless Service with no ready endpoint, and
//! `connect_with` propagated the resolver's error before it ever reached the
//! empty-answer branch — and the `?` on the dial below turned it into a failed
//! boot. So the cascading outage this
//! paragraph exists to reject is exactly what a `memory-db` that had not finished
//! migrating produced. ADR-0532 made the boot dial lazy: the name is seeded into
//! the balancer and dialled until an address answers, `connect` returns a
//! channel, and the failure moves to the request — which is what the rest of
//! this paragraph always assumed. Blocking this service's startup on the twin
//! would turn one module's slow migration into a cascading outage across
//! everything that depends on it, and under D68 a pod stuck in startup is one
//! the autoscaler cannot help. Failing a request with UNAVAILABLE is
//! recoverable; refusing to start is not.
//!
//! **WHAT IT COSTS, stated rather than left to be found.** The readiness probe
//! is a `tcpSocket` on the gRPC port, so this pod reports Ready as soon as it is
//! listening. With `memory-db` absent that is a pod that is Ready and answers
//! UNAVAILABLE to EVERY RPC it serves, because this service is a facade over its
//! twin and holds no state of its own. That is a larger share of the surface
//! than the gateway loses when one of its two upstreams goes, and it is said
//! here rather than smoothed over: the ruling above is still the right one, and
//! the cost of it is total. The probe is deliberately NOT changed to
//! gate on the upstream, and the reason is D69's own scope rather than a
//! preference. **D69's boot-failure rule is about a capability of an engine the
//! module OWNS** — it is why the sequence it names is probe, migrate, then
//! listen, and why the twin is where that sequence lives. This service owns no
//! engine and has nothing to migrate, so the only thing it COULD gate on is an
//! RPC asking the twin whether the twin is up. That is inference by proxy, which
//! D69's first rule refuses by name, and a readiness built on it is the cascade
//! this paragraph rejects, moved one layer up.
//!
//! **The discriminator that generalises is whether a RESTART could change the
//! outcome.** A CA bundle that is unreadable, a client certificate that is not
//! mounted, a host that is not a URI authority: a permanent gap, identical after
//! a restart, so fail boot. An upstream that has not appeared yet: transient,
//! and a restart only costs backoff, so dial lazily and fail the request.
//!
//! What makes the absent state visible instead is `yadgar_dial`'s refresh loop,
//! which logs at ERROR on every tick while a host has NEVER resolved —
//! distinctly from the warning a blip gets. That line reaches `kubectl logs`,
//! and `dial` also publishes the state as the gauge
//! `yadgar_dial::UPSTREAM_NEVER_RESOLVED` (`yadgar_dial_upstream_never_resolved`),
//! keyed by upstream. No chart here ships a `PrometheusRule` on it yet, so the
//! signal is scrapeable but not yet alerted on.
//!
//! **The TRANSPORT is a different rule again, in BOTH directions, and it fails
//! boot.** A CA bundle or a serving certificate that is missing, undecodable or
//! mismatched is a deployment mistake rather than an outage, so D69's rule
//! applies and the process refuses to start — the same treatment
//! `YADGAR_MAX_REPLICAS` and `YADGAR_RATE_LIMITS` already get in the gateway.
//! Dialling or listening in cleartext instead is the silent downgrade this whole
//! change exists to remove, so there is no path here that does it.

use yadgar_memory::embedding;
use yadgar_memory::rotate;
use yadgar_memory::scan::{self, SecretScan};
use yadgar_memory::serve;
use yadgar_memory::service::Memory;
use yadgar_memory::upstream::{self, UpstreamTls, MEMORY_DB, MEMORY_DB_TIMEOUT, TAG, TAG_TIMEOUT};

/// Boot steps that would not fit here: see the module's own note on why a
/// binary-only module rather than more of this file.
mod boot;

/// One configuration knob, read from its ONE source, with no compiled-in
/// default behind it (ADR-0569).
///
/// This replaced `env_or(key, default)`, and the deletion is the point rather
/// than the rename: while the helper took a `default` argument, every knob in
/// this binary had somewhere for a fallback to live, and a fallback is invisible
/// at the point of use, survives an upgrade unnoticed, and makes the effective
/// setting depend on which layer a reader happens to inspect.
///
/// AN EMPTY VALUE REFUSES TOO, and with its own message. A set-but-empty
/// variable and an absent one collapsing into a single branch is a defect this
/// estate found three separate times in one week: Helm renders an unset value as
/// `""`, so the empty case is what a nulled chart value actually produces, and it
/// is the one an operator is most likely to hit. This repository has no
/// exception to the rule: every knob `memory` reads is required, and none of them
/// treats an empty value as a declared state.
fn env_required(key: &str) -> Result<String, String> {
    match std::env::var(key) {
        Ok(value) if !value.is_empty() => Ok(value),
        Ok(_) => Err(format!(
            "{key} is set but EMPTY. It has no compiled-in default (ADR-0569), so there is \
             nothing to fall back to. The chart renders it; a values override that nulls it \
             produces exactly this."
        )),
        Err(_) => Err(format!(
            "{key} is NOT SET. It has no compiled-in default (ADR-0569): this process reads \
             it from the environment alone and refuses to start rather than invent a value. \
             The chart renders it."
        )),
    }
}

/// The `memory-db` boot refusal — and the listener's — flattened through the
/// estate's one error-chain walker (ledger 733, ledger 740, ADR-0591) instead
/// of a second copy.
///
/// **THE LISTENER'S TWO SITES TAKE IT TOO (B-U5, ADR-0591).** The lifted
/// `ServeTlsError::Unusable` keeps tonic's error as its `#[source]` rather than
/// flattening it into its own sentence, so a bare `to_string()` on
/// `serve::builder` would print only "the serving identity … is unusable" and
/// drop the reason; `serve::from_env` goes through the same walk so every
/// listener refusal renders one way. `UpstreamTls` and `rotate::Configuration`
/// already return a complete sentence.
/// `upstream::connect` is the first: it returns `yadgar_dial::BalanceError`,
/// and `BalanceError::Tls` wraps a `tonic::transport::Error` whose entire
/// `Display` is the two words `transport error` — measured, this is the one
/// place in this file where the head of the chain is a dead end and the reason
/// sits one `source()` hop below it. `gateway#44` measured the same signature
/// at its own two call sites and took the walk there for the identical reason;
/// this is the same class, ledger 740, reaching the two repositories `gateway`
/// does not dial.
///
/// **NOT A SECOND FLATTENER.** The body is a call to
/// `yadgar_telemetry::diagnose::chain` and nothing else. It exists as a named
/// function only because `main` is a binary target: every `map_err` closure
/// inside it is unreachable from a test, so routing this one call through a
/// seam is what gives the property somewhere to be asserted. Reverting this
/// body to `error.to_string()` turns
/// `a_refusal_carries_the_layer_below_transport_error` red.
///
/// **THE DUPLICATION `gateway#44` ACCEPTED APPLIES HERE UNCHANGED.**
/// `BalanceError` has ten variants, six of which carry `#[source]` — and all
/// six also interpolate `{source}` into their own `#[error]` string, `Tls`
/// included. So the walk appends a duplicate tail on every one of them: a CA
/// bundle that cannot be read renders `... (os error 2). TLS was requested \
/// ...: No such file or directory (os error 2)`. That is a known defect
/// (ledger 737, tracked in `yadgar-dial`, not fixed here) and is accepted as
/// the cost of reaching the one layer this file would otherwise lose.
fn refusal(error: &dyn std::error::Error) -> String {
    yadgar_telemetry::diagnose::chain(error)
}

/// A port number from `key`, named on the way out: a bare `?` would print the
/// parse error alone, which tells an operator neither which variable was wrong
/// nor what it held.
fn port(key: &str) -> Result<u16, String> {
    env_required(key)?
        .parse()
        .map_err(|e| format!("{key} is not a port number: {e}"))
}

/// The process entry point: run the service, and print a refusal as its SENTENCE.
///
/// **NOT `main() -> Result`** (ledger 1258). Rust prints a `main` that returns
/// `Err` with DEBUG, so even a refusal already converted to its sentence
/// arrived quoted and escaped — `Error: "LISTEN_TLS_ENABLED is set but …"` —
/// and a typed error that skipped the conversion arrived as its variant name.
/// ADR-0569 asks a refusal to name the knob and where it is set; an operator
/// reading a crash loop must get that as plain text. `tests/boot_message.rs`
/// runs the binary and holds it. Shape and wording follow `iam-db`'s `main`.
///
/// The exit status is unchanged: an `Err` from `main` exits 1, and so does
/// `ExitCode::FAILURE`. A drain — after SIGTERM or after a rotation — still
/// returns `Ok(())` and exits 0, which `tests/exit_chain.rs` holds (ledger 748).
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    boot::install_logging();

    // FIRST, before a socket of any kind is opened. The identity this service
    // presents is read and CHECKED here — the PEM decoded, the certificate
    // matched against its key — so a deployment that asked for TLS and got the
    // mount wrong exits now rather than after something is already listening.
    //
    // `serve::builder` is the only server construction in this binary, which is
    // structural rather than tidy: the downgrade this car removes is a listener
    // that opens in cleartext because TLS configuration failed, and with one
    // construction site there is nowhere else to write it.
    //
    // The client CA is read and parsed here too when `LISTEN_TLS_CLIENT_AUTH`
    // verifies (B-U5), so an empty or non-PEM bundle refuses now, naming it.
    let tls = serve::from_env().map_err(|e| refusal(&e))?;
    // ADR-1006: the four `LISTEN_*` protocol limits, required with no default.
    let limits = serve::limits_from_env().map_err(|e| refusal(&e))?;
    let server = serve::builder(tls.as_ref(), &limits).map_err(|e| refusal(&e))?;

    // THE MEMORY-DB HOP. The HEADLESS Service name (D23): resolving it yields
    // every ready pod address rather than one virtual IP. Every value is NAMED
    // on the way out, so a refusal tells an operator which variable was wrong.
    let db_host = env_required("MEMORY_DB_HOST")?;
    let db_port = port("MEMORY_DB_PORT")?;
    // REQUIRED, NO DEFAULT (ADR-0845): exactly "1" (TLS) or "0" (cleartext).
    let db_tls = UpstreamTls::from_env(MEMORY_DB).map_err(|e| e.to_string())?;
    // NO COMPILED-IN DEFAULT (ADR-0569, ADR-0925 Q-C1). A CEILING (ADR-1019).
    let db_ceiling = MEMORY_DB_TIMEOUT.from_env().map_err(|e| e.to_string())?;

    // THE TAG HOP (D51), read the same way.
    let tag_host = env_required("TAG_HOST")?;
    let tag_port = port("TAG_PORT")?;
    let tag_tls = UpstreamTls::from_env(TAG).map_err(|e| e.to_string())?;
    let tag_ceiling = TAG_TIMEOUT.from_env().map_err(|e| e.to_string())?;

    // THE SECRET SCAN (M23). Its deadline has no compiled-in default
    // (ADR-0569), and the scanner is built here, once: a rule that does not
    // compile is a permanent gap, so it refuses the boot (D69).
    let scan_deadline = scan::deadline_from_env()?;
    let secret_scan = SecretScan::new(scan_deadline)
        .map_err(|e| format!("the secret scanner could not be built: {e}"))?;

    // THE QUEUE HOP AND THE SEALING KEYS (queue QU7), read before the watch
    // set so it holds the files as they were read.
    let producer = boot::Producer::from_env()?;

    // THE EMBEDDING WORKER (M19; ADR-1639). Read before `shared.yaml`, like
    // every other hop. `None` is ADR-1851 step 1: no `embed.host` yet, so the
    // worker is off and a memory is found by BM25 alone until it is set.
    let embedding = embedding::Config::from_env()?;

    // STEP 2A OF THE ROTATION-KNOB CUT-OVER (ADR-0569, ADR-0570). The document
    // `yadgarhq/config` renders into the `shared` ConfigMap, mounted at
    // `/etc/yadgar/config/shared/shared.yaml`. There is no compiled-in default
    // behind it: an absent, empty, or half-written document refuses the boot
    // and names the file.
    let config = rotate::Configuration::mounted();

    // THE WATCH SET, ASSEMBLED FROM THE RESOLVED CONFIGURATION AND BEFORE THE
    // DIALS (ADR-0523): the listener's identity, BOTH upstreams' CA bundles and
    // client identities, and the mounted document. One call, the same one
    // `tests/assembly.rs` makes.
    let watch_inputs = rotate::watch_set(
        tls.as_ref(),
        db_tls.as_ref(),
        tag_tls.as_ref(),
        producer.queue_tls(),
        embedding.as_ref().and_then(embedding::Config::tls),
        producer.keys.as_ref(),
        &config,
    );

    // A value the document names and this binary cannot use is refused here,
    // on a cleartext deployment too.
    let schedule = config.schedule().map_err(|e| e.to_string())?;

    // `refusal` rather than `to_string()` (ledger 733, ledger 740): see its
    // own doc comment. Both dials are lazy (ADR-0532): an upstream that has not
    // appeared yet fails requests, not the boot.
    let db_channel = upstream::connect(&db_host, db_port, db_tls.as_ref(), db_ceiling)
        .await
        .map_err(|e| refusal(&e))?;
    let tag_channel = upstream::connect(&tag_host, tag_port, tag_tls.as_ref(), tag_ceiling)
        .await
        .map_err(|e| refusal(&e))?;
    tracing::info!(
        reresolve_secs = yadgar_dial::reresolve_interval().as_secs(),
        memory_db_tls = db_tls.is_some(),
        memory_db_ceiling_secs = db_ceiling.as_secs(),
        tag_tls = tag_tls.is_some(),
        tag_ceiling_secs = tag_ceiling.as_secs(),
        secret_scan_deadline_ms = scan_deadline.as_millis(),
        "connected to memory-db and tag"
    );
    // The worker dials memory-db over the SAME channel, so it presents the
    // same client leaf memory-db admits its cross-owner verbs from (MO16 (a)).
    let db_channel_for_worker = db_channel.clone();
    let memory = Memory::new(
        db_channel,
        db_ceiling,
        tag_channel,
        tag_ceiling,
        secret_scan,
    );
    let memory = producer.attach(memory).await?;

    match embedding {
        Some(config) => boot::spawn_embedding(config, db_channel_for_worker, db_ceiling).await?,
        None => tracing::warn!(
            chart_key = "embed.host",
            "no embed hop is configured: the embedding worker is off and memories are found \
             by BM25 alone until it is (ADR-1851 step 1)"
        ),
    }

    boot::serve_until_drained(server, tls, memory, watch_inputs, schedule).await
}

#[cfg(test)]
mod tests;
