//! The embedding worker's configuration (plans/the-memory-module.md M19):
//! the four variables the boot requires, and the chart keys that render them.
//!
//! ADR-1851 step 1: `embed.host` has no default and is not yet required, so
//! with all four variables absent `memory` boots with the worker off (as the
//! `queue` hop does). Once any one of them is set, each of the other three is
//! required, so a half-configured hop never boots.

mod support;

use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;
use support::{cleartext_env, BIN};
use yadgar_memory::embedding::{Config, INTERVAL_CHART_KEY, INTERVAL_VARIABLE};

/// The four variables § M19 names, at the values `chart/ci/values.yaml` and
/// `chart/values.yaml` render, plus the hop's TLS switch.
const EMBED_ENV: [(&str, &str); 5] = [
    ("EMBED_HOST", "127.0.0.1"),
    ("EMBED_PORT", "50055"),
    ("EMBED_REQUEST_TIMEOUT_SECONDS", "14"),
    ("EMBEDDING_INTERVAL_SECONDS", "30"),
    ("EMBED_TLS_ENABLED", "0"),
];

const NAMED: [&str; 4] = [
    "EMBED_HOST",
    "EMBED_PORT",
    "EMBED_REQUEST_TIMEOUT_SECONDS",
    "EMBEDDING_INTERVAL_SECONDS",
];

fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    }
}

/// The `Error: ` line of a boot refused before `shared.yaml` is read.
fn refusal(vars: &[(&str, &str)]) -> String {
    let out = Command::new(BIN)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the test rig could not start the binary");
    assert!(!out.status.success(), "the boot must be refused");
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    stderr
        .lines()
        .rfind(|l| l.starts_with("Error: "))
        .unwrap_or_else(|| panic!("no `Error: ` line on stderr: {stderr}"))
        .to_string()
}

/// Given any one of `EMBED_HOST`, `EMBED_PORT`,
/// `EMBED_REQUEST_TIMEOUT_SECONDS` and `EMBEDDING_INTERVAL_SECONDS` unset,
/// when `memory` boots, then boot fails with an error that names it.
#[test]
fn each_unset_embedding_variable_refuses_the_boot_by_name() {
    for var in NAMED {
        let mut vars = cleartext_env();
        vars.extend(EMBED_ENV.iter().filter(|(k, _)| *k != var));
        let line = refusal(&vars);
        assert!(
            line.contains(var),
            "{var}: the refusal must name it: {line}"
        );
    }
}

/// The same refusals through the library seam the binary calls, with the
/// interval's chart key; and all four absent is the worker off (ADR-1851
/// step 1), not a guess at any value.
#[test]
fn the_config_refuses_each_unset_variable_and_all_absent_is_off() {
    let full = Config::from_lookup(lookup(&EMBED_ENV))
        .expect("a complete configuration")
        .expect("the worker is on");
    assert_eq!(full.interval().as_secs(), 30);
    assert_eq!(full.ceiling().as_secs(), 14);
    for var in NAMED {
        let vars: Vec<_> = EMBED_ENV
            .iter()
            .copied()
            .filter(|(k, _)| *k != var)
            .collect();
        let error = Config::from_lookup(lookup(&vars)).expect_err(var);
        assert!(error.contains(var), "{var}: {error}");
    }
    assert!(Config::from_lookup(lookup(&[])).expect("off").is_none());
    for bad in ["0", "", "30s", "-1"] {
        let mut vars: Vec<_> = EMBED_ENV
            .iter()
            .copied()
            .filter(|(k, _)| *k != INTERVAL_VARIABLE)
            .collect();
        vars.push((INTERVAL_VARIABLE, bad));
        let error = Config::from_lookup(lookup(&vars)).expect_err(bad);
        assert!(error.contains(INTERVAL_VARIABLE), "{bad:?}: {error}");
        assert!(error.contains(INTERVAL_CHART_KEY), "{bad:?}: {error}");
    }
}

fn schema() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/values.schema.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("readable")).expect("JSON")
}

fn required(block: &Value, key: &str) -> bool {
    block["required"]
        .as_array()
        .is_some_and(|r| r.iter().any(|k| k == key))
}

/// Given the chart, then `embed.requestTimeoutSeconds` is a schema-`required`
/// integer 14-59, `embedding.intervalSeconds` is schema-`required` with no
/// binary default, and `memory`'s `networkpolicy.yaml` gains no egress rule.
/// The rendered half (the hop's variables, and no egress with `embed.host`
/// set) is `scripts/tests/test_embed_hop.py`. The criterion's last clause,
/// the `embed` chart's `networkPolicy.clients` listing the `memory` pods, is
/// a change to yadgarhq/embed (P8) and is not tested here.
#[test]
fn the_chart_bounds_the_ceiling_and_requires_the_interval() {
    let schema = schema();
    let embed = &schema["properties"]["embed"];
    assert!(required(embed, "requestTimeoutSeconds"), "{embed}");
    let ceiling = &embed["properties"]["requestTimeoutSeconds"];
    assert_eq!(ceiling["type"], "integer");
    assert_eq!(ceiling["minimum"], 14);
    assert_eq!(ceiling["maximum"], 59);
    assert_eq!(
        yadgar_dial::min_request_timeout().as_secs(),
        14,
        "the schema floor is the pinned dial's"
    );
    assert_eq!(yadgar_dial::max_request_timeout().as_secs(), 59);

    let embedding = &schema["properties"]["embedding"];
    assert!(required(embedding, "intervalSeconds"), "{embedding}");
    assert_eq!(
        embedding["properties"]["intervalSeconds"]["type"],
        "integer"
    );

    // No binary default: the interval set to nothing is refused, not guessed.
    let mut vars: Vec<_> = EMBED_ENV
        .iter()
        .copied()
        .filter(|(k, _)| *k != INTERVAL_VARIABLE)
        .collect();
    vars.push((INTERVAL_VARIABLE, ""));
    assert!(Config::from_lookup(lookup(&vars)).is_err());

    let policy = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("chart/templates/networkpolicy.yaml"),
    )
    .expect("readable");
    assert!(!policy.contains("Egress"), "no egress policy type");
    assert!(!policy.contains("egress:"), "no egress rule");
}
