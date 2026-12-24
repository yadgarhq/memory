//! The chart's two request ceilings, `memoryDb.requestTimeoutSeconds` and
//! `tag.requestTimeoutSeconds` (plans/the-memory-module.md, M5), are bounded by
//! the dial this binary pins, and this is where that bound stops being a
//! comment (ADR-0925 Q-C1, ledger 1490).
//!
//! `chart/values.schema.json` states a `minimum` and a `maximum` for each;
//! `yadgar_dial` states its range as `min_request_timeout()` and
//! `max_request_timeout()`. The schema's range sits inside dial's: memory-db's
//! is dial's own, tag's floor is 15 (ADR-1006). Bump the pin to a dial that widens or narrows the
//! range, and this reds beside the numbers it compares. Every number is also
//! pinned by a LITERAL (ADR-0599).

use std::path::PathBuf;

use serde_json::Value;

/// The two blocks, the variable each renders, the schema's floor and the
/// ruled default. memory-db: floor 14 (dial's), default 14, as task's
/// `taskDb`. tag: floor and default 15, strictly above tag's own 14 s hop to
/// tag-db (ADR-1006).
const BLOCKS: [(&str, &str, u64, u64); 2] = [
    ("memoryDb", "MEMORY_DB_REQUEST_TIMEOUT_SECONDS", 14, 14),
    ("tag", "TAG_REQUEST_TIMEOUT_SECONDS", 15, 15),
];

/// The gateway's ceiling for its hop to memory (M6: a tools/call path takes
/// the `task` hop's cap of 18). Each ceiling alone fits under it (ADR-1006).
const GATEWAY_HOP: u64 = 18;

fn read(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|why| panic!("{} must be readable: {why}", path.display()))
}

fn schema_property(block_name: &str) -> Value {
    let schema: Value = serde_json::from_str(&read("chart/values.schema.json"))
        .expect("chart/values.schema.json must be valid JSON");
    let block = &schema["properties"][block_name];
    assert!(block.is_object(), "the schema has no `{block_name}` block");
    assert!(
        block["required"]
            .as_array()
            .is_some_and(|r| r.iter().any(|k| k == "requestTimeoutSeconds")),
        "`{block_name}.requestTimeoutSeconds` must be `required`: the binary has no default \
         (ADR-0569)"
    );
    block["properties"]["requestTimeoutSeconds"].clone()
}

#[test]
fn each_schema_bound_is_the_dial_bound() {
    for (block, _, floor, _) in BLOCKS {
        let property = schema_property(block);
        assert_eq!(property["type"], "integer", "{block}");
        let minimum = property["minimum"].as_u64().expect("`minimum` must be set");
        let maximum = property["maximum"].as_u64().expect("`maximum` must be set");
        assert!(
            minimum >= yadgar_dial::min_request_timeout().as_secs(),
            "{block}: the chart's minimum admits a value the pinned dial refuses"
        );
        assert_eq!(
            maximum,
            yadgar_dial::max_request_timeout().as_secs(),
            "{block}: the chart's maximum is not the ceiling the pinned dial refuses above"
        );
        assert_eq!(minimum, floor, "{block}: the floor moved");
        assert_eq!(maximum, 59, "{block}: the ceiling moved");
    }
}

/// The default is stated in `chart/values.yaml`, inside the named block.
fn values_default(block: &str) -> u64 {
    let values = read("chart/values.yaml");
    let mut in_block = false;
    let mut found = Vec::new();
    for line in values.lines() {
        if !line.starts_with(' ') && !line.starts_with('#') && !line.is_empty() {
            in_block = line.starts_with(&format!("{block}:"));
        }
        if in_block {
            if let Some(rest) = line.strip_prefix("  requestTimeoutSeconds:") {
                found.push(
                    rest.split('#')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                );
            }
        }
    }
    assert_eq!(
        found.len(),
        1,
        "expected one `{block}.requestTimeoutSeconds`, got {found:?}"
    );
    found[0]
        .parse()
        .unwrap_or_else(|why| panic!("`{}` is not an integer: {why}", found[0]))
}

/// The ruled defaults, each inside dial's range and below the gateway's hop.
/// The tag ceiling sits above tag's own hop to tag-db (at least 14).
#[test]
fn the_chart_defaults_are_ruled_and_inside_the_bounds() {
    for (block, _, _, ruled) in BLOCKS {
        let default = values_default(block);
        assert_eq!(default, ruled, "{block}: the ruled default moved");
        assert!(
            (yadgar_dial::min_request_timeout().as_secs()
                ..=yadgar_dial::max_request_timeout().as_secs())
                .contains(&default),
            "{block}: the chart default is outside the range the binary accepts"
        );
        assert!(
            default < GATEWAY_HOP,
            "{block}: each ceiling alone must fit under the gateway's {GATEWAY_HOP}s hop"
        );
    }
    assert!(
        values_default("tag") > 14,
        "tag.requestTimeoutSeconds must sit above tag's own hop to tag-db (14)"
    );
}

#[test]
fn the_deployment_renders_each_variable_from_its_chart_key() {
    let deployment = read("chart/templates/deployment.yaml");
    for (block, variable, _, _) in BLOCKS {
        let at = deployment
            .find(&format!("- name: {variable}"))
            .unwrap_or_else(|| panic!("deployment.yaml must render {variable}"));
        let next: String = deployment[at..]
            .lines()
            .take(2)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            next.contains(&format!(".Values.{block}.requestTimeoutSeconds")),
            "{variable} is not rendered from `{block}.requestTimeoutSeconds`: {next}"
        );
    }
}
