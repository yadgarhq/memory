//! The secret scan on the synchronous writes (plans/the-memory-module.md, M23;
//! plans/the-secret-scan-crate.md, "The refusal" and "Bounds and where the
//! scan runs").
//!
//! The REAL handlers run over the fake `memory-db` and the D51 `TagStub`, both
//! on loopback, as in `tests/writes.rs`. `S` is `fixtures::flagged()`: a
//! GitHub token in a sentence, rule `github-pat`. Each refusal is pinned by
//! its LITERAL prefix, not only by the crate's constant, so a rewritten token
//! reds here.

mod support;

use std::time::Duration;

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use support::fake_db::{channel, port_of, serve, FakeDb, CEILING};
use tonic::{Code, Request, Status};
use yadgar_dial::Deadline;
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::pb::yadgar::memoryapi::v1::memory_service_server::MemoryService;
use yadgar_memory::scan::{self, Fields, SecretScan};
use yadgar_memory::service::Memory;
use yadgar_secret_scan::{fixtures, Limits};
use yadgar_tag_contract::Stub;

/// The one record each rig seeds, so an edit that passes the scan reaches a
/// row and is answered OK.
const RECORD: &str = "yadgar:memory:seeded-1";

/// The deadline `chart/values.yaml` ships for `secretScan.deadlineMs`.
const BUDGET: Duration = Duration::from_millis(1000);

fn s() -> String {
    fixtures::flagged()
}

/// The refusal for `S` in `field`, up to the byte range.
fn detected(field: &str) -> String {
    format!("SECRET_DETECTED: field {field} matches secret rule github-pat at bytes ")
}

struct Rig {
    memory: Memory,
    db: FakeDb,
    stub: Stub,
}

async fn rig_with(scan: SecretScan) -> Rig {
    let db = FakeDb::default();
    assert_eq!(db.seed(&[]), RECORD);
    let stub = Stub::start().await.expect("the tag stub starts");
    let addr = serve(db.clone()).await;
    let memory = Memory::new(
        channel(addr.port()).await,
        CEILING,
        channel(port_of(&stub.endpoint())).await,
        CEILING,
        scan,
    );
    Rig { memory, db, stub }
}

async fn rig() -> Rig {
    rig_with(SecretScan::new(BUDGET).expect("the scanner builds")).await
}

fn scope() -> Option<common::Scope> {
    Some(common::Scope {
        user_id: "yadgar:user:0193-the-caller".into(),
        project_id: "yadgar:project:0193-the-project".into(),
        request_id: "req-23".into(),
        ..Default::default()
    })
}

fn create(content: &str, tags: &[String], reason: Option<String>) -> api::CreateMemoryRequest {
    api::CreateMemoryRequest {
        idempotency: Some(common::Idempotency { key: "k1".into() }),
        scope: scope(),
        content: content.into(),
        tags: tags.to_vec(),
        is_anchor: reason.is_some(),
        anchor_reason: reason,
        ..Default::default()
    }
}

fn edit(
    mask: &[&str],
    content: &str,
    tags: &[String],
    reason: Option<String>,
) -> api::EditMemoryRequest {
    api::EditMemoryRequest {
        idempotency: Some(common::Idempotency { key: "k2".into() }),
        scope: scope(),
        id: RECORD.into(),
        expect_version: 1,
        content: content.into(),
        tags: tags.to_vec(),
        anchor_reason: reason,
        is_anchor: true,
        update_mask: Some(prost_types::FieldMask {
            paths: mask.iter().map(|p| p.to_string()).collect(),
        }),
        ..Default::default()
    }
}

fn assert_refused(refused: &Status, field: &str) {
    assert_eq!(refused.code(), Code::InvalidArgument, "{refused:?}");
    assert!(
        refused.message().starts_with(&detected(field)),
        "the crate's refusal, unchanged: {refused:?}"
    );
    assert!(refused.message().ends_with("(1 findings)"), "{refused:?}");
    assert!(
        !refused.message().contains("ghp_"),
        "the refusal never repeats the secret: {refused:?}"
    );
}

fn assert_untouched(rig: &Rig) {
    assert_eq!(rig.db.calls(), 0, "memory-db is not called");
    assert!(rig.stub.calls().is_empty(), "{:?}", rig.stub.calls());
}

/// M23: `CreateMemory` whose content contains `S`: `INVALID_ARGUMENT` starting
/// with the crate's token; neither TagStub nor memory-db is called.
#[tokio::test]
async fn a_create_with_a_secret_in_content_is_refused_before_any_call() {
    let rig = rig().await;
    let tags = vec!["decision".to_string()];
    let refused = rig
        .memory
        .create_memory(Request::new(create(&s(), &tags, None)))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "content");
    assert_untouched(&rig);
}

/// M23: `EditMemory` mask `["content"]` with `S`: the same refusal, memory-db
/// is not called.
#[tokio::test]
async fn an_edit_of_content_with_a_secret_is_refused() {
    let rig = rig().await;
    let refused = rig
        .memory
        .edit_memory(Request::new(edit(&["content"], &s(), &[], None)))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "content");
    assert_untouched(&rig);
}

/// M23 (MO11 (a)): `CreateMemory` whose `anchor_reason` contains `S`.
#[tokio::test]
async fn a_create_with_a_secret_in_the_anchor_reason_is_refused() {
    let rig = rig().await;
    let tags = vec!["decision".to_string()];
    let refused = rig
        .memory
        .create_memory(Request::new(create("the body", &tags, Some(s()))))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "anchor_reason");
    assert_untouched(&rig);
}

/// M23 (MO11 (a)): `EditMemory` mask `["anchor_reason"]` with `S`.
#[tokio::test]
async fn an_edit_of_the_anchor_reason_with_a_secret_is_refused() {
    let rig = rig().await;
    let refused = rig
        .memory
        .edit_memory(Request::new(edit(&["anchor_reason"], "x", &[], Some(s()))))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "anchor_reason");
    assert_untouched(&rig);
}

/// M23 (MO11 (a)): `CreateMemory` with a tag `S`; each tag is its own field,
/// so the message names `tags[1]`.
#[tokio::test]
async fn a_create_with_a_secret_tag_is_refused_before_resolve_tags() {
    let rig = rig().await;
    let tags = vec!["decision".to_string(), s()];
    let refused = rig
        .memory
        .create_memory(Request::new(create("the body", &tags, None)))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "tags[1]");
    assert_untouched(&rig);
}

/// MO11 (a), the edit half: `EditMemory` mask `["tags"]` with a tag `S`.
#[tokio::test]
async fn an_edit_of_tags_with_a_secret_tag_is_refused_before_resolve_tags() {
    let rig = rig().await;
    let tags = vec![s()];
    let refused = rig
        .memory
        .edit_memory(Request::new(edit(&["tags"], "x", &tags, None)))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "tags[0]");
    assert_untouched(&rig);
}

/// M23: `EditMemory` mask `["content", "tags"]`, content `S` and a clean tag:
/// the same refusal and TagStub receives no call. The scan runs before
/// `ResolveTags`.
#[tokio::test]
async fn the_scan_runs_before_resolve_tags_on_an_edit() {
    let rig = rig().await;
    let tags = vec!["decision".to_string()];
    let refused = rig
        .memory
        .edit_memory(Request::new(edit(&["content", "tags"], &s(), &tags, None)))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "content");
    assert_untouched(&rig);
}

/// M23: `EditMemory` mask `["is_anchor"]` only: the scanner is not called.
/// Black box: the scanner here refuses EVERY call it gets (a 1 ns deadline
/// is `SECRET_SCAN_INCOMPLETE` before the first rule), and every unmasked
/// field holds `S`. The edit reaching memory-db shows no scan ran.
#[tokio::test]
async fn an_edit_that_writes_no_scanned_field_calls_no_scanner() {
    let refusing = SecretScan::with_limits(Limits {
        max_input_bytes: scan::MAX_INPUT_BYTES,
        deadline: Duration::from_nanos(1),
    })
    .expect("the scanner builds");
    let rig = rig_with(refusing).await;
    let tags = vec![s()];
    rig.memory
        .edit_memory(Request::new(edit(&["is_anchor"], &s(), &tags, Some(s()))))
        .await
        .expect("no scanned field is written");
    assert_eq!(rig.db.updates().len(), 1, "memory-db is called");
    assert!(rig.stub.calls().is_empty(), "no tag call without `tags`");
}

/// M23: content without `S` proceeds as in M5, for every lookalike the crate
/// passes, on both writes. Each create resolves its tag through TagStub.
#[tokio::test]
async fn benign_text_is_written_as_in_m5() {
    let rig = rig().await;
    let tags = vec!["decision".to_string()];
    let benign = fixtures::benign();
    assert!(!benign.is_empty());
    for (i, text) in benign.iter().enumerate() {
        let mut request = create(text, &tags, Some(text.clone()));
        request.idempotency = Some(common::Idempotency {
            key: format!("c{i}"),
        });
        rig.memory
            .create_memory(Request::new(request))
            .await
            .unwrap_or_else(|e| panic!("benign text {i} is stored: {e:?}"));
    }
    let created = rig.db.creates();
    assert_eq!(created.len(), benign.len());
    assert_eq!(
        created[0].memory.as_ref().map(|m| m.content.as_str()),
        Some(benign[0].as_str())
    );
    assert_eq!(rig.stub.resolve_calls().len(), benign.len());

    rig.memory
        .edit_memory(Request::new(edit(&["content"], &benign[0], &[], None)))
        .await
        .expect("a benign edit reaches memory-db");
    assert_eq!(rig.db.updates().len(), 1);
}

/// A scan the crate cannot finish refuses the write: `RESOURCE_EXHAUSTED`
/// with `SECRET_SCAN_INCOMPLETE:` (crate plan Decision 10), nothing called.
/// Two causes: the input bound and the scan's own deadline.
#[tokio::test]
async fn an_incomplete_scan_is_resource_exhausted() {
    let small = SecretScan::with_limits(Limits {
        max_input_bytes: 64,
        deadline: BUDGET,
    })
    .expect("the scanner builds");
    let rig = rig_with(small).await;
    let refused = rig
        .memory
        .create_memory(Request::new(create(&"a".repeat(65), &[], None)))
        .await
        .expect_err("the input is over the bound");
    assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
    assert_eq!(
        refused.message(),
        "SECRET_SCAN_INCOMPLETE: input is 65 bytes, limit 64"
    );
    assert_untouched(&rig);

    let slow = SecretScan::with_limits(Limits {
        max_input_bytes: scan::MAX_INPUT_BYTES,
        deadline: Duration::from_nanos(1),
    })
    .expect("the scanner builds");
    let rig = rig_with(slow).await;
    let refused = rig
        .memory
        .create_memory(Request::new(create("the body", &[], None)))
        .await
        .expect_err("the scan passes its own deadline");
    assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
    assert_eq!(
        refused.message(),
        "SECRET_SCAN_INCOMPLETE: scan passed its deadline of 0 ms"
    );
    assert_untouched(&rig);
}

/// ADR-1019: a scan cut by the CALLER'S deadline answers `DEADLINE_EXCEEDED`,
/// not the crate's token, and nothing is called. The scanner here would answer
/// `SECRET_SCAN_INCOMPLETE` to any scan (1 ns), so the caller's arm must win
/// before it runs. 1 ms is inside dial's margin, so no time is left.
#[tokio::test]
async fn a_caller_deadline_that_is_gone_answers_deadline_exceeded() {
    let slow = SecretScan::with_limits(Limits {
        max_input_bytes: scan::MAX_INPUT_BYTES,
        deadline: Duration::from_nanos(1),
    })
    .expect("the scanner builds");
    let rig = rig_with(slow).await;
    let mut request = Request::new(create("the body", &[], None));
    request.set_timeout(Duration::from_millis(1));
    let refused = rig
        .memory
        .create_memory(request)
        .await
        .expect_err("the caller's deadline has passed");
    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(
        !refused.message().contains("SECRET_SCAN_INCOMPLETE"),
        "{refused:?}"
    );
    assert_untouched(&rig);
}

/// Above 16,384 bytes the scan moves to the blocking pool (crate plan,
/// "Thread"); the refusal is the same.
#[tokio::test]
async fn a_large_write_is_scanned_off_the_runtime_with_the_same_refusal() {
    let rig = rig().await;
    let content = format!("{}\n{}", "x".repeat(scan::INLINE_MAX_BYTES), s());
    assert!(content.len() > scan::INLINE_MAX_BYTES);
    let refused = rig
        .memory
        .create_memory(Request::new(create(&content, &[], None)))
        .await
        .expect_err("S is refused");
    assert_refused(&refused, "content");
    assert_untouched(&rig);
}

/// The crate plan's signal: `yadgar_memory_secret_scan_refusals_total`,
/// labelled by rule and token, one per refusal. A clean scan records nothing.
#[test]
fn each_refusal_counts_once_by_rule_and_token() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let scan = SecretScan::new(BUDGET).expect("the scanner builds");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let mut clean = Fields::default();
            clean.push("content", "the body");
            scan.check(Deadline::none(), clean).await.expect("clean");
            let mut flagged = Fields::default();
            let secret = s();
            flagged.push("content", &secret);
            scan.check(Deadline::none(), flagged).await.expect_err("S");
        })
    });
    let counted: Vec<_> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, ..)| key.kind() == MetricKind::Counter)
        .collect();
    assert_eq!(counted.len(), 1, "{counted:?}");
    let (key, _, _, value) = &counted[0];
    assert_eq!(key.key().name(), "yadgar_memory_secret_scan_refusals_total");
    let mut labels: Vec<(String, String)> = key
        .key()
        .labels()
        .map(|l| (l.key().to_string(), l.value().to_string()))
        .collect();
    labels.sort();
    assert_eq!(
        labels,
        vec![
            ("rule".to_string(), fixtures::FLAGGED_RULE_ID.to_string()),
            ("token".to_string(), "SECRET_DETECTED".to_string()),
        ]
    );
    assert_eq!(value, &DebugValue::Counter(1));
}

/// M23: the secret-scan crate is a dependency, pinned by tag, and `src/` holds
/// no rule set of its own.
#[test]
fn the_crate_is_the_scanner_and_src_holds_no_rules() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let tree = std::process::Command::new(env!("CARGO"))
        .args([
            "tree",
            "--offline",
            "--locked",
            "-e",
            "normal",
            "--depth",
            "1",
        ])
        .current_dir(&root)
        .output()
        .expect("cargo tree runs");
    assert!(
        tree.status.success(),
        "{}",
        String::from_utf8_lossy(&tree.stderr)
    );
    let tree = String::from_utf8_lossy(&tree.stdout);
    // The tag is read from `Cargo.toml`, not written here, so the repin bot's
    // bump of the pin does not redden this test (yaadgaar 1559). What it
    // holds is the M23 shape: the scanner is the crate, pinned by a tag.
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml");
    let tag = manifest
        .lines()
        .find(|l| l.starts_with("yadgar-secret-scan") && l.contains("secret-scan.git"))
        .and_then(|l| l.split("tag = \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .expect("Cargo.toml pins yadgar-secret-scan by a tag");
    assert!(tag.starts_with('v'), "a release tag: {tag}");
    let pinned = format!("github.com/yadgarhq/secret-scan.git?tag={tag}");
    assert!(
        tree.lines()
            .any(|l| l.contains("yadgar-secret-scan") && l.contains(&pinned)),
        "{tree}"
    );
    assert!(
        !tree.lines().any(|l| l.contains(" regex v")),
        "no regex of its own: {tree}"
    );

    let mut stack = vec![root.join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("src is readable") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            for marker in ["[[rules]]", "Regex::new", "secretGroup", "gitleaks.toml"] {
                assert!(!text.contains(marker), "{} holds {marker}", path.display());
            }
        }
    }
}

/// `secretScan.deadlineMs`: schema-required, 1 up to the binary's own maximum,
/// and `values.yaml` ships the crate plan's 1000.
#[test]
fn the_chart_knob_matches_the_binary() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("chart/values.schema.json")).expect("the schema"),
    )
    .expect("valid JSON");
    let block = &schema["properties"]["secretScan"];
    assert_eq!(block["required"], serde_json::json!(["deadlineMs"]));
    let leaf = &block["properties"]["deadlineMs"];
    let max = u64::try_from(scan::max_deadline().as_millis()).expect("fits");
    assert_eq!(
        leaf,
        &serde_json::json!({"type": "integer", "minimum": 1, "maximum": max})
    );
    assert_eq!(max, 59_000, "the ceiling moved");

    let values = std::fs::read_to_string(root.join("chart/values.yaml")).expect("values");
    assert!(
        values.contains("\nsecretScan:\n  deadlineMs: 1000\n"),
        "the default moved"
    );
    assert_eq!(scan::DEADLINE_CHART_KEY, "secretScan.deadlineMs");
    assert_eq!(scan::DEADLINE_VARIABLE, "MEMORY_SECRET_SCAN_DEADLINE_MS");
    let deployment =
        std::fs::read_to_string(root.join("chart/templates/deployment.yaml")).expect("template");
    assert!(deployment.contains(
        "- name: MEMORY_SECRET_SCAN_DEADLINE_MS\n              value: {{ .Values.secretScan.deadlineMs | int64 | quote }}"
    ));
}
