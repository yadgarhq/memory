//! The bound on blocking secret scans (yaadgaar 1152, items 2 and 3).
//!
//! A scan over `scan::INLINE_MAX_BYTES` runs on the blocking pool and needs a
//! permit from a semaphore. Here the semaphore is built with ZERO permits
//! (`SecretScan::with_limits_and_permits`), so "needs a permit" shows as a
//! scan that cannot start. That is the seam for the inline/blocking split: an
//! inline scan never asks for a permit, a blocking scan always does.

use std::time::{Duration, Instant};

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use tonic::Code;
use yadgar_dial::Deadline;
use yadgar_memory::scan::{self, Fields, SecretScan};
use yadgar_secret_scan::Limits;

/// The scan's own budget in these tests. Short, so a wait that reaches it is
/// quick; long enough that a clean scan of a few KiB never reaches it.
const SCAN_BUDGET: Duration = Duration::from_millis(300);

/// A guard on the test itself: a wait that is NOT bounded must fail the test,
/// not hang it.
const GUARD: Duration = Duration::from_secs(10);

fn scan_with(permits: usize) -> SecretScan {
    SecretScan::with_limits_and_permits(
        Limits {
            max_input_bytes: scan::MAX_INPUT_BYTES,
            deadline: SCAN_BUDGET,
        },
        permits,
    )
    .expect("the scanner builds")
}

fn fields_of(text: &str) -> Fields<'_> {
    let mut fields = Fields::default();
    fields.push("content", text);
    fields
}

fn text(bytes: usize) -> String {
    "a".repeat(bytes)
}

async fn guarded<T>(work: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(GUARD, work)
        .await
        .expect("the wait for a permit is bounded")
}

/// The split is at 16,384 bytes: that many runs inline (no permit, so it
/// completes with none free), one more byte runs on the blocking pool (needs a
/// permit, so with none free it waits out the scan's budget).
#[tokio::test]
async fn the_split_between_inline_and_blocking_is_at_16384_bytes() {
    assert_eq!(scan::INLINE_MAX_BYTES, 16_384);
    let scan = scan_with(0);

    guarded(scan.check(Deadline::none(), fields_of(&text(16_384))))
        .await
        .expect("16,384 bytes run inline and need no permit");

    let refused = guarded(scan.check(Deadline::none(), fields_of(&text(16_385))))
        .await
        .expect_err("16,385 bytes run on the blocking pool and need a permit");
    assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
}

/// With every permit taken, a blocking scan waits, and the wait ends at the
/// scan's own budget on the existing SECRET_SCAN_INCOMPLETE path.
#[tokio::test]
async fn a_scan_that_gets_no_permit_in_its_budget_is_incomplete() {
    let scan = scan_with(0);
    let started = Instant::now();
    let refused = guarded(scan.check(Deadline::none(), fields_of(&text(16_385))))
        .await
        .expect_err("no permit is free");
    let waited = started.elapsed();
    assert_eq!(refused.code(), Code::ResourceExhausted, "{refused:?}");
    assert_eq!(
        refused.message(),
        "SECRET_SCAN_INCOMPLETE: scan passed its deadline of 300 ms"
    );
    assert!(
        waited >= SCAN_BUDGET,
        "the scan waited its whole budget, not less: {waited:?}"
    );
    assert!(waited < Duration::from_secs(5), "{waited:?}");
}

/// The wait is inside the caller's deadline too: a caller that has less time
/// than the scan's budget gets DEADLINE_EXCEEDED (ADR-1019), at its own time.
#[tokio::test]
async fn the_wait_for_a_permit_is_bounded_by_the_caller_deadline() {
    let scan = SecretScan::with_limits_and_permits(
        Limits {
            max_input_bytes: scan::MAX_INPUT_BYTES,
            deadline: Duration::from_secs(30),
        },
        0,
    )
    .expect("the scanner builds");
    let started = Instant::now();
    // 400 ms left, less dial's 50 ms margin.
    let refused = guarded(scan.check(
        Deadline::after(Duration::from_millis(400)),
        fields_of(&text(16_385)),
    ))
    .await
    .expect_err("no permit is free");
    let waited = started.elapsed();
    assert_eq!(refused.code(), Code::DeadlineExceeded, "{refused:?}");
    assert!(waited >= Duration::from_millis(300), "{waited:?}");
    assert!(waited < Duration::from_secs(5), "{waited:?}");
}

/// A free permit lets a blocking scan run, and the permit comes back when the
/// scan ends, so the next one runs too.
#[tokio::test]
async fn a_blocking_scan_takes_a_permit_and_gives_it_back() {
    let scan = scan_with(1);
    for _ in 0..3 {
        guarded(scan.check(Deadline::none(), fields_of(&text(16_385))))
            .await
            .expect("a free permit runs the scan");
        assert_eq!(scan.available_permits(), 1, "the permit came back");
    }
}

/// The incomplete arm counts once, labelled rule `none` and token
/// SECRET_SCAN_INCOMPLETE.
#[test]
fn the_incomplete_arm_counts_with_no_rule() {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let scan = scan_with(0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            guarded(scan.check(Deadline::none(), fields_of(&text(16_385))))
                .await
                .expect_err("incomplete");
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
    assert_eq!(key.key().name(), scan::REFUSALS);
    let mut labels: Vec<(String, String)> = key
        .key()
        .labels()
        .map(|l| (l.key().to_string(), l.value().to_string()))
        .collect();
    labels.sort();
    assert_eq!(
        labels,
        vec![
            ("rule".to_string(), scan::NO_RULE.to_string()),
            ("token".to_string(), "SECRET_SCAN_INCOMPLETE".to_string()),
        ]
    );
    assert_eq!(value, &DebugValue::Counter(1));
}

/// ONE semaphore, and the permit is held for the whole scan. The scan is held
/// open through the gate; while it runs the only permit is taken, and a second
/// blocking scan waits and is refused as incomplete. Kills a permit dropped
/// before the scan, and a semaphore built per call.
// The gate guard is held across awaits ON PURPOSE: only the blocking scan thread
// contends for it, and this test thread never locks it a second time.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn the_permit_is_held_for_the_scan_and_shared_between_calls() {
    let gate = std::sync::Arc::new(std::sync::Mutex::new(()));
    let scan = scan_with(1).with_gate(gate.clone());
    let held = gate.lock().expect("the gate");

    let first = {
        let scan = scan.clone();
        tokio::spawn(async move {
            let body = text(16_385);
            scan.check(Deadline::none(), fields_of(&body)).await
        })
    };
    let started = Instant::now();
    while scan.available_permits() != 0 {
        assert!(started.elapsed() < GUARD, "the scan never took its permit");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let second = guarded(scan.check(Deadline::none(), fields_of(&text(16_385))))
        .await
        .expect_err("the only permit is held by the first scan");
    assert_eq!(second.code(), Code::ResourceExhausted, "{second:?}");
    assert_eq!(scan.available_permits(), 0, "still held");

    drop(held);
    guarded(first)
        .await
        .expect("the first scan joins")
        .expect("the first scan finishes clean");
    assert_eq!(scan.available_permits(), 1, "the permit came back");
}
