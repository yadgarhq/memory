//! `secretScan.deadlineMs`: required, a whole number of milliseconds, 1 up to
//! dial's longest request ceiling (ADR-0569).

use std::time::Duration;

use super::{deadline_from_lookup, max_deadline, DEADLINE_CHART_KEY, DEADLINE_VARIABLE};

fn with(value: Option<&str>) -> Result<Duration, String> {
    let value = value.map(str::to_string);
    deadline_from_lookup(move |key| {
        assert_eq!(key, DEADLINE_VARIABLE);
        value.clone()
    })
}

#[test]
fn the_chart_default_and_both_bounds_are_accepted() {
    assert_eq!(with(Some("1000")), Ok(Duration::from_millis(1000)));
    assert_eq!(with(Some("1")), Ok(Duration::from_millis(1)));
    let max = max_deadline().as_millis().to_string();
    assert_eq!(with(Some(&max)), Ok(max_deadline()));
    assert_eq!(
        max_deadline(),
        Duration::from_secs(59),
        "the pinned dial's ceiling moved"
    );
}

#[test]
fn every_bad_value_refuses_naming_the_variable_and_the_chart_key() {
    let over = (max_deadline().as_millis() + 1).to_string();
    for value in [
        None,
        Some(""),
        Some("0"),
        Some("1s"),
        Some("-5"),
        Some(over.as_str()),
    ] {
        let refused = with(value).expect_err("refused");
        assert!(refused.contains(DEADLINE_VARIABLE), "{value:?}: {refused}");
        assert!(refused.contains(DEADLINE_CHART_KEY), "{value:?}: {refused}");
    }
    assert!(with(None).expect_err("unset").contains("NOT SET"));
    assert!(with(Some("")).expect_err("empty").contains("EMPTY"));
}

/// A `tracing` writer into a shared buffer, to read what a log line holds.
#[derive(Clone, Default)]
struct Sink(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("sink").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Sink {
    type Writer = Sink;
    fn make_writer(&'a self) -> Sink {
        self.clone()
    }
}

/// A scan task that panics logs THAT it panicked, never what the panic said:
/// tokio's Display for a JoinError repeats the payload, and a payload can hold
/// input text.
#[tokio::test]
async fn a_panicking_scan_task_logs_no_payload() {
    const PAYLOAD: &str = "ghp_THE_INPUT_TEXT_IN_A_PANIC";
    let sink = Sink::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(sink.clone())
        .with_ansi(false)
        .finish();
    let joined = tokio::task::spawn_blocking(|| -> () { panic!("{PAYLOAD}") })
        .await
        .expect_err("the task panicked");
    assert!(
        joined.to_string().contains(PAYLOAD),
        "premise: tokio's Display repeats the payload"
    );
    let status = tracing::subscriber::with_default(subscriber, || super::task_failed(&joined));
    let logged = String::from_utf8(sink.0.lock().expect("sink").clone()).expect("utf8");
    assert!(!logged.contains(PAYLOAD), "{logged}");
    assert!(logged.contains("is_panic=true"), "{logged}");
    assert!(!status.message().contains(PAYLOAD), "{status:?}");
    assert_eq!(status.code(), tonic::Code::Internal);
}
