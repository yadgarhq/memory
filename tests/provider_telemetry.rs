//! The partial answer's visibility (yaadgaar 1163, N3): the WARN event, the
//! `yadgar_memory_search_partial_total` counter, and an unchanged `OK` outcome
//! on the call record (ADR-0558).
//!
//! **ITS OWN TEST BINARY.** The test installs a thread-local tracing
//! subscriber, and tracing's callsite-interest cache is process-global: with
//! other tests running in parallel in one process, the WARN callsite can be
//! cached as disabled before this subscriber is set, and the test fails
//! sometimes. Alone in its process, it cannot.

mod support;

use std::sync::{Arc, Mutex};

use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use metrics_util::MetricKind;
use support::fake_db::{rig, Rig};
use tonic::{Code, Request};
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::recall::v1 as recall;
use yadgar_memory::pb::yadgar::recall::v1::retrieval_provider_service_server::RetrievalProviderService;

fn borrow() -> recall::SearchRequest {
    recall::SearchRequest {
        scope: Some(common::Scope {
            user_id: "yadgar:user:0193-the-caller".into(),
            project_id: "yadgar:project:0193-the-project".into(),
            request_id: "req-12".into(),
            ..Default::default()
        }),
        query_text: "borrow".into(),
        limit: 10,
        ..Default::default()
    }
}

#[derive(Default)]
struct Records(Mutex<Vec<String>>);

impl yadgar_telemetry::record::Sink for Records {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(line.to_string());
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Logs;
    fn make_writer(&'a self) -> Logs {
        self.clone()
    }
}

/// A partial answer logs at WARN and counts once on
/// `yadgar_memory_search_partial_total`. Its call record stays `OK`, as a full
/// answer's does, so the ScaledObject's `outcome="OK"` still counts it. The
/// sink, the subscriber and the recorder are thread-local, so the runtime is
/// current-thread.
#[test]
fn a_partial_answer_warns_counts_and_stays_ok() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let records = Arc::new(Records::default());
    let _sink = yadgar_telemetry::record::set_sink(records.clone());
    let logs = Logs::default();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(logs.clone())
            .with_max_level(tracing::Level::TRACE)
            .finish(),
    );

    metrics::with_local_recorder(&recorder, || {
        runtime.block_on(async {
            let Rig { memory, db, .. } = rig().await;
            db.fail("SearchMemories", Code::DeadlineExceeded, "too slow");
            let partial = memory
                .search(Request::new(borrow()))
                .await
                .expect("partial");
            assert!(partial.into_inner().partial);
            db.clear_faults();
            let full = memory.search(Request::new(borrow())).await.expect("full");
            assert!(!full.into_inner().partial);
        })
    });

    let outcomes: Vec<String> = records
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("JSON"))
        .filter(|r| r["tool"] == "Search")
        .map(|r| r["outcome"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(outcomes, ["OK", "OK"]);

    let log = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let line = log
        .lines()
        .find(|l| l.contains("answering partial"))
        .unwrap_or_else(|| panic!("no partial log line in {log}"));
    assert!(line.contains("WARN"), "{line}");

    let partials: Vec<_> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(k, ..)| {
            k.kind() == MetricKind::Counter
                && k.key().name() == "yadgar_memory_search_partial_total"
        })
        .collect();
    assert_eq!(partials.len(), 1, "{partials:?}");
    assert_eq!(partials[0].0.key().labels().count(), 0, "no labels");
    assert_eq!(partials[0].3, DebugValue::Counter(1));
}
