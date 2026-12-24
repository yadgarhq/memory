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
