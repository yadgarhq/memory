//! The logic tier's own checks, in isolation. The handlers that run them are
//! tested over the wire in `tests/service.rs` and `tests/writes.rs`.

use super::tags::{distinct, unavailable};
use super::*;

fn key(k: &str) -> Idempotency {
    Idempotency { key: k.to_string() }
}

#[test]
fn a_key_of_255_characters_passes_and_256_is_refused() {
    let k255 = "k".repeat(255);
    let k256 = "k".repeat(256);
    assert_eq!(write_key(Some(&key(&k255))).unwrap(), k255);
    let refused = write_key(Some(&key(&k256))).unwrap_err();
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
}

/// The bound is in CHARACTERS: 255 two-byte characters pass.
#[test]
fn the_key_bound_counts_characters_not_bytes() {
    let k = "é".repeat(255);
    assert!(write_key(Some(&key(&k))).is_ok());
}

#[test]
fn an_empty_or_absent_key_is_refused() {
    assert_eq!(
        write_key(Some(&key(""))).unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert_eq!(
        write_key(None).unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
}

#[test]
fn an_anchor_reason_of_1024_bytes_passes_and_1025_is_refused() {
    assert!(check_anchor_reason(Some(&"r".repeat(1024))).is_ok());
    assert!(check_anchor_reason(None).is_ok());
    assert_eq!(
        check_anchor_reason(Some(&"r".repeat(1025)))
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
}

#[test]
fn heat_and_stability_are_refused_in_a_mask_and_other_paths_pass() {
    for path in ["heat", "stability"] {
        let paths = vec!["content".to_string(), path.to_string()];
        assert_eq!(
            check_mask(&paths).unwrap_err().code(),
            tonic::Code::InvalidArgument
        );
    }
    // Other unknown paths are memory-db's to refuse.
    assert!(check_mask(&["tags".to_string(), "bogus".to_string()]).is_ok());
}

#[test]
fn a_negative_page_size_is_refused_and_zero_passes() {
    assert_eq!(
        check_page_size(-1).unwrap_err().code(),
        tonic::Code::InvalidArgument
    );
    assert!(check_page_size(0).is_ok());
}

#[test]
fn distinct_keeps_first_occurrence_order() {
    let ids: Vec<String> = ["b", "a", "b", "c", "a"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(distinct(&ids), ["b", "a", "c"]);
}

/// The warning names the code as gRPC spells it, not tonic's description.
#[test]
fn the_warning_names_the_grpc_code() {
    assert_eq!(
        unavailable(&Status::unavailable("down")),
        "TAG_NAMES_UNAVAILABLE: UNAVAILABLE"
    );
    assert_eq!(
        unavailable(&Status::deadline_exceeded("slow")),
        "TAG_NAMES_UNAVAILABLE: DEADLINE_EXCEEDED"
    );
}

/// A ceiling cut answers DEADLINE_EXCEEDED naming the chart key (as task
/// v0.8.42); a caller cut keeps dial's DEADLINE_EXCEEDED. The two come back
/// apart, for the retrieval provider (ADR-1919 (2)); a zero bound (dial's
/// refusal below the margin) is the caller's cut.
#[test]
fn whose_bound_cut_the_call_decides_its_code() {
    let ceiling = Duration::from_secs(15);
    let by_ceiling = Hop::Tag.cut(Status::deadline_exceeded("cut"), "R", ceiling, ceiling);
    assert!(
        matches!(by_ceiling, Failed::CeilingCut(_)),
        "{by_ceiling:?}"
    );
    let by_ceiling = by_ceiling.into_status();
    assert_eq!(by_ceiling.code(), tonic::Code::DeadlineExceeded);
    assert!(by_ceiling.message().contains("tag.requestTimeoutSeconds"));
    let by_caller = Hop::MemoryDb.cut(
        Status::deadline_exceeded("cut"),
        "R",
        Duration::from_secs(2),
        ceiling,
    );
    assert!(matches!(by_caller, Failed::CallerCut(_)), "{by_caller:?}");
    let by_caller = by_caller.into_status();
    assert_eq!(by_caller.code(), tonic::Code::DeadlineExceeded);
    assert_eq!(
        by_caller.message(),
        "cut",
        "a caller cut keeps dial's status"
    );
    let refused = Hop::MemoryDb.cut(
        Status::deadline_exceeded("no time"),
        "R",
        Duration::ZERO,
        ceiling,
    );
    assert!(matches!(refused, Failed::CallerCut(_)), "{refused:?}");
}
