use super::*;

fn row(id: &str, content: &str) -> EmbeddingWork {
    EmbeddingWork {
        id: id.into(),
        version: 1,
        content: content.into(),
    }
}

fn scope() -> Scope {
    Scope {
        request_id: "embedding-test".into(),
        ..Default::default()
    }
}

#[test]
fn a_cut_ends_on_a_character_boundary() {
    // "é" is two bytes: a cut at 3 bytes of "aéé" keeps "aé", never half a char.
    assert_eq!(cut("aéé", 3), "aé");
    assert_eq!(cut("aéé", 4), "aé");
    assert_eq!(cut("aéé", 5), "aéé");
    assert_eq!(cut("abc", 10), "abc");
}

#[test]
fn sixty_five_small_rows_make_two_calls_of_sixty_four_and_one() {
    let work: Vec<_> = (0..65).map(|i| row(&i.to_string(), "t")).collect();
    let out = batches(work, &scope());
    let sizes: Vec<usize> = out.iter().map(|b| b.request.texts.len()).collect();
    assert_eq!(sizes, [64, 1]);
    assert!(out.iter().all(|b| b.rows.len() == b.request.texts.len()));
    assert!(out
        .iter()
        .all(|b| b.request.kind == EmbedKind::Document as i32));
}

#[test]
fn two_texts_that_together_pass_the_byte_cap_go_in_two_calls() {
    let half = "y".repeat(MAX_BATCH_BYTES / 2 + 1);
    let out = batches(vec![row("a", &half), row("b", &half)], &scope());
    assert_eq!(out.len(), 2);
    assert!(out
        .iter()
        .all(|b| b.request.encoded_len() <= MAX_BATCH_BYTES));
}

#[test]
fn a_text_over_the_cap_alone_is_cut_to_fit_and_still_sent() {
    let big = "z".repeat(MAX_BATCH_BYTES + 10);
    let out = batches(vec![row("a", &big)], &scope());
    assert_eq!(out.len(), 1);
    let request = &out[0].request;
    assert!(request.encoded_len() <= MAX_BATCH_BYTES);
    assert!(big.starts_with(request.texts[0].as_str()));
    // The longest prefix that fits: the call is exactly at the cap.
    assert_eq!(request.encoded_len(), MAX_BATCH_BYTES);
}
