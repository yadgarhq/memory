//! The seal (queue QU7; ADR-1703 QQ13; plans/the-queue-module.md, "The
//! seal"; QO3 (a) and QO6 taken under ADR-1804).
//!
//! The MAC is RECOMPUTED HERE with this file's own encoder, never with the
//! crate's: a test that called `canonical_scope` would agree with any change
//! to it. Keys are minted per run; none is in the repository.

mod support;

use hmac::{KeyInit, Mac};
use sha2::Sha256;
use support::fake_queue::{minted_key, producer, Producer};
use tonic::Request;
use yadgar_memory::pb::yadgar::common::v1 as common;
use yadgar_memory::pb::yadgar::memoryapi::v1 as api;
use yadgar_memory::service::seal::{SealKeys, KEY_DIR_VARIABLE};
use yadgar_memory::service::GATEWAY_CALLER;

fn lp(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The canonical Scope, as the plan states it: every field in field-number
/// order; strings and lists length- or count-prefixed; enums 4 bytes.
fn canonical(s: &common::Scope) -> Vec<u8> {
    let mut out = Vec::new();
    lp(&mut out, s.user_id.as_bytes());
    lp(&mut out, s.project_id.as_bytes());
    out.extend_from_slice(&(s.team_ids.len() as u32).to_be_bytes());
    for t in &s.team_ids {
        lp(&mut out, t.as_bytes());
    }
    lp(&mut out, s.instance_id.as_bytes());
    lp(&mut out, s.request_id.as_bytes());
    match &s.owner_reads_own_record {
        None => out.push(0),
        Some(o) => {
            out.push(1);
            out.extend_from_slice(&o.org_value.to_be_bytes());
            out.push(u8::from(o.org_locked));
            let mut m: Vec<_> = o.team_override.iter().collect();
            m.sort();
            out.extend_from_slice(&(m.len() as u32).to_be_bytes());
            for (k, v) in m {
                lp(&mut out, k.as_bytes());
                out.extend_from_slice(&v.to_be_bytes());
            }
        }
    }
    out.extend_from_slice(&(s.project_ids.len() as u32).to_be_bytes());
    for p in &s.project_ids {
        lp(&mut out, p.as_bytes());
    }
    out.extend_from_slice(&s.project_class.to_be_bytes());
    out
}

fn expected_seal(id: u8, key: &[u8], scope: &common::Scope, k: &str, payload: &[u8]) -> Vec<u8> {
    let mut input = Vec::new();
    lp(&mut input, &canonical(scope));
    lp(&mut input, k.as_bytes());
    lp(&mut input, payload);
    let mut mac = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    mac.update(&input);
    let mut seal = vec![id];
    seal.extend_from_slice(&mac.finalize().into_bytes());
    seal
}

fn full_scope() -> common::Scope {
    common::Scope {
        user_id: "yadgar:user:u1".into(),
        project_id: "yadgar:project:p1".into(),
        team_ids: vec!["yadgar:team:b".into(), "yadgar:team:a".into()],
        instance_id: "inst".into(),
        request_id: "req".into(),
        owner_reads_own_record: Some(common::InheritedSetting {
            org_value: common::SettingValue::On as i32,
            org_locked: true,
            team_override: [(
                "yadgar:team:a".to_string(),
                common::SettingValue::Off as i32,
            )]
            .into_iter()
            .collect(),
        }),
        project_ids: vec!["yadgar:project:p1".into()],
        project_class: common::ScopeProjectClass::Org as i32,
    }
}

/// QU7: the seal SubmitMemory makes equals HMAC-SHA256 under the test key
/// over the length-prefixed canonical Scope, key and payload, behind the
/// key id (QO3 (a)).
#[tokio::test]
async fn the_submit_seal_is_the_hmac_the_plan_states() {
    let Producer {
        memory, queue, key, ..
    } = producer().await;
    let req = api::SubmitMemoryRequest {
        idempotency: Some(common::Idempotency { key: "k1".into() }),
        scope: Some(full_scope()),
        content: "the body".into(),
        ..Default::default()
    };
    memory
        .submit_memory_as(Some(GATEWAY_CALLER), Request::new(req))
        .await
        .expect("queued");
    let job = &queue.enqueued()[0];
    assert_eq!(
        job.seal,
        expected_seal(key.0, &key.1, &full_scope(), "k1", &job.payload)
    );
}

/// One change to a Scope.
type Edit = Box<dyn Fn(&mut common::Scope)>;

/// Every Scope field is covered: changing any one breaks the verify.
/// `project_class` matters most: memory-db reads it for the default
/// visibility.
#[test]
fn every_scope_field_is_covered() {
    let keys = SealKeys::from_parts((1, minted_key()), None).unwrap();
    let seal = keys.seal(&full_scope(), "k1", b"payload");
    assert!(keys.verify(&seal, &full_scope(), "k1", b"payload"));
    let edits: Vec<(&str, Edit)> = vec![
        ("user_id", Box::new(|s| s.user_id.push('x'))),
        ("project_id", Box::new(|s| s.project_id.push('x'))),
        ("team_ids order", Box::new(|s| s.team_ids.reverse())),
        ("instance_id", Box::new(|s| s.instance_id.push('x'))),
        ("request_id", Box::new(|s| s.request_id.push('x'))),
        (
            "owner_reads_own_record",
            Box::new(|s| s.owner_reads_own_record = None),
        ),
        ("project_ids", Box::new(|s| s.project_ids.clear())),
        ("project_class", Box::new(|s| s.project_class = 0)),
    ];
    for (what, edit) in edits {
        let mut scope = full_scope();
        edit(&mut scope);
        assert!(!keys.verify(&seal, &scope, "k1", b"payload"), "{what}");
    }
}

/// QO3 (a): after a rotation, a job sealed under the previous key still
/// verifies, new jobs are sealed under the current one, and a key id that is
/// neither is refused.
#[test]
fn a_rotation_keeps_jobs_sealed_under_the_previous_key() {
    let old = minted_key();
    let before = SealKeys::from_parts((1, old.clone()), None).unwrap();
    let sealed_before = before.seal(&full_scope(), "k1", b"p");
    let after = SealKeys::from_parts((2, minted_key()), Some((1, old))).unwrap();
    assert!(after.verify(&sealed_before, &full_scope(), "k1", b"p"));
    let sealed_after = after.seal(&full_scope(), "k1", b"p");
    assert_eq!(sealed_after[0], 2);
    assert!(!before.verify(&sealed_after, &full_scope(), "k1", b"p"));
    let mut three = sealed_after.clone();
    three[0] = 3;
    assert!(!after.verify(&three, &full_scope(), "k1", b"p"));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The mounted Secret: `current` and an optional `previous`, each
/// `<id>:<hex>`. Replaced, a fresh read seals under the new current key (the
/// boot after the ADR-0523 watch ends the process).
#[test]
fn the_key_files_are_read_and_a_replaced_secret_seals_under_the_new_key() {
    let dir = std::env::temp_dir().join(format!("memory-seal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let k1 = minted_key();
    std::fs::write(dir.join("current"), format!("1:{}\n", hex(&k1))).unwrap();
    let first = SealKeys::read_dir(&dir).expect("one key");
    assert_eq!(first.current_id(), 1);
    assert_eq!(first.files(), [dir.join("current")]);

    let k2 = minted_key();
    std::fs::write(dir.join("current"), format!("2:{}", hex(&k2))).unwrap();
    std::fs::write(dir.join("previous"), format!("1:{}", hex(&k1))).unwrap();
    let second = SealKeys::read_dir(&dir).expect("two keys");
    assert_eq!(second.current_id(), 2);
    assert_eq!(second.files().len(), 2);
    let seal = second.seal(&full_scope(), "k", b"p");
    assert_eq!(seal, expected_seal(2, &k2, &full_scope(), "k", b"p"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key file that is malformed refuses, naming the file and the chart key,
/// never repeating the file's contents.
#[test]
fn a_malformed_key_file_is_refused_by_name() {
    let dir = std::env::temp_dir().join(format!("memory-seal-bad-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases = [
        ("nocolon".to_string(), "has no `:`"),
        (format!("0:{}", "ab".repeat(32)), "key id 0"),
        (format!("1:{}", "ab".repeat(31)), "31 bytes"),
        (format!("1:{}", "zz".repeat(32)), "hexadecimal"),
        (format!("300:{}", "ab".repeat(32)), "key id"),
    ];
    for (body, why) in cases {
        std::fs::write(dir.join("current"), &body).unwrap();
        let refused = SealKeys::read_dir(&dir).expect_err(why);
        assert!(refused.contains(why), "{why}: {refused}");
        assert!(
            !refused.contains(&"ab".repeat(8)),
            "the key is not repeated: {refused}"
        );
    }
    let missing = SealKeys::read_dir(&dir.join("absent")).expect_err("no file");
    assert!(missing.contains("sealKey.secretName"), "{missing}");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(KEY_DIR_VARIABLE, "MEMORY_SEAL_KEY_DIR");
}
