//! **THE SEAL ON A QUEUED JOB** (queue QU7; ADR-1703 QQ13;
//! plans/the-queue-module.md, "The seal").
//!
//! At submit `memory` computes a MAC over the job's `Scope`, its idempotency
//! key and its payload, with a key only `memory` holds. At apply it verifies
//! the MAC and refuses a job that fails. `write`, `queue` and `queue-db`
//! store and pass the seal and never read it, so none of them, nor a holder of
//! `queue-db`'s credentials, can create a memory as another user: a forged or
//! altered job fails the verify.
//!
//! **THE SEAL DOES NOT PROTECT AGAINST `write`; THE CALLER GATE DOES.**
//! `write` reaches this port (`networkPolicy.clients`), and
//! `service::routes` serves `MemoryService` and `RetrievalProviderService`
//! on the same port as `WriteSinkService`. Every verb of both refuses
//! `write`'s client leaf with `PERMISSION_DENIED` before any upstream call
//! (yaadgaar #1289, `caller::refuse`), so a compromised `write` cannot call
//! `CreateMemory`, `EditMemory`, `RemoveMemory` or `Search` directly with a
//! forged `Scope`. That gap is closed. Under `clientAuth` off, and under
//! `optional` when a caller presents no certificate, the call carries no
//! name, so the gate cannot tell `write` apart there.
//!
//! **THE LAYOUT** (QO3 (a), taken under ADR-1804): one byte of key id, then
//! the 32-byte HMAC-SHA256. 33 bytes, inside the 1-64 the proto allows. The
//! sink verifies with the key the id names, so a job sealed under the previous
//! key still applies after a rotation.
//!
//! **THE MAC INPUT** (QO6, taken under ADR-1804): three parts, each a 4-byte
//! big-endian length and then the bytes: the canonical `Scope`, the key, the
//! payload. The canonical `Scope` is THIS module's encoding, not prost's
//! bytes, so a `Scope` field that a `queue` or `write` built from an older
//! contract drops in transit cannot break the verify ([`canonical_scope`]).
//!
//! **IT COVERS EVERY `Scope` FIELD THIS BUILD KNOWS**, not only the five the
//! plan lists. memory-db reads `project_class` at create to choose the default
//! visibility (memory-db `src/write/validate.rs`, `default_visibility`), so a
//! MAC without it would let an altered job store PROJECT where the caller got
//! PRIVATE. The sink applies the decoded `Scope`, whose fields are exactly the
//! ones covered here: a field this build does not know is dropped by prost at
//! decode and never reaches memory-db.
//!
//! **THE KEY FILES.** `MEMORY_SEAL_KEY_DIR` names the directory the chart
//! mounts `sealKey.secretName` at. It holds `current` and may hold
//! `previous`. Each holds one line, `<id>:<hex>`: a key id of 1 to 255 and a
//! key of 32 to 64 bytes in hexadecimal. The two ids differ. Both files join
//! the ADR-0523 watch set (`crate::rotate::watch_set`): a replaced Secret ends
//! the process, and the next boot seals under the new current key.

use std::path::{Path, PathBuf};

use hmac::{KeyInit, Mac};
use sha2::Sha256;

use crate::pb::yadgar::common::v1::Scope;

/// The variable that names the mounted key directory.
pub const KEY_DIR_VARIABLE: &str = "MEMORY_SEAL_KEY_DIR";

/// The chart key whose Secret is mounted at [`KEY_DIR_VARIABLE`].
pub const KEY_CHART_KEY: &str = "sealKey.secretName";

/// The file that holds the key `memory` seals with.
pub const CURRENT_FILE: &str = "current";

/// The file that holds the key of the last rotation, verified only.
pub const PREVIOUS_FILE: &str = "previous";

/// The shortest key, in bytes: the HMAC-SHA256 output length.
pub const MIN_KEY_BYTES: usize = 32; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — RFC 2104 advises a key no shorter than the hash output.

/// The longest key, in bytes: one SHA-256 block.
pub const MAX_KEY_BYTES: usize = 64; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — one SHA-256 block; a longer key is hashed first and gains nothing.

/// The length of a seal: one key-id byte and the 32-byte MAC.
pub const SEAL_BYTES: usize = 33; // ADR-0569-EXCEPTION(CB): contract bound, not a knob — the seal layout (QO3 (a)).

/// The counter of seals the sink refused (ADR-1703 QQ13).
pub const SEAL_REFUSED: &str = "yadgar_memory_seal_refused_total";

/// The refusal message, after the reason token the plan names.
pub const SEAL_INVALID: &str = "SEAL_INVALID: job seal does not verify";

type HmacSha256 = hmac::Hmac<Sha256>;

/// One sealing key and the id the seal names it by.
#[derive(Clone)]
struct Key {
    id: u8,
    bytes: Vec<u8>,
}

impl std::fmt::Debug for Key {
    /// The id only: a key never reaches a log (#1247).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The keys `memory` seals and verifies with, read once at boot.
#[derive(Clone, Debug)]
pub struct SealKeys {
    current: Key,
    previous: Option<Key>,
    /// The files read, for the ADR-0523 watch set.
    files: Vec<PathBuf>,
}

impl SealKeys {
    /// Keys from stated bytes. Tests use it; `main` reads the mounted files.
    pub fn from_parts(
        current: (u8, Vec<u8>),
        previous: Option<(u8, Vec<u8>)>,
    ) -> Result<Self, String> {
        let current = check("current", current.0, current.1)?;
        let previous = previous
            .map(|(id, bytes)| check("previous", id, bytes))
            .transpose()?;
        if previous.as_ref().is_some_and(|p| p.id == current.id) {
            return Err(format!(
                "the previous sealing key has the same key id ({}) as the current one; \
                 a rotation gives the new key a new id",
                current.id
            ));
        }
        Ok(Self {
            current,
            previous,
            files: Vec::new(),
        })
    }

    /// Read `current` and, if present, `previous` from `dir`.
    pub fn read_dir(dir: &Path) -> Result<Self, String> {
        let current_path = dir.join(CURRENT_FILE);
        let current = read_key_file(&current_path)?;
        let previous_path = dir.join(PREVIOUS_FILE);
        let previous = if previous_path.exists() {
            Some(read_key_file(&previous_path)?)
        } else {
            None
        };
        let mut keys = Self::from_parts(current, previous)
            .map_err(|e| format!("{KEY_DIR_VARIABLE}={}: {e}", dir.display()))?;
        keys.files.push(current_path);
        if keys.previous.is_some() {
            keys.files.push(previous_path);
        }
        Ok(keys)
    }

    /// The files [`SealKeys::read_dir`] read.
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// The id of the key `memory` seals with now.
    pub fn current_id(&self) -> u8 {
        self.current.id
    }

    /// Seal a job: the current key's id, then the MAC.
    pub fn seal(&self, scope: &Scope, key: &str, payload: &[u8]) -> Vec<u8> {
        let mut seal = Vec::with_capacity(SEAL_BYTES);
        seal.push(self.current.id);
        seal.extend_from_slice(
            &mac(&self.current.bytes, scope, key, payload)
                .finalize()
                .into_bytes(),
        );
        seal
    }

    /// Whether `seal` verifies over the job: the key its first byte names is
    /// one of the two loaded, and the MAC matches in constant time.
    pub fn verify(&self, seal: &[u8], scope: &Scope, key: &str, payload: &[u8]) -> bool {
        let Some((&id, tag)) = seal.split_first() else {
            return false;
        };
        let Some(chosen) = std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|k| k.id == id)
        else {
            return false;
        };
        mac(&chosen.bytes, scope, key, payload)
            .verify_slice(tag)
            .is_ok()
    }
}

/// The MAC over the three length-prefixed parts, ready to finish or verify.
fn mac(secret: &[u8], scope: &Scope, key: &str, payload: &[u8]) -> HmacSha256 {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(secret).expect("HMAC takes a key of any length");
    for part in [&canonical_scope(scope)[..], key.as_bytes(), payload] {
        mac.update(&len32(part.len()));
        mac.update(part);
    }
    mac
}

/// A length as the 4 big-endian bytes the seal's framing uses. A part longer
/// than `u32::MAX` cannot reach here: the request limit is 4 MiB.
fn len32(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes()
}

/// The `Scope` as the MAC reads it (QO6): every field in field-number order.
/// A string is its length and bytes; a list is its count and then each item;
/// an enum or setting value is 4 big-endian bytes; a message is a presence
/// byte and then its fields, a map sorted by key.
pub fn canonical_scope(scope: &Scope) -> Vec<u8> {
    let mut out = Vec::new();
    let string = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&len32(s.len()));
        out.extend_from_slice(s.as_bytes());
    };
    let list = |out: &mut Vec<u8>, items: &[String]| {
        out.extend_from_slice(&len32(items.len()));
        for item in items {
            string(out, item);
        }
    };
    string(&mut out, &scope.user_id);
    string(&mut out, &scope.project_id);
    list(&mut out, &scope.team_ids);
    string(&mut out, &scope.instance_id);
    string(&mut out, &scope.request_id);
    match &scope.owner_reads_own_record {
        None => out.push(0),
        Some(setting) => {
            out.push(1);
            out.extend_from_slice(&setting.org_value.to_be_bytes());
            out.push(u8::from(setting.org_locked));
            let mut overrides: Vec<_> = setting.team_override.iter().collect();
            overrides.sort();
            out.extend_from_slice(&len32(overrides.len()));
            for (team, value) in overrides {
                string(&mut out, team);
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
    }
    list(&mut out, &scope.project_ids);
    out.extend_from_slice(&scope.project_class.to_be_bytes());
    out
}

/// A key, checked: id 1-255 and 32-64 bytes.
fn check(which: &str, id: u8, bytes: Vec<u8>) -> Result<Key, String> {
    if id == 0 {
        return Err(format!(
            "the {which} sealing key has key id 0; ids are 1 to 255, so an all-zero seal \
             names no key"
        ));
    }
    if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&bytes.len()) {
        return Err(format!(
            "the {which} sealing key is {} bytes; a key is {MIN_KEY_BYTES} to {MAX_KEY_BYTES} \
             bytes",
            bytes.len()
        ));
    }
    Ok(Key { id, bytes })
}

/// One key file: `<id>:<hex>`, surrounding whitespace ignored. The message
/// names the file and never repeats its contents.
fn read_key_file(path: &Path) -> Result<(u8, Vec<u8>), String> {
    let refuse = |why: &str| {
        format!(
            "the sealing key file {} {why}. It is `<id>:<hex>`: a key id of 1 to 255 and a key \
             of {MIN_KEY_BYTES} to {MAX_KEY_BYTES} bytes in hexadecimal. The chart mounts it \
             from `{KEY_CHART_KEY}`.",
            path.display()
        )
    };
    // ADR-0523-WATCHED: SealKeys (its `Material` impl in src/rotate.rs).
    let read = std::fs::read_to_string(path);
    let text = read.map_err(|e| refuse(&format!("cannot be read ({e})")))?;
    let (id, hex) = text
        .trim()
        .split_once(':')
        .ok_or_else(|| refuse("has no `:` between the key id and the key"))?;
    let id: u8 = id
        .parse()
        .map_err(|_| refuse("does not start with a key id of 0 to 255"))?;
    let bytes = decode_hex(hex).ok_or_else(|| refuse("does not hold a hexadecimal key"))?;
    Ok((id, bytes))
}

/// Hexadecimal to bytes, either case; `None` for an odd length or another
/// character.
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_decodes_either_case_and_refuses_odd_or_foreign_text() {
        assert_eq!(decode_hex("00ffAb"), Some(vec![0, 255, 0xab]));
        assert_eq!(decode_hex("abc"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    #[test]
    fn a_key_debug_prints_no_key_bytes() {
        let keys = SealKeys::from_parts((7, vec![0x5a; 32]), None).unwrap();
        let printed = format!("{keys:?}");
        assert!(!printed.contains("90"), "{printed}");
    }
}
