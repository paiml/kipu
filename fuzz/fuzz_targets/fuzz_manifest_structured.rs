// SPDX-License-Identifier: Apache-2.0
//! Manifests built from structured random input, so the fuzzer gets past the JSON syntax and
//! spends its time on the rules: paths, sorting, numbers, timestamps and provenance.

#![no_main]

use kipu_core::manifest::{Entry, Manifest, Mode};
use kipu_core::{Algorithm, CoreError, Digest, EntityId};
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

const AUTHOR: &str = "acct_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11";
const MAX_ENTRIES: usize = 8;
const MAX_DEPTH: u8 = 3;
/// The key that the reader takes for a marker when it is the first one of an object.
const RAW_MARKER: &str = "$serde_json::private::RawValue";

/// Whether an object of `value` starts with the marker: such a manifest cannot be read back. It is
/// the only refusal expected here, since `MAX_DEPTH` stays far below the reader's limit.
fn starts_with_marker(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(starts_with_marker),
        Value::Object(map) => {
            map.keys().min().is_some_and(|key| key == RAW_MARKER)
                || map.values().any(starts_with_marker)
        }
        _ => false,
    }
}

fn digest(u: &mut Unstructured<'_>, algorithm: Algorithm) -> Result<Digest> {
    Ok(Digest::new(algorithm, u.arbitrary()?))
}

fn entry(u: &mut Unstructured<'_>) -> Result<Entry> {
    Ok(Entry {
        path: u.arbitrary()?,
        blake3: digest(u, Algorithm::Blake3)?,
        sha256: digest(u, Algorithm::Sha256)?,
        size: u.arbitrary()?,
        mode: if u.arbitrary()? {
            Mode::Exec
        } else {
            Mode::File
        },
    })
}

fn json(u: &mut Unstructured<'_>, depth: u8) -> Result<Value> {
    let choice = if depth == 0 {
        u.int_in_range(0..=4)?
    } else {
        u.int_in_range(0..=6)?
    };
    Ok(match choice {
        0 => Value::Null,
        1 => Value::Bool(u.arbitrary()?),
        2 => Value::from(u.arbitrary::<i64>()?),
        3 => Value::from(u.arbitrary::<u64>()?),
        4 => Value::String(u.arbitrary()?),
        5 => Value::Array(
            (0..u.int_in_range(0..=3)?)
                .map(|_| json(u, depth - 1))
                .collect::<Result<_>>()?,
        ),
        _ => {
            let mut map = Map::new();
            for _ in 0..u.int_in_range(0..=3)? {
                map.insert(u.arbitrary()?, json(u, depth - 1)?);
            }
            Value::Object(map)
        }
    })
}

fn manifest(u: &mut Unstructured<'_>) -> Result<Manifest> {
    let count = u.int_in_range(0..=MAX_ENTRIES)?;
    let created_at = if u.arbitrary()? {
        "2026-12-15T10:11:00Z".to_owned()
    } else {
        u.arbitrary()?
    };
    Ok(Manifest {
        format: if u.ratio(9, 10)? { 1 } else { u.arbitrary()? },
        author: AUTHOR.parse::<EntityId>().expect("fixed id parses"),
        created_at,
        entries: (0..count).map(|_| entry(u)).collect::<Result<_>>()?,
        message: u.arbitrary()?,
        parents: (0..u.int_in_range(0..=2)?)
            .map(|_| digest(u, Algorithm::Blake3))
            .collect::<Result<_>>()?,
        provenance: if u.arbitrary()? {
            Some(json(u, MAX_DEPTH)?)
        } else {
            None
        },
    })
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let Ok(manifest) = manifest(&mut u) else {
        return;
    };
    let written = manifest.to_canonical_bytes();
    // A refusal by the field rules is fine. A writer whose bytes the reader refuses is not.
    if let Err(err @ CoreError::ManifestNotReadBack(_)) = &written {
        assert!(
            manifest.provenance.as_ref().is_some_and(starts_with_marker),
            "own output is refused: {err}\nmanifest: {manifest:?}"
        );
    }
    if let Ok(bytes) = written {
        let decoded = Manifest::from_canonical_bytes(&bytes).unwrap_or_else(|err| {
            panic!(
                "own output is refused: {err}\nmanifest: {manifest:?}\nbytes: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        assert_eq!(decoded.to_canonical_bytes().expect("re-encodes"), bytes);
        assert_eq!(
            decoded.revision_id().expect("id"),
            manifest.revision_id().expect("id")
        );
    }
});
