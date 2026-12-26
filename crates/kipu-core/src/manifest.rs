// SPDX-License-Identifier: Apache-2.0
//! Manifests: the canonical JSON form that a revision id is computed over.
//!
//! The canonical writer is a small serializer over `serde_json::Value`. It sorts object keys
//! itself, so the bytes never depend on the map type `serde_json` was built with.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::digest::{Algorithm, Digest};
use crate::error::{CoreError, Result};
use crate::id::{EntityId, IdKind};
use crate::path::validate_path;

/// The only manifest format this build reads and writes.
const FORMAT: u32 = 1;
/// Integers must stay below 2^53 so that every JSON reader represents them exactly.
const MAX_INTEGER: u64 = (1 << 53) - 1;
/// Upper bound on the canonical size of `provenance`, in bytes.
const MAX_PROVENANCE_BYTES: usize = 64 * 1024;
/// The start of the object keys that `serde_json` keeps for itself. It reads some of them as markers,
/// depending on their place and on the features of the build.
const RESERVED_KEY_PREFIX: &str = "$serde_json::private::";
/// The only detached-signature algorithm.
const ALG_ED25519: &str = "ed25519";
/// Radix for the lower-case hex digits of `\u00XX` escapes, as RFC 8785 requires.
const HEX_RADIX: u32 = 16;

/// How a file is materialized on checkout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// A regular file.
    File,
    /// A regular file with the executable bit set.
    Exec,
}

/// One file in a revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Repository path, checked by `validate_path`.
    pub path: String,
    /// BLAKE3 of the file bytes, written as bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// SHA-256 of the file bytes, written as bare hex.
    #[serde(with = "bare_sha256")]
    pub sha256: Digest,
    /// File size in bytes.
    pub size: u64,
    /// File mode.
    pub mode: Mode,
}

/// A revision: an immutable tree of entries with its history and provenance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Manifest format, always 1.
    pub format: u32,
    /// Account that created the revision.
    #[serde(with = "account_id")]
    pub author: EntityId,
    /// RFC 3339 UTC timestamp with whole seconds and a trailing `Z`.
    pub created_at: String,
    /// Files in the revision. Canonical bytes sort them by path.
    pub entries: Vec<Entry>,
    /// Commit message.
    pub message: String,
    /// Parent revisions, first parent first.
    pub parents: Vec<Digest>,
    /// Free-form JSON metadata, at most 64 KiB in canonical form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Value>,
}

/// A detached signature over a revision id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "SignatureWire", into = "SignatureWire")]
pub struct Signature {
    /// Id of the signing key (`key_`).
    pub key_id: EntityId,
    /// Signature algorithm, always `ed25519`.
    pub alg: String,
    /// Base64 encoding of the signature bytes.
    pub sig: String,
}

/// Wire shape of [`Signature`], checked on the way in.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignatureWire {
    #[serde(with = "key_id")]
    key_id: EntityId,
    alg: String,
    sig: String,
}

impl TryFrom<SignatureWire> for Signature {
    type Error = CoreError;

    fn try_from(wire: SignatureWire) -> Result<Self> {
        if wire.alg == ALG_ED25519 {
            Ok(Self {
                key_id: wire.key_id,
                alg: wire.alg,
                sig: wire.sig,
            })
        } else {
            Err(refuse(format!("unsupported signature alg {:?}", wire.alg)))
        }
    }
}

impl From<Signature> for SignatureWire {
    fn from(sig: Signature) -> Self {
        Self {
            key_id: sig.key_id,
            alg: sig.alg,
            sig: sig.sig,
        }
    }
}

impl Manifest {
    /// Canonical bytes: sorted keys, no whitespace, entries sorted by path.
    /// Bytes that the reader would not take back are refused, such as provenance nested too deep.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>> {
        let bytes = self.encode()?;
        Self::from_canonical_bytes(&bytes)
            .map_err(|err| CoreError::ManifestNotReadBack(err.to_string()))?;
        Ok(bytes)
    }

    /// The canonical writer alone, which the reader compares its input with.
    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut sorted = self.clone();
        sorted.entries.sort_by(|a, b| a.path.cmp(&b.path));
        let value = serde_json::to_value(&sorted).map_err(|err| refuse(err.to_string()))?;
        let mut out = String::new();
        write_value(&value, &mut out)?;
        Ok(out.into_bytes())
    }

    /// Revision id: the BLAKE3 digest of the canonical bytes.
    pub fn revision_id(&self) -> Result<Digest> {
        Ok(Digest::blake3_of(&self.to_canonical_bytes()?))
    }

    /// Parse canonical bytes, refusing anything that would not re-encode to the same bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let value: Value = serde_json::from_slice(bytes).map_err(|err| refuse(err.to_string()))?;
        let manifest = Self::decode(value)?;
        check_sorted(&manifest.entries)?;
        if manifest.encode()? != bytes {
            return Err(refuse(
                "bytes differ from the canonical encoding (whitespace, key order or escaping)",
            ));
        }
        Ok(manifest)
    }

    /// Accept valid manifest JSON in any spelling and return the canonical manifest.
    /// New manifests come in here, so reserved provenance keys are refused here and not by the
    /// reader: a stored manifest that has one still loads.
    pub fn from_value(value: Value) -> Result<Self> {
        // The whole value, because the derived reader also takes a manifest spelled as an array.
        if holds_reserved_key(&value) {
            return Err(refuse(format!(
                "provenance must not hold a key that starts with {RESERVED_KEY_PREFIX}"
            )));
        }
        let bytes = Self::decode(value)?.to_canonical_bytes()?;
        Self::from_canonical_bytes(&bytes)
    }

    /// Deserialize and validate, without requiring canonical order.
    fn decode(value: Value) -> Result<Self> {
        let manifest: Self =
            serde_json::from_value(value).map_err(|err| refuse(err.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Field rules that apply whatever the entry order.
    fn validate(&self) -> Result<()> {
        if self.format != FORMAT {
            return Err(refuse(format!(
                "format must be {FORMAT}, found {}",
                self.format
            )));
        }
        if self.author.kind() != IdKind::Account {
            return Err(refuse("author must be an account id"));
        }
        check_created_at(&self.created_at)?;
        self.parents
            .iter()
            .try_for_each(|parent| check_digest_alg(parent, Algorithm::Blake3))?;
        check_entries(&self.entries)?;
        check_provenance(self.provenance.as_ref())
    }
}

/// Wrap any failure as a manifest refusal.
fn refuse(reason: impl Into<String>) -> CoreError {
    CoreError::ManifestNotCanonical(reason.into())
}

fn check_digest_alg(digest: &Digest, expected: Algorithm) -> Result<()> {
    if digest.algorithm() == expected {
        Ok(())
    } else {
        Err(refuse(format!(
            "digest {digest} must use {}",
            expected.as_str()
        )))
    }
}

/// Exact `created_at` check: fixed width (four-digit year), no leap second, same text on re-format.
fn check_created_at(text: &str) -> Result<()> {
    if crate::timestamp::is_canonical(text) {
        return Ok(());
    }
    Err(refuse(format!(
        "created_at {text:?} is not RFC 3339 UTC with whole seconds"
    )))
}

fn check_entries(entries: &[Entry]) -> Result<()> {
    let mut seen = HashSet::new();
    for entry in entries {
        check_entry(entry)?;
        if !seen.insert(entry.path.as_str()) {
            return Err(refuse(format!("duplicate path {:?}", entry.path)));
        }
    }
    Ok(())
}

fn check_entry(entry: &Entry) -> Result<()> {
    validate_path(&entry.path).map_err(|err| refuse(format!("entry {:?}: {err}", entry.path)))?;
    check_digest_alg(&entry.blake3, Algorithm::Blake3)?;
    check_digest_alg(&entry.sha256, Algorithm::Sha256)
}

/// Provenance is absent or a JSON value other than `null`. A `null` reads back as absent, so
/// writing one would produce bytes that the canonical reader refuses.
fn check_provenance(provenance: Option<&Value>) -> Result<()> {
    let Some(value) = provenance else {
        return Ok(());
    };
    if value.is_null() {
        return Err(refuse("provenance must be omitted, not null"));
    }
    let mut out = String::new();
    write_value(value, &mut out)?;
    if out.len() > MAX_PROVENANCE_BYTES {
        return Err(refuse(format!(
            "provenance is {} bytes canonical, the limit is {MAX_PROVENANCE_BYTES}",
            out.len()
        )));
    }
    Ok(())
}

/// Whether any object inside `value` has a key that starts with the reserved prefix.
fn holds_reserved_key(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.iter().any(holds_reserved_key),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| key.starts_with(RESERVED_KEY_PREFIX) || holds_reserved_key(item)),
        _ => false,
    }
}

fn check_sorted(entries: &[Entry]) -> Result<()> {
    if entries.windows(2).all(|pair| pair[0].path < pair[1].path) {
        Ok(())
    } else {
        Err(refuse("entries are not sorted by path"))
    }
}

/// Append the canonical JSON text of `value` to `out`.
fn write_value(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Value::Number(number) => write_number(number, out)?,
        Value::String(text) => write_string(text, out),
        Value::Array(items) => write_array(items, out)?,
        Value::Object(map) => write_object(map, out)?,
    }
    Ok(())
}

fn write_number(number: &Number, out: &mut String) -> Result<()> {
    if let Some(unsigned) = number.as_u64() {
        check_integer(unsigned)?;
        out.push_str(&unsigned.to_string());
    } else if let Some(signed) = number.as_i64() {
        check_integer(signed.unsigned_abs())?;
        out.push_str(&signed.to_string());
    } else {
        return Err(refuse("floats are not allowed"));
    }
    Ok(())
}

fn check_integer(magnitude: u64) -> Result<()> {
    if magnitude <= MAX_INTEGER {
        Ok(())
    } else {
        Err(refuse(format!("integer {magnitude} is not below 2^53")))
    }
}

fn write_array(items: &[Value], out: &mut String) -> Result<()> {
    out.push('[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_value(item, out)?;
    }
    out.push(']');
    Ok(())
}

/// Keys are sorted by UTF-16 code units, as RFC 8785 requires, so a JavaScript or Java client
/// that sorts its own keys produces the same bytes.
fn write_object(map: &Map<String, Value>, out: &mut String) -> Result<()> {
    let mut members: Vec<(&String, &Value)> = map.iter().collect();
    members.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    out.push('{');
    for (index, (key, value)) in members.into_iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        write_string(key, out);
        out.push(':');
        write_value(value, out)?;
    }
    out.push('}');
    Ok(())
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for c in text.chars() {
        write_char(c, out);
    }
    out.push('"');
}

/// RFC 8785 escaping: quote, backslash and control characters only.
fn write_char(c: char, out: &mut String) {
    match c {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{8}' => out.push_str("\\b"),
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\u{c}' => out.push_str("\\f"),
        '\r' => out.push_str("\\r"),
        c if u32::from(c) < 0x20 => push_control(c, out),
        c => out.push(c),
    }
}

/// `\u00XX` for a control character below U+0020.
fn push_control(c: char, out: &mut String) {
    let code = u32::from(c);
    out.push_str("\\u00");
    for digit in [code >> 4, code & 0xf] {
        out.extend(char::from_digit(digit, HEX_RADIX));
    }
}

/// Declare a serde adapter module for a digest written as bare hex and read as `$algorithm`.
macro_rules! bare_digest_adapter {
    ($(#[$doc:meta])* $name:ident, $algorithm:expr) => {
        $(#[$doc])*
        pub(crate) mod $name {
            use crate::digest::{Algorithm, Digest};
            use serde::{de, Deserialize, Deserializer, Serializer};

            pub(crate) fn serialize<S: Serializer>(
                digest: &Digest,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                s.serialize_str(&digest.hex())
            }

            pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<Digest, D::Error> {
                let text = String::deserialize(d)?;
                Digest::from_hex($algorithm, &text).map_err(de::Error::custom)
            }
        }
    };
}

/// Declare a serde adapter module for an entity id of kind `$kind` in its prefixed text form.
macro_rules! entity_id_adapter {
    ($(#[$doc:meta])* $name:ident, $kind:expr) => {
        $(#[$doc])*
        mod $name {
            use crate::id::{EntityId, IdKind};
            use serde::{de, Deserialize, Deserializer, Serializer};

            pub(super) fn serialize<S: Serializer>(
                id: &EntityId,
                s: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                s.collect_str(id)
            }

            pub(super) fn deserialize<'de, D: Deserializer<'de>>(
                d: D,
            ) -> std::result::Result<EntityId, D::Error> {
                let text = String::deserialize(d)?;
                EntityId::parse_as($kind, &text).map_err(de::Error::custom)
            }
        }
    };
}

bare_digest_adapter!(
    /// Serde adapter: a digest written as bare hex, read as BLAKE3.
    bare_blake3,
    Algorithm::Blake3
);
bare_digest_adapter!(
    /// Serde adapter: a digest written as bare hex, read as SHA-256.
    bare_sha256,
    Algorithm::Sha256
);
entity_id_adapter!(
    /// Serde adapter: an account id in its prefixed text form.
    account_id,
    IdKind::Account
);
entity_id_adapter!(
    /// Serde adapter: a signing key id in its prefixed text form.
    key_id,
    IdKind::Key
);

#[cfg(test)]
mod tests;
