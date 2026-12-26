// SPDX-License-Identifier: Apache-2.0
//! The `.apr` model file: its fixed header and the JSON metadata section of version 2 files.
//! Pure functions over bytes the caller has read. Nothing here panics on any input.

use std::collections::BTreeMap;
use std::fmt;
use std::ops::Range;

use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;

/// Size of the version 2 header in bytes.
pub const HEADER_LEN: u64 = 64;

/// Largest metadata section accepted, in bytes.
pub const MAX_METADATA: u64 = 16 * 1024 * 1024;

/// Longest text kept from a metadata field, in characters.
const TEXT_CHARS: usize = 500;

/// Magic bytes of a version 1 file, whose metadata is not JSON.
const MAGIC_V1: &[u8] = b"APRN";
/// Magic bytes of a version 2 file.
const MAGIC_V2: &[u8] = b"APR\0";
/// Size of the version 1 header in bytes.
const V1_HEADER_LEN: usize = 32;
/// Offset of the one-byte flag field in a version 1 header.
const V1_FLAGS_AT: usize = 21;

/// Flag bits of a version 1 header.
const V1_FLAGS: [(u16, AprFlag); 3] = [
    (0x02, AprFlag::Signed),
    (0x01, AprFlag::Encrypted),
    (0x20, AprFlag::Quantized),
];
/// Flag bits of a version 2 header.
const V2_FLAGS: [(u16, AprFlag); 4] = [
    (0x08, AprFlag::Signed),
    (0x04, AprFlag::Encrypted),
    (0x20, AprFlag::Quantized),
    (0x10, AprFlag::Sharded),
];

/// Metadata keys that are read. Every other key is skipped without being built.
const WANTED_KEYS: [&str; 16] = [
    "name",
    "description",
    "author",
    "license",
    "version",
    "model_type",
    "architecture",
    "quantization",
    "param_count",
    "parameters",
    "num_layers",
    "layers",
    "hidden_size",
    "context_length",
    "max_position_embeddings",
    "vocab_size",
];

/// A flag in the header of an `.apr` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AprFlag {
    /// The file says its payload is signed. Kipu does not check that signature.
    Signed,
    /// The file says its payload is encrypted.
    Encrypted,
    /// The file says its tensors are quantized.
    Quantized,
    /// The file says the model is split over several files. Version 1 has no such flag.
    Sharded,
}

/// The flags of `known` whose bits are set in `bits`.
fn flags_in(bits: u16, known: &[(u16, AprFlag)]) -> Vec<AprFlag> {
    known
        .iter()
        .filter(|(bit, _)| bits & bit != 0)
        .map(|(_, flag)| *flag)
        .collect()
}

/// Facts read from the start of an `.apr` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AprHeader {
    /// Format version as (major, minor).
    pub version: (u8, u8),
    /// The flags that the header sets, in the order of [`AprFlag`].
    pub flags: Vec<AprFlag>,
    /// Number of tensors. Version 2 only.
    pub tensors: Option<u32>,
    /// Byte range of the JSON metadata section. Version 2 only, and only when the range is usable.
    pub metadata: Option<Range<u64>>,
}

/// The fields of an `.apr` metadata object that Kipu shows. Text is cut to 500 characters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AprMetadata {
    /// Model name.
    pub name: Option<String>,
    /// Free-form description.
    pub description: Option<String>,
    /// Author named in the file.
    pub author: Option<String>,
    /// License name.
    pub license: Option<String>,
    /// Version string of the model.
    pub version: Option<String>,
    /// Model type, such as `qwen2`.
    pub model_type: Option<String>,
    /// Architecture name, such as `qwen2`.
    pub architecture: Option<String>,
    /// Quantization name, such as `Q4_K`.
    pub quantization: Option<String>,
    /// Parameter count.
    pub parameters: Option<u64>,
    /// Number of transformer layers.
    pub layers: Option<u64>,
    /// Hidden size.
    pub hidden_size: Option<u64>,
    /// Longest context the model accepts, in tokens.
    pub context_length: Option<u64>,
    /// Vocabulary size.
    pub vocab_size: Option<u64>,
}

/// Read the header of an `.apr` file. `first` holds its first bytes and `file_size` its length.
///
/// Returns `None` when the bytes are not an `.apr` header of a supported version, or when they
/// are too short for it. A metadata range that is empty, starts inside the header, runs past the
/// end of the file, overflows or is larger than [`MAX_METADATA`] leaves `metadata` as `None`
/// and keeps the rest of the header.
pub fn parse_header(first: &[u8], file_size: u64) -> Option<AprHeader> {
    if first.starts_with(MAGIC_V1) {
        parse_v1(first)
    } else if first.starts_with(MAGIC_V2) {
        parse_v2(first, file_size)
    } else {
        None
    }
}

/// Read a version 1 header, which is 32 bytes with the flags in one byte.
fn parse_v1(first: &[u8]) -> Option<AprHeader> {
    let header = first.get(..V1_HEADER_LEN)?;
    let [major, minor] = bytes::<2>(header, 4)?;
    let [flags] = bytes::<1>(header, V1_FLAGS_AT)?;
    if major != 1 {
        return None;
    }
    Some(AprHeader {
        version: (major, minor),
        flags: flags_in(u16::from(flags), &V1_FLAGS),
        tensors: None,
        metadata: None,
    })
}

/// Read a version 2 header, which is 64 bytes with little-endian fields.
fn parse_v2(first: &[u8], file_size: u64) -> Option<AprHeader> {
    let header = first.get(..usize::try_from(HEADER_LEN).ok()?)?;
    let [major, minor] = bytes::<2>(header, 4)?;
    if major != 2 {
        return None;
    }
    let flags = u16::from_le_bytes(bytes(header, 6)?);
    let tensors = u32::from_le_bytes(bytes(header, 8)?);
    let offset = u64::from_le_bytes(bytes(header, 12)?);
    let size = u32::from_le_bytes(bytes(header, 20)?);
    Some(AprHeader {
        version: (major, minor),
        flags: flags_in(flags, &V2_FLAGS),
        tensors: Some(tensors),
        metadata: metadata_range(offset, size, file_size),
    })
}

/// The byte range of a metadata section. It must start after the header, be non-empty, be no
/// larger than [`MAX_METADATA`] and end inside the file.
fn metadata_range(offset: u64, size: u32, file_size: u64) -> Option<Range<u64>> {
    let size = u64::from(size);
    let end = offset.checked_add(size)?;
    let usable = offset >= HEADER_LEN && size > 0 && size <= MAX_METADATA && end <= file_size;
    usable.then_some(offset..end)
}

/// Read the JSON metadata section of a version 2 file. `json` holds exactly the section's bytes.
///
/// Returns `None` when the section is larger than [`MAX_METADATA`], is not one JSON object, or
/// nests deeper than the JSON parser allows. A field of the wrong type is `None` and the other
/// fields are still read.
pub fn parse_metadata(json: &[u8]) -> Option<AprMetadata> {
    if !u64::try_from(json.len()).is_ok_and(|len| len <= MAX_METADATA) {
        return None;
    }
    let fields: Fields = serde_json::from_slice(json).ok()?;
    Some(fields.metadata())
}

/// The wanted entries of a metadata object, kept as raw values.
#[derive(Debug)]
struct Fields(BTreeMap<String, Value>);

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(FieldsVisitor)
    }
}

/// Visits a metadata object and keeps only the wanted keys. A repeated key keeps its last value.
struct FieldsVisitor;

impl<'de> Visitor<'de> for FieldsVisitor {
    type Value = Fields;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
        let mut fields = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            if WANTED_KEYS.contains(&key.as_str()) {
                fields.insert(key, map.next_value::<Value>()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(Fields(fields))
    }
}

impl Fields {
    /// The first of `keys` that is present and not null.
    fn get(&self, keys: &[&str]) -> Option<&Value> {
        keys.iter()
            .filter_map(|key| self.0.get(*key))
            .find(|value| !value.is_null())
    }

    /// Text under the first of `keys`, cut to the text limit.
    fn text(&self, keys: &[&str]) -> Option<String> {
        self.get(keys)?.as_str().map(cut)
    }

    /// Unsigned number under the first of `keys`.
    fn count(&self, keys: &[&str]) -> Option<u64> {
        self.get(keys)?.as_u64()
    }

    /// Quantization is either a name, or an object whose `quant_type` is a name.
    fn quantization(&self) -> Option<String> {
        match self.get(&["quantization"])? {
            Value::String(name) => Some(cut(name)),
            Value::Object(details) => details.get("quant_type")?.as_str().map(cut),
            _ => None,
        }
    }

    /// Build the shown fields from the wanted entries.
    fn metadata(&self) -> AprMetadata {
        AprMetadata {
            name: self.text(&["name"]),
            description: self.text(&["description"]),
            author: self.text(&["author"]),
            license: self.text(&["license"]),
            version: self.text(&["version"]),
            model_type: self.text(&["model_type"]),
            architecture: self.text(&["architecture"]),
            quantization: self.quantization(),
            parameters: self.count(&["parameters", "param_count"]),
            layers: self.count(&["layers", "num_layers"]),
            hidden_size: self.count(&["hidden_size"]),
            context_length: self.count(&["context_length", "max_position_embeddings"]),
            vocab_size: self.count(&["vocab_size"]),
        }
    }
}

/// The first [`TEXT_CHARS`] characters of a string.
fn cut(text: &str) -> String {
    text.chars().take(TEXT_CHARS).collect()
}

/// The `N` bytes at offset `at`, or `None` when they do not all lie inside `data`.
fn bytes<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at.checked_add(N)?)?.try_into().ok()
}

#[cfg(test)]
mod tests;
