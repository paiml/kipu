// SPDX-License-Identifier: Apache-2.0
//! File format detection and safetensors header summaries. Pure functions, no I/O.

use std::collections::BTreeSet;

use serde_json::Value;

/// Largest safetensors header accepted, in bytes.
pub const SAFETENSORS_MAX_HEADER: u64 = 4 * 1024 * 1024;

/// Key of the optional free-form metadata object in a safetensors header.
const METADATA_KEY: &str = "__metadata__";

/// Known file extensions (lower case, without the dot) and the format each one names.
const EXTENSIONS: [(&str, FileFormat); 10] = [
    ("safetensors", FileFormat::Safetensors),
    ("gguf", FileFormat::Gguf),
    ("onnx", FileFormat::Onnx),
    ("apr", FileFormat::Apr),
    ("pt", FileFormat::PyTorchCheckpoint),
    ("pth", FileFormat::PyTorchCheckpoint),
    ("ckpt", FileFormat::PyTorchCheckpoint),
    ("pkl", FileFormat::Pickle),
    ("pickle", FileFormat::Pickle),
    ("joblib", FileFormat::Pickle),
];

/// The kind of a model file, as far as Kipu cares about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileFormat {
    /// Hugging Face safetensors tensor container.
    Safetensors,
    /// llama.cpp GGUF container.
    Gguf,
    /// ONNX model graph.
    Onnx,
    /// `PyTorch` checkpoint, a pickle-based archive.
    PyTorchCheckpoint,
    /// Python pickle or joblib dump.
    Pickle,
    /// Kipu's own APR format.
    Apr,
    /// Anything else.
    Other,
}

impl FileFormat {
    /// Human-readable name shown on the model page.
    pub fn label(self) -> &'static str {
        match self {
            Self::Safetensors => "safetensors",
            Self::Gguf => "GGUF",
            Self::Onnx => "ONNX",
            Self::PyTorchCheckpoint => "PyTorch checkpoint",
            Self::Pickle => "pickle",
            Self::Apr => "APR",
            Self::Other => "other",
        }
    }

    /// True when loading the file runs arbitrary code, so the page must warn.
    pub fn executes_code_on_load(self) -> bool {
        matches!(self, Self::PyTorchCheckpoint | Self::Pickle)
    }
}

/// Detect the format of a file from the final segment of its path, ignoring case.
pub fn detect(path: &str) -> FileFormat {
    let name = path
        .rsplit('/')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match name.rsplit_once('.') {
        Some((stem, "bin")) if stem.starts_with("pytorch_model") => FileFormat::PyTorchCheckpoint,
        Some((_, extension)) => extension_format(extension),
        None => FileFormat::Other,
    }
}

/// Look up a lower-case extension in the table, defaulting to [`FileFormat::Other`].
fn extension_format(extension: &str) -> FileFormat {
    EXTENSIONS
        .iter()
        .find(|(known, _)| *known == extension)
        .map_or(FileFormat::Other, |(_, format)| *format)
}

/// Read the header length from the first eight bytes of a safetensors file.
///
/// The length is a little-endian `u64`. Returns `None` when fewer than eight bytes are
/// given, when the length is zero, or when it exceeds [`SAFETENSORS_MAX_HEADER`].
pub fn safetensors_header_len(first_eight: &[u8]) -> Option<u64> {
    let bytes: [u8; 8] = first_eight.get(..8)?.try_into().ok()?;
    let len = u64::from_le_bytes(bytes);
    (1..=SAFETENSORS_MAX_HEADER).contains(&len).then_some(len)
}

/// Counts taken from a safetensors header.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TensorSummary {
    /// Number of tensors in the header.
    pub tensors: usize,
    /// Total number of elements across all tensors (saturating).
    pub parameters: u64,
    /// Distinct data types, sorted.
    pub dtypes: Vec<String>,
}

/// Summarize the JSON header of a safetensors file.
///
/// Returns `None` when the header is not a JSON object or when any tensor entry is
/// malformed. The `__metadata__` key is skipped.
pub fn summarize_safetensors(header_json: &[u8]) -> Option<TensorSummary> {
    let header: Value = serde_json::from_slice(header_json).ok()?;
    let entries = header.as_object()?;
    let mut summary = TensorSummary::default();
    let mut dtypes = BTreeSet::new();
    for (_, entry) in entries
        .iter()
        .filter(|(key, _)| key.as_str() != METADATA_KEY)
    {
        let (dtype, elements) = tensor_entry(entry)?;
        summary.tensors += 1;
        summary.parameters = summary.parameters.saturating_add(elements);
        dtypes.insert(dtype.to_owned());
    }
    summary.dtypes = dtypes.into_iter().collect();
    Some(summary)
}

/// Validate one tensor entry and return its dtype and element count.
fn tensor_entry(entry: &Value) -> Option<(&str, u64)> {
    let fields = entry.as_object()?;
    let dtype = fields.get("dtype")?.as_str()?;
    let elements = shape_elements(fields.get("shape")?)?;
    if !fields.contains_key("data_offsets") {
        return None;
    }
    Some((dtype, elements))
}

/// Product of a shape's dimensions. An empty shape is a scalar of one element.
fn shape_elements(shape: &Value) -> Option<u64> {
    shape
        .as_array()?
        .iter()
        .try_fold(1_u64, |acc, dim| acc.checked_mul(dim.as_u64()?))
}

/// Add another summary into this one. Counts saturate and dtypes are unioned.
pub fn merge(into: &mut TensorSummary, other: &TensorSummary) {
    into.tensors = into.tensors.saturating_add(other.tensors);
    into.parameters = into.parameters.saturating_add(other.parameters);
    let union: BTreeSet<&str> = into
        .dtypes
        .iter()
        .chain(&other.dtypes)
        .map(String::as_str)
        .collect();
    let merged: Vec<String> = union.into_iter().map(str::to_owned).collect();
    into.dtypes = merged;
}

#[cfg(test)]
mod tests;
