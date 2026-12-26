// SPDX-License-Identifier: Apache-2.0
//! Provenance of a model: what built it, what it came from and how it was trained. The provenance
//! object comes from an uploaded file and is untrusted. Every value is cut to a fixed size, and
//! anything not recognized is kept as its JSON text, uninterpreted.

use serde_json::Value;

use crate::digest::Digest;

/// Longest text kept from a provenance value, in characters.
const TEXT_CHARS: usize = 500;

/// Most entries kept in any one list.
const LIST_ITEMS: usize = 100;

/// Provenance of a model, as far as Kipu shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Provenance {
    /// The tool or person that built the model.
    pub builder: Option<String>,
    /// Models this one was derived from, as `ns/name` or `ns/name@revision`. Not checked here.
    pub base_models: Vec<String>,
    /// Datasets the model was trained on.
    pub datasets: Vec<String>,
    /// Digest of the training configuration, `sha256:` or `blake3:` followed by hex.
    pub training_config: Option<String>,
    /// Every other entry, as its key and its compact JSON text.
    pub other: Vec<(String, String)>,
}

impl Provenance {
    /// Read a provenance object. A value that is not an object gives an empty provenance.
    pub fn from_value(value: &Value) -> Self {
        let Some(entries) = value.as_object() else {
            return Self::default();
        };
        let mut provenance = Self::default();
        for (key, entry) in entries {
            provenance.take(key, entry);
        }
        provenance
    }

    /// Store one entry in the field it names. An entry of another type goes to `other`.
    fn take(&mut self, key: &str, entry: &Value) {
        let stored = match key {
            "builder" => text(entry).map(|name| self.builder = Some(name)),
            "training_config" => {
                digest_text(entry).map(|digest| self.training_config = Some(digest))
            }
            "base_models" => text_list(entry).map(|list| self.base_models = list),
            "datasets" => text_list(entry).map(|list| self.datasets = list),
            _ => None,
        };
        if stored.is_none() {
            self.push_other(key, entry);
        }
    }

    /// Keep an entry that has no field, while the list of such entries has room.
    fn push_other(&mut self, key: &str, entry: &Value) {
        if self.other.len() < LIST_ITEMS {
            self.other.push((cut(key), cut(&entry.to_string())));
        }
    }
}

/// The first [`TEXT_CHARS`] characters of a string.
fn cut(text: &str) -> String {
    text.chars().take(TEXT_CHARS).collect()
}

/// A JSON string, cut to the text limit.
fn text(entry: &Value) -> Option<String> {
    entry.as_str().map(cut)
}

/// A JSON string that is a valid digest. Other text is not a digest and is not kept here.
fn digest_text(entry: &Value) -> Option<String> {
    let digest = entry.as_str()?;
    digest.parse::<Digest>().ok()?;
    Some(digest.to_owned())
}

/// A JSON string, or an array in which every element is a string. Each list keeps at most
/// [`LIST_ITEMS`] entries. Any other shape is not a list of text.
fn text_list(entry: &Value) -> Option<Vec<String>> {
    match entry {
        Value::String(_) => text(entry).map(|single| vec![single]),
        Value::Array(items) if items.iter().all(Value::is_string) => {
            Some(items.iter().take(LIST_ITEMS).filter_map(text).collect())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests;
