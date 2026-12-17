// SPDX-License-Identifier: Apache-2.0
//! Reading YAML values out of a front-matter tree: scalars as text, mappings as entry lists, and
//! the source-text checks that tell aliases and tags apart.

use saphyr::{MarkedYaml, Scalar, YamlData};

use super::{REASON_LONG, REASON_TAGGED, REASON_TYPE, TEXT_LIMIT};

/// The YAML text with a table from character index to byte offset.
///
/// Node spans count characters, so the table turns them into byte ranges.
pub(super) struct Source<'a> {
    text: &'a str,
    offsets: Vec<usize>,
}

impl<'a> Source<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        let offsets = text
            .char_indices()
            .map(|(index, _)| index)
            .chain(std::iter::once(text.len()))
            .collect();
        Self { text, offsets }
    }

    /// The source text a node covers, including any anchor, alias or tag.
    fn slice(&self, node: &MarkedYaml<'_>) -> Option<&'a str> {
        let start = *self.offsets.get(node.span.start.index())?;
        let end = *self.offsets.get(node.span.end.index())?;
        self.text.get(start..end)
    }
}

/// True when the node is written as a plain value: not an alias, not tagged.
pub(super) fn is_plain(src: &Source<'_>, node: &MarkedYaml<'_>) -> bool {
    if matches!(node.data, YamlData::Tagged(..) | YamlData::Alias(_)) {
        return false;
    }
    let Some(text) = src.slice(node) else {
        return false;
    };
    text.split_whitespace()
        .find(|token| !token.starts_with('&'))
        .is_none_or(|token| !token.starts_with(['!', '*']))
}

/// The first token of a node's source text that is not its anchor.
pub(super) fn source_token<'a>(src: &Source<'a>, node: &MarkedYaml<'_>) -> Option<&'a str> {
    let token = src
        .slice(node)?
        .split_whitespace()
        .find(|token| !token.starts_with('&'))?;
    Some(token.trim_end_matches([',', ']', '}']))
}

pub(super) fn list_items<'n, 'a>(node: &'n MarkedYaml<'a>) -> Vec<&'n MarkedYaml<'a>> {
    match &node.data {
        YamlData::Sequence(items) => items.iter().collect(),
        _ => vec![node],
    }
}

/// Reads a string, integer or float as text. Integers and floats keep their source text.
pub(super) fn scalar_text(src: &Source<'_>, node: &MarkedYaml<'_>) -> Result<String, &'static str> {
    if !is_plain(src, node) {
        return Err(REASON_TAGGED);
    }
    let text = match &node.data {
        YamlData::Value(Scalar::String(text)) => text.to_string(),
        YamlData::Value(Scalar::Integer(_) | Scalar::FloatingPoint(_)) => {
            source_token(src, node).ok_or(REASON_TYPE)?.to_string()
        }
        _ => return Err(REASON_TYPE),
    };
    if text.chars().count() > TEXT_LIMIT {
        return Err(REASON_LONG);
    }
    Ok(text)
}

/// The text of a top-level key, or `None` when the key is not a plain string.
pub(super) fn string_key(src: &Source<'_>, key: &MarkedYaml<'_>) -> Option<String> {
    match &key.data {
        YamlData::Value(Scalar::String(text)) if is_plain(src, key) => Some(text.to_string()),
        _ => None,
    }
}

/// True when a mapping key is the plain string `name`.
pub(super) fn key_is(src: &Source<'_>, key: &MarkedYaml<'_>, name: &str) -> bool {
    match &key.data {
        YamlData::Value(Scalar::String(text)) => text == name && is_plain(src, key),
        _ => false,
    }
}

pub(super) fn field_warning(key: &str, reason: &str) -> String {
    format!("field \"{key}\" could not be read: {reason}")
}

/// The entries of a plain mapping node.
pub(super) fn plain_entries<'n, 'a>(
    src: &Source<'_>,
    node: &'n MarkedYaml<'a>,
) -> Option<Vec<(&'n MarkedYaml<'a>, &'n MarkedYaml<'a>)>> {
    match &node.data {
        YamlData::Mapping(map) if is_plain(src, node) => Some(map.iter().collect()),
        _ => None,
    }
}

/// The items of a plain sequence node.
pub(super) fn plain_sequence<'n, 'a>(
    src: &Source<'_>,
    node: &'n MarkedYaml<'a>,
) -> Option<&'n [MarkedYaml<'a>]> {
    match &node.data {
        YamlData::Sequence(items) if is_plain(src, node) => Some(items.as_slice()),
        _ => None,
    }
}

/// The value stored under `key` in a mapping's entries.
pub(super) fn entry<'n, 'a>(
    src: &Source<'_>,
    entries: &[(&'n MarkedYaml<'a>, &'n MarkedYaml<'a>)],
    key: &str,
) -> Option<&'n MarkedYaml<'a>> {
    entries
        .iter()
        .find(|(k, _)| key_is(src, k, key))
        .map(|(_, value)| *value)
}

/// The text of the first of `names` present in the entries. `Ok(None)` when none is present.
pub(super) fn first_text(
    src: &Source<'_>,
    entries: &[(&MarkedYaml<'_>, &MarkedYaml<'_>)],
    names: &[&str],
) -> Result<Option<String>, &'static str> {
    match names.iter().find_map(|name| entry(src, entries, name)) {
        Some(node) => scalar_text(src, node).map(Some),
        None => Ok(None),
    }
}
