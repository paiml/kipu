// SPDX-License-Identifier: Apache-2.0
//! Model card front matter: splits a card into YAML metadata and a Markdown body.
//!
//! Aliases and tags are never trusted: a node that is an alias or carries a tag
//! counts as the wrong shape wherever a value is expected. The YAML tree is
//! produced by `saphyr`, which expands aliases while loading. Expansion stays
//! within the library's node budget, and the source text of each node is used
//! to tell aliases and tags apart.

use saphyr::{LoadableYamlNode, MarkedYaml, YamlData};

use crate::names::{normalize_namespace, validate_repo_name};

use self::fields::read_known;
use self::yaml::{plain_entries, string_key, Source};

/// Byte order mark that may start a card file.
const BOM: char = '\u{feff}';
/// The line that opens and closes a front matter block.
const FENCE: &str = "---";
/// The alternative closing line of a front matter block.
const CLOSING_DOTS: &str = "...";
/// Largest front matter block that is parsed, in bytes.
const FRONT_MATTER_LIMIT: usize = 64 * 1024;
/// Longest text value, in characters.
const TEXT_LIMIT: usize = 512;
/// Most entries kept from one list field.
const LIST_LIMIT: usize = 256;
/// Most evaluation results kept from `model-index`.
const RESULT_LIMIT: usize = 200;
/// Most unknown key names kept.
const UNKNOWN_KEY_LIMIT: usize = 100;
/// Longest unknown key name kept, in characters.
const UNKNOWN_KEY_CHARS: usize = 64;
/// The key that holds evaluation results.
const MODEL_INDEX: &str = "model-index";
/// Known keys whose value is a single text.
const TEXT_KEYS: [&str; 5] = [
    "license",
    "license_name",
    "license_link",
    "library_name",
    "pipeline_tag",
];
/// Known keys whose value is a list of text.
const LIST_KEYS: [&str; 5] = ["language", "tags", "base_model", "datasets", "metrics"];

const REASON_TYPE: &str = "must be a string, integer or float";
const REASON_TAGGED: &str = "aliases and tags are not allowed";
const REASON_LONG: &str = "value is longer than 512 characters";
const REASON_LICENSE: &str = "must be 1 to 64 letters, digits, '.', '+' or '-'";
const REASON_LINK: &str = "must start with http:// or https://, or be a relative path without ':'";
const REASON_LIST_LIMIT: &str = "more than 256 entries, the rest were dropped";
const REASON_MODEL_LIST: &str = "must be a list of models";
const REASON_MODEL: &str = "each model must be a mapping";
const REASON_RESULTS: &str = "results must be a list";
const REASON_RESULT: &str = "each result must be a mapping";
const REASON_PART: &str = "task and dataset must be mappings";
const REASON_METRICS: &str = "metrics must be a list";
const REASON_METRIC: &str = "each metric must be a mapping";
const REASON_METRIC_MISSING: &str = "a metric has no name or value and was skipped";
const REASON_RESULT_LIMIT: &str = "more than 200 results, the rest were dropped";
const WARNING_KEY: &str = "front matter key is not a string and was ignored";
const WARNING_TOO_LARGE: &str = "front matter is larger than 64 KiB and was ignored";

/// A parsed model card: metadata, Markdown body and any metadata problems.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Card {
    /// Metadata read from the front matter.
    pub meta: CardMeta,
    /// Markdown after the front matter, or the whole text when there is none.
    pub body: String,
    /// Problems found while reading the metadata, one message each.
    pub warnings: Vec<String>,
}

/// Metadata from a model card's front matter, using the known keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CardMeta {
    /// SPDX license identifier, or `other`.
    pub license: Option<String>,
    /// Human-readable license name, used with `license: other`.
    pub license_name: Option<String>,
    /// Link to the license text.
    pub license_link: Option<String>,
    /// Languages the model is written for.
    pub language: Vec<String>,
    /// Name of the library the model loads with.
    pub library_name: Option<String>,
    /// Task the model performs.
    pub pipeline_tag: Option<String>,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Models this one was derived from.
    pub base_model: Vec<String>,
    /// Datasets used for training or evaluation.
    pub datasets: Vec<String>,
    /// Metric names reported by the model.
    pub metrics: Vec<String>,
    /// Evaluation results flattened from `model-index`.
    pub results: Vec<EvalResult>,
    /// Top-level keys that are not known, sorted and capped.
    pub unknown_keys: Vec<String>,
}

/// One evaluation result: a metric value on a task and dataset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvalResult {
    /// Task name, or an empty string when missing.
    pub task: String,
    /// Dataset name, or an empty string when missing.
    pub dataset: String,
    /// Metric name.
    pub metric: String,
    /// Metric value as written.
    pub value: String,
}

/// Parses a model card. Never panics and never fails: problems become warnings.
pub fn parse_card(text: &str) -> Card {
    match split_front_matter(text) {
        Some(split) => read_front_matter(split),
        None => Card {
            body: text.to_string(),
            ..Card::default()
        },
    }
}

/// Parses `ns/name` into a validated namespace (case-folded) and repository name.
pub fn parse_model_ref(text: &str) -> Option<(String, String)> {
    let (namespace, name) = text.split_once('/')?;
    if name.contains('/') {
        return None;
    }
    let namespace = normalize_namespace(namespace).ok()?;
    validate_repo_name(name).ok()?;
    Some((namespace, name.to_string()))
}

/// Front matter text between the fences, and the body after the closing line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Split<'a> {
    yaml: &'a str,
    body: &'a str,
}

/// Finds the front matter block. `None` when the text does not open and close one.
fn split_front_matter(text: &str) -> Option<Split<'_>> {
    let content = text.strip_prefix(BOM).unwrap_or(text);
    let mut offset = 0;
    let mut yaml_start = None;
    for line in content.split_inclusive('\n') {
        let line_start = offset;
        offset += line.len();
        match yaml_start {
            None if line_content(line) == FENCE => yaml_start = Some(offset),
            None => return None,
            Some(start) if is_closing(line) => {
                return Some(Split {
                    yaml: content.get(start..line_start)?,
                    body: content.get(offset..)?,
                });
            }
            Some(_) => {}
        }
    }
    None
}

/// The text of a line without its `\n` or `\r\n` terminator.
fn line_content(line: &str) -> &str {
    let without_lf = line.strip_suffix('\n').unwrap_or(line);
    without_lf.strip_suffix('\r').unwrap_or(without_lf)
}

fn is_closing(line: &str) -> bool {
    matches!(line_content(line), FENCE | CLOSING_DOTS)
}

fn read_front_matter(split: Split<'_>) -> Card {
    let mut card = Card {
        body: split.body.to_string(),
        ..Card::default()
    };
    if split.yaml.len() > FRONT_MATTER_LIMIT {
        card.warnings.push(WARNING_TOO_LARGE.to_string());
    } else if let Err(reason) = read_yaml(split.yaml, &mut card) {
        card.warnings
            .push(format!("front matter is not valid YAML: {reason}"));
    }
    card
}

fn read_yaml(yaml: &str, card: &mut Card) -> Result<(), String> {
    let Some(root) = load_root(yaml)? else {
        return Ok(());
    };
    let src = Source::new(yaml);
    read_root(&src, &root, card);
    Ok(())
}

/// Loads the single YAML document. `None` for an empty document.
fn load_root(yaml: &str) -> Result<Option<MarkedYaml<'_>>, String> {
    let mut documents = MarkedYaml::load_from_str(yaml).map_err(|err| err.to_string())?;
    if documents.len() > 1 {
        return Err("more than one YAML document".to_string());
    }
    let Some(root) = documents.pop() else {
        return Ok(None);
    };
    match &root.data {
        YamlData::BadValue => Ok(None),
        YamlData::Mapping(_) => Ok(Some(root)),
        _ => Err("top level is not a mapping".to_string()),
    }
}

fn read_root(src: &Source<'_>, root: &MarkedYaml<'_>, card: &mut Card) {
    let Some(entries) = plain_entries(src, root) else {
        return;
    };
    let mut unknown = Vec::new();
    for (key, value) in entries {
        let Some(name) = string_key(src, key) else {
            card.warnings.push(WARNING_KEY.to_string());
            continue;
        };
        if !read_known(&mut card.meta, &name, value, src, &mut card.warnings) {
            unknown.push(name);
        }
    }
    card.meta.unknown_keys = finish_unknown_keys(unknown);
}

/// Sorts the unknown key names, then keeps the first 100, cut to 64 characters.
fn finish_unknown_keys(mut keys: Vec<String>) -> Vec<String> {
    keys.sort();
    keys.into_iter()
        .take(UNKNOWN_KEY_LIMIT)
        .map(|key| key.chars().take(UNKNOWN_KEY_CHARS).collect())
        .collect()
}

pub mod edit;
mod fields;
mod model_index;
mod yaml;

#[cfg(test)]
mod edit_tests;
#[cfg(test)]
mod tests;
