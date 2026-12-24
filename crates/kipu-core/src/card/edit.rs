// SPDX-License-Identifier: Apache-2.0
//! Changing a card without disturbing what the editor has no field for: comments, unknown keys,
//! evaluation results and the order of the keys all stay as they were written.
//!
//! Only the keys whose values changed are rewritten. The result is parsed again and must give
//! exactly the wanted fields, the same evaluation results and unknown keys, and the same body.

use std::collections::HashSet;

use saphyr::{LoadableYamlNode, MarkedYaml, YamlData};

use super::fields::check_text;
use super::yaml::{is_plain, plain_entries, string_key, Source};
use super::{
    parse_card, split_front_matter, CardMeta, FENCE, FRONT_MATTER_LIMIT, LIST_LIMIT, REASON_LONG,
    TEXT_LIMIT,
};
use crate::wire_card::{CardFields, CardProblem};

use self::emit::render;
use self::lines::{entries, plan, rebuild, Entry};

mod emit;
mod lines;

/// Byte order mark that may start a card file, as text.
const BOM_TEXT: &str = "\u{feff}";
/// Length of the opening fence line with its line ending.
const OPENING_LEN: usize = FENCE.len() + 1;
/// Closing line of a block that is created for a card without front matter.
const NEW_CLOSING: &str = "---\n";
/// Reason for a list with more entries than the parser keeps.
const REASON_LIST_FULL: &str = "more than 256 entries";
/// The message for a front matter block that the form cannot rewrite.
const FRONT_MATTER_MESSAGE: &str =
    "This front matter cannot be edited with the form. Edit the file as text instead.";

/// The front matter of a card (`None` when it has none) and the Markdown after it.
#[must_use]
pub fn split_card(text: &str) -> (Option<&str>, &str) {
    match split_front_matter(text) {
        Some(split) => (Some(split.yaml), split.body),
        None => (None, text),
    }
}

/// `text` with its front matter fields set to `fields` and its Markdown replaced by `body`.
///
/// Fields that did not change keep their lines. Problems are returned when a value cannot be
/// saved, or when the front matter is not a plain block mapping that the lines can be edited in.
pub fn apply_fields(
    text: &str,
    fields: &CardFields,
    body: &str,
) -> Result<String, Vec<CardProblem>> {
    let crlf = text.contains("\r\n");
    let lf = text.replace("\r\n", "\n");
    let (bom, content) = split_bom(&lf);
    let (yaml, old_body) = split_card(content);
    let old_meta = parse_card(&lf).meta;
    let old = CardFields::from(&old_meta);
    let entries = match yaml {
        Some(yaml) => load_entries(yaml).ok_or_else(front_matter_problem)?,
        None => Vec::new(),
    };
    let changed = changed_keys(fields, &old);
    let wanted = wanted_fields(fields, &old)?;
    let body = normalize_body(body);
    if changed.is_empty() && body == old_body {
        return Ok(text.to_string());
    }
    let lines: Vec<&str> = yaml.map_or_else(Vec::new, |yaml| yaml.split_inclusive('\n').collect());
    let (actions, appended) = plan(&entries, &render(&wanted), &changed);
    let new_yaml = rebuild(&lines, &entries, &actions, &appended);
    let closing = closing_line(content, yaml);
    let out = assemble(bom, &new_yaml, closing, &body);
    let expected_body = if new_yaml.trim().is_empty() {
        format!("{bom}{body}")
    } else {
        body
    };
    verify(&out, &wanted, &old_meta, &expected_body)?;
    Ok(if crlf { out.replace('\n', "\r\n") } else { out })
}

/// Splits off a leading byte order mark.
fn split_bom(lf: &str) -> (&'static str, &str) {
    match lf.strip_prefix(BOM_TEXT) {
        Some(rest) => (BOM_TEXT, rest),
        None => ("", lf),
    }
}

/// The body with one leading byte order mark removed and line endings in LF form.
fn normalize_body(body: &str) -> String {
    body.strip_prefix(BOM_TEXT)
        .unwrap_or(body)
        .replace("\r\n", "\n")
}

/// The fence line that closes the existing block, or the one a new block gets.
fn closing_line<'a>(content: &'a str, yaml: Option<&str>) -> &'a str {
    let Some(yaml) = yaml else {
        return NEW_CLOSING;
    };
    content
        .get(OPENING_LEN + yaml.len()..)
        .and_then(|rest| rest.split_inclusive('\n').next())
        .unwrap_or(NEW_CLOSING)
}

/// The file with `yaml` between fences and `body` after them. A block with nothing in it is left out.
fn assemble(bom: &str, yaml: &str, closing: &str, body: &str) -> String {
    if yaml.trim().is_empty() {
        format!("{bom}{body}")
    } else {
        format!("{bom}{FENCE}\n{yaml}{closing}{body}")
    }
}

/// Parses the rebuilt file and checks that it gives back exactly what was wanted.
fn verify(
    out: &str,
    wanted: &CardFields,
    old: &CardMeta,
    expected_body: &str,
) -> Result<(), Vec<CardProblem>> {
    let card = parse_card(out);
    let same = CardFields::from(&card.meta) == *wanted
        && card.meta.results == old.results
        && card.meta.unknown_keys == old.unknown_keys
        && card.body == expected_body;
    if same {
        Ok(())
    } else {
        Err(front_matter_problem())
    }
}

fn front_matter_problem() -> Vec<CardProblem> {
    vec![CardProblem {
        field: "front_matter".to_string(),
        message: FRONT_MATTER_MESSAGE.to_string(),
    }]
}

/// The entries of a front matter block, or `None` when the block is not one the form can edit:
/// too large, flow style, anchors, tags, aliases, several documents, or broken YAML.
fn load_entries(yaml: &str) -> Option<Vec<Entry>> {
    if yaml.len() > FRONT_MATTER_LIMIT || starts_flow(yaml) || has_anchor(yaml) {
        return None;
    }
    let names = key_names(yaml)?;
    let lines: Vec<&str> = yaml.split_inclusive('\n').collect();
    entries(&lines, names)
}

/// The names of the root keys in order. `None` when the root is not a plain block mapping.
fn key_names(yaml: &str) -> Option<Vec<Option<String>>> {
    let mut documents = MarkedYaml::load_from_str(yaml).ok()?;
    if documents.len() > 1 {
        return None;
    }
    let Some(root) = documents.pop() else {
        return Some(Vec::new());
    };
    if matches!(root.data, YamlData::BadValue) {
        return Some(Vec::new());
    }
    let src = Source::new(yaml);
    let pairs = plain_entries(&src, &root)?;
    if !pairs
        .iter()
        .all(|(key, value)| all_plain(&src, key) && all_plain(&src, value))
    {
        return None;
    }
    Some(pairs.iter().map(|(key, _)| string_key(&src, key)).collect())
}

/// True when every node of the tree is written as a plain value: no alias and no tag.
fn all_plain(src: &Source<'_>, node: &MarkedYaml<'_>) -> bool {
    is_plain(src, node)
        && match &node.data {
            YamlData::Mapping(map) => map
                .iter()
                .all(|(key, value)| all_plain(src, key) && all_plain(src, value)),
            YamlData::Sequence(items) => items.iter().all(|item| all_plain(src, item)),
            _ => true,
        }
}

/// True when the first content line opens a flow collection.
fn starts_flow(yaml: &str) -> bool {
    yaml.lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'))
        .is_some_and(|line| line.starts_with(['{', '[']))
}

/// True when a token is an anchor, written as `&name`.
fn has_anchor(yaml: &str) -> bool {
    yaml.split_whitespace().any(|token| {
        token
            .strip_prefix('&')
            .is_some_and(|name| name.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
    })
}

/// The keys whose submitted value differs from the value in the file, in the order of the struct.
fn changed_keys(raw: &CardFields, old: &CardFields) -> Vec<&'static str> {
    [
        ("license", raw.license == old.license),
        ("license_name", raw.license_name == old.license_name),
        ("license_link", raw.license_link == old.license_link),
        ("library_name", raw.library_name == old.library_name),
        ("pipeline_tag", raw.pipeline_tag == old.pipeline_tag),
        ("language", raw.language == old.language),
        ("tags", raw.tags == old.tags),
        ("base_model", raw.base_model == old.base_model),
        ("datasets", raw.datasets == old.datasets),
        ("metrics", raw.metrics == old.metrics),
    ]
    .into_iter()
    .filter(|(_, same)| !same)
    .map(|(key, _)| key)
    .collect()
}

/// The fields to write. An unchanged field keeps its value from the file; a changed one is cleaned
/// up and checked, and every problem found is reported at its field.
fn wanted_fields(raw: &CardFields, old: &CardFields) -> Result<CardFields, Vec<CardProblem>> {
    let mut check = Check::default();
    let fields = CardFields {
        license: check.text("license", &raw.license, &old.license),
        license_name: check.text("license_name", &raw.license_name, &old.license_name),
        license_link: check.text("license_link", &raw.license_link, &old.license_link),
        library_name: check.text("library_name", &raw.library_name, &old.library_name),
        pipeline_tag: check.text("pipeline_tag", &raw.pipeline_tag, &old.pipeline_tag),
        language: check.list("language", &raw.language, &old.language),
        tags: check.list("tags", &raw.tags, &old.tags),
        base_model: check.list("base_model", &raw.base_model, &old.base_model),
        datasets: check.list("datasets", &raw.datasets, &old.datasets),
        metrics: check.list("metrics", &raw.metrics, &old.metrics),
    };
    if check.problems.is_empty() {
        Ok(fields)
    } else {
        Err(check.problems)
    }
}

/// Collects the problems of the changed fields, one per field.
#[derive(Debug, Default)]
struct Check {
    problems: Vec<CardProblem>,
}

impl Check {
    fn text(&mut self, key: &str, raw: &str, old: &str) -> String {
        if raw == old {
            return old.to_string();
        }
        self.take(key, text_value(key, raw))
    }

    fn list(&mut self, key: &str, raw: &[String], old: &[String]) -> Vec<String> {
        if raw == old {
            return old.to_vec();
        }
        self.take(key, list_value(raw))
    }

    fn take<T: Default>(&mut self, key: &str, value: Result<T, &'static str>) -> T {
        value.unwrap_or_else(|reason| {
            self.problems.push(CardProblem {
                field: key.to_string(),
                message: reason.to_string(),
            });
            T::default()
        })
    }
}

/// A single text value, trimmed. Empty means the key is removed.
fn text_value(key: &str, raw: &str) -> Result<String, &'static str> {
    let value = raw.trim();
    if value.is_empty() {
        return Ok(String::new());
    }
    if value.chars().count() > TEXT_LIMIT {
        return Err(REASON_LONG);
    }
    check_text(key, value.to_string())
}

/// A list value: trimmed entries, blank ones dropped, repeats kept once.
fn list_value(raw: &[String]) -> Result<Vec<String>, &'static str> {
    let mut seen = HashSet::new();
    let mut items = Vec::new();
    for item in raw
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty())
    {
        if item.chars().count() > TEXT_LIMIT {
            return Err(REASON_LONG);
        }
        if seen.insert(item) {
            items.push(item.to_string());
        }
    }
    if items.len() > LIST_LIMIT {
        return Err(REASON_LIST_FULL);
    }
    Ok(items)
}
