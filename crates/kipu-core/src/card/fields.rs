// SPDX-License-Identifier: Apache-2.0
//! The known front-matter keys: text fields and list fields, with their limits and checks.

use saphyr::MarkedYaml;

use super::model_index::read_model_index;
use super::yaml::{field_warning, is_plain, list_items, scalar_text, Source};
use super::{
    CardMeta, LIST_KEYS, LIST_LIMIT, MODEL_INDEX, REASON_LICENSE, REASON_LINK, REASON_LIST_LIMIT,
    REASON_LONG, REASON_TAGGED, TEXT_KEYS,
};

/// Reads a known top-level key into `meta`. `false` when the key is not known.
pub(super) fn read_known(
    meta: &mut CardMeta,
    key: &str,
    node: &MarkedYaml<'_>,
    src: &Source<'_>,
    warnings: &mut Vec<String>,
) -> bool {
    if TEXT_KEYS.contains(&key) {
        if let Some(text) = read_text_field(key, src, node, warnings) {
            store_text(meta, key, text);
        }
    } else if LIST_KEYS.contains(&key) {
        if let Some(values) = read_list(key, src, node, warnings) {
            store_list(meta, key, values);
        }
    } else if key == MODEL_INDEX {
        meta.results = read_model_index(src, node, warnings);
    } else {
        return false;
    }
    true
}

pub(super) fn store_text(meta: &mut CardMeta, key: &str, text: String) {
    let slot = match key {
        "license" => &mut meta.license,
        "license_name" => &mut meta.license_name,
        "license_link" => &mut meta.license_link,
        "library_name" => &mut meta.library_name,
        "pipeline_tag" => &mut meta.pipeline_tag,
        _ => return,
    };
    *slot = Some(text);
}

pub(super) fn store_list(meta: &mut CardMeta, key: &str, values: Vec<String>) {
    let slot = match key {
        "language" => &mut meta.language,
        "tags" => &mut meta.tags,
        "base_model" => &mut meta.base_model,
        "datasets" => &mut meta.datasets,
        "metrics" => &mut meta.metrics,
        _ => return,
    };
    *slot = values;
}

pub(super) fn read_text_field(
    key: &str,
    src: &Source<'_>,
    node: &MarkedYaml<'_>,
    warnings: &mut Vec<String>,
) -> Option<String> {
    match scalar_text(src, node).and_then(|text| check_text(key, text)) {
        Ok(text) => Some(text),
        Err(reason) => {
            warnings.push(field_warning(key, reason));
            None
        }
    }
}

/// Field-specific checks on a text value.
pub(super) fn check_text(key: &str, text: String) -> Result<String, &'static str> {
    match key {
        "license" if !valid_license(&text) => Err(REASON_LICENSE),
        "license_link" if !valid_link(&text) => Err(REASON_LINK),
        _ => Ok(text),
    }
}

pub(super) fn valid_license(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-'))
}

pub(super) fn valid_link(text: &str) -> bool {
    if text.starts_with("http://") || text.starts_with("https://") {
        return true;
    }
    !text.is_empty() && !text.contains(':') && !text.starts_with("//")
}

/// Reads a list field. `None` when the whole field is skipped.
///
/// A single scalar counts as a list of one. An entry that is too long is
/// dropped with a warning. Any other bad entry skips the whole field.
pub(super) fn read_list(
    key: &str,
    src: &Source<'_>,
    node: &MarkedYaml<'_>,
    warnings: &mut Vec<String>,
) -> Option<Vec<String>> {
    if !is_plain(src, node) {
        warnings.push(field_warning(key, REASON_TAGGED));
        return None;
    }
    let items = list_items(node);
    if items.len() > LIST_LIMIT {
        warnings.push(field_warning(key, REASON_LIST_LIMIT));
    }
    let mut values = Vec::new();
    for item in items.into_iter().take(LIST_LIMIT) {
        match scalar_text(src, item) {
            Ok(text) => values.push(text),
            Err(reason) if reason == REASON_LONG => warnings.push(field_warning(key, reason)),
            Err(reason) => {
                warnings.push(field_warning(key, reason));
                return None;
            }
        }
    }
    Some(values)
}
