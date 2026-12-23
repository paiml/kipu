// SPDX-License-Identifier: Apache-2.0
//! Writing the front matter lines of the editor's fields: plain or double-quoted scalars, and
//! block lists in the `- item` style.

use std::fmt::Write;

use crate::wire_card::CardFields;

/// Words that a plain scalar must not be, because YAML reads them as something other than text.
const RESERVED: [&str; 9] = ["null", "true", "false", "yes", "no", "on", "off", "y", "n"];

/// The lines of one known key. Empty when the field is unset, so the key is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Slot {
    /// Name of the key, one of the names of [`CardFields`].
    pub(super) key: &'static str,
    /// Lines with their `\n` endings.
    pub(super) lines: Vec<String>,
}

/// One slot per field, in the order of [`CardFields`].
pub(super) fn render(fields: &CardFields) -> Vec<Slot> {
    vec![
        text_slot("license", &fields.license),
        text_slot("license_name", &fields.license_name),
        text_slot("license_link", &fields.license_link),
        text_slot("library_name", &fields.library_name),
        text_slot("pipeline_tag", &fields.pipeline_tag),
        list_slot("language", &fields.language),
        list_slot("tags", &fields.tags),
        list_slot("base_model", &fields.base_model),
        list_slot("datasets", &fields.datasets),
        list_slot("metrics", &fields.metrics),
    ]
}

fn text_slot(key: &'static str, value: &str) -> Slot {
    let lines = if value.is_empty() {
        Vec::new()
    } else {
        vec![format!("{key}: {}\n", scalar(value))]
    };
    Slot { key, lines }
}

fn list_slot(key: &'static str, items: &[String]) -> Slot {
    let mut lines = Vec::new();
    if !items.is_empty() {
        lines.push(format!("{key}:\n"));
        lines.extend(items.iter().map(|item| format!("- {}\n", scalar(item))));
    }
    Slot { key, lines }
}

/// A scalar as YAML text: plain when that reads back as the same text, double-quoted otherwise.
pub(super) fn scalar(value: &str) -> String {
    if plain_safe(value) {
        value.to_string()
    } else {
        double_quoted(value)
    }
}

/// True when the text can be written without quotes and reads back unchanged.
///
/// The text must start with a letter, use only letters, digits, `._/+-` and single spaces, and
/// must not be one of the words YAML reads as booleans or null.
fn plain_safe(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_alphabetic())
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '+' | '-' | ' '))
        && !value.contains("  ")
        && !value.ends_with(' ')
        && !RESERVED.iter().any(|word| value.eq_ignore_ascii_case(word))
}

/// The text between double quotes, with quotes, backslashes and control characters escaped.
fn double_quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || c == '\u{feff}' => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
