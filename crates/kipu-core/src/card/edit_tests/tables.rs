// SPDX-License-Identifier: Apache-2.0
//! Edits over tables of tricky values and realistic cards: each value and each card must come
//! back as written, and each card must keep what the editor has no field for.

use crate::card::{parse_card, CardMeta};

use super::{done, fields_of, strings, BASE};

#[test]
fn unchanged_edit_gives_back_the_same_text_byte_for_byte() {
    for (name, text) in REALISTIC {
        assert_eq!(done(text, |_| {}), text, "card {name}");
    }
}

#[test]
fn text_of_the_form_round_trips_for_tricky_scalars() {
    for value in TRICKY_VALUES {
        assert_scalar_round_trips(value);
    }
}

/// Writes `value` as a license name and as a tag, and checks that both read back trimmed.
fn assert_scalar_round_trips(value: &str) {
    let trimmed = value.trim();
    let out = done(BASE, |f| {
        f.license_name = value.to_string();
        f.tags = vec![value.to_string()];
    });
    let fields = fields_of(&out);
    let (name, tags) = if trimmed.is_empty() {
        (String::new(), Vec::new())
    } else {
        (trimmed.to_string(), vec![trimmed.to_string()])
    };
    assert_eq!(fields.license_name, name, "text value {value:?}");
    assert_eq!(fields.tags, tags, "list value {value:?}");
}

/// Values that YAML could read as something else, or that need escapes.
const TRICKY_VALUES: &[&str] = &[
    "no",
    "yes",
    "on",
    "off",
    "null",
    "~",
    "true",
    "N",
    "y",
    "1.0",
    "1e3",
    "0x1f",
    ".inf",
    "-1",
    "a: b",
    "# x",
    "a #b",
    "\"quoted\"",
    "'single'",
    "- lead",
    "* star",
    "&anchor",
    "!tag",
    "%pct",
    "@at",
    "`tick",
    "[flow]",
    "{map}",
    "x, y",
    "? q",
    "|pipe",
    ">gt",
    "tab\there",
    "new\nline",
    "cr\rx",
    "bs\\slash",
    "unicode \u{e9} \u{fc} \u{4e2d}",
    "  padded  ",
    "two  spaces",
    "ends-",
    "Llama 3",
    "http://example.com",
    "bom\u{feff}x",
    "nul\u{0}x",
    "a\u{2028}b",
    "emoji \u{1f642}",
    "trailing\\",
];

/// Realistic cards, each in a form the editor must keep: name, text.
const REALISTIC: [(&str, &str); 9] = [
    (
        "comments and unknown keys",
        "---\n# Model card for the base release\nlicense: mit\n\n# Training\nlanguage:\n- en\nx_custom: keep me\nmodel-index:\n- name: demo\n  results: []\n---\n# Demo\n",
    ),
    (
        "quoted keys and flow lists",
        "---\n\"license\": mit\n'library_name': transformers\ndatasets: [a, b]\n---\nbody\n",
    ),
    (
        "block scalar and key",
        "---\nlicense_name: |\n  Custom terms\n  apply here.\n\nlicense_link: https://example.com/terms\n---\nbody\n",
    ),
    (
        "block lists in both styles",
        "---\ntags:\n  - one\n  - two\nbase_model: [x/y]\nmetrics:\n- accuracy\n---\nbody\n",
    ),
    (
        "crlf",
        "---\r\nlicense: mit\r\ntags:\r\n- a\r\n---\r\n# Title\r\n",
    ),
    ("bom", "\u{feff}---\nlicense: mit\n---\nbody\n"),
    ("closing dots", "---\nlicense: mit\n...\n# Title\n"),
    ("no front matter", "# Title\n\nText with --- inside\n"),
    (
        "only comments and an empty block",
        "---\n# nothing yet\n---\nbody\n",
    ),
];

#[test]
fn realistic_cards_keep_what_the_editor_has_no_field_for() {
    let text = REALISTIC[0].1;
    let out = done(text, |f| {
        f.license = "apache-2.0".to_string();
        f.tags = strings(&["a"]);
    });
    for keep in [
        "# Model card for the base release",
        "# Training",
        "x_custom: keep me",
        "model-index:\n- name: demo\n  results: []\n",
        "license: apache-2.0\n",
        "tags:\n- a\n",
    ] {
        assert!(out.contains(keep), "missing {keep:?} in {out}");
    }
    assert_eq!(fields_of(&out).license, "apache-2.0");
}

#[test]
fn quoted_keys_and_flow_lists_are_rewritten_or_kept() {
    let text = REALISTIC[1].1;
    let out = done(text, |f| {
        f.license = "apache-2.0".to_string();
        f.datasets = strings(&["c"]);
    });
    assert_eq!(
        out,
        "---\nlicense: apache-2.0\n'library_name': transformers\ndatasets:\n- c\n---\nbody\n"
    );
}

#[test]
fn realistic_cards_take_one_change_each_and_read_back() {
    for (name, text) in REALISTIC {
        let out = done(text, |f| f.pipeline_tag = "text-classification".to_string());
        assert_eq!(
            fields_of(&out).pipeline_tag,
            "text-classification",
            "card {name}"
        );
        assert_eq!(
            parse_card(&out).body,
            parse_card(text).body,
            "body of card {name}"
        );
    }
}

#[test]
fn results_and_unknown_keys_survive_an_edit() {
    let text = REALISTIC[0].1;
    let before: CardMeta = parse_card(text).meta;
    let out = done(text, |f| f.license_name = "Other".to_string());
    let after = parse_card(&out).meta;
    assert_eq!(after.results, before.results);
    assert_eq!(after.unknown_keys, before.unknown_keys);
}
