// SPDX-License-Identifier: Apache-2.0
//! Tests of editing a card in place.

use std::collections::HashSet;

use proptest::prelude::*;

mod tables;

use super::edit::{apply_fields, split_card};
use super::parse_card;
use crate::wire_card::{CardFields, CardProblem};

/// A card with a license and a body, in the plain block style.
const BASE: &str = "---\nlicense: mit\n---\nbody\n";

/// Applies `change` to the fields of `text` and returns the result of the edit.
fn apply(text: &str, change: impl FnOnce(&mut CardFields)) -> Result<String, Vec<CardProblem>> {
    let card = parse_card(text);
    let mut fields = CardFields::from(&card.meta);
    change(&mut fields);
    apply_fields(text, &fields, &card.body)
}

/// The edited text, panicking when the edit reports problems.
fn done(text: &str, change: impl FnOnce(&mut CardFields)) -> String {
    apply(text, change).unwrap_or_else(|problems| panic!("unexpected problems: {problems:?}"))
}

/// The problems of an edit, panicking when the edit succeeds.
fn refused(text: &str, change: impl FnOnce(&mut CardFields)) -> Vec<CardProblem> {
    match apply(text, change) {
        Ok(out) => panic!("expected problems, got {out:?}"),
        Err(problems) => problems,
    }
}

/// The fields read back from `text`.
fn fields_of(text: &str) -> CardFields {
    CardFields::from(&parse_card(text).meta)
}

fn problem(field: &str, message: &str) -> CardProblem {
    CardProblem {
        field: field.to_string(),
        message: message.to_string(),
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_string()).collect()
}

#[test]
fn split_card_gives_yaml_and_body() {
    assert_eq!(split_card(BASE), (Some("license: mit\n"), "body\n"));
    assert_eq!(split_card("# T\n"), (None, "# T\n"));
}

#[test]
fn changed_value_is_replaced_in_place_and_comments_stay() {
    let text = "---\n# about\nlicense: mit # keep\ntags:\n- a\n- b\nx_custom: 1\n---\nbody\n";
    let out = done(text, |f| f.tags = strings(&["z"]));
    assert_eq!(
        out,
        "---\n# about\nlicense: mit # keep\ntags:\n- z\nx_custom: 1\n---\nbody\n"
    );
}

#[test]
fn emptied_value_is_removed_with_its_block_list() {
    let text = "---\ntags:\n- a\n- b\n- c\nlicense: mit\n---\nb";
    let out = done(text, |f| f.tags.clear());
    assert_eq!(out, "---\nlicense: mit\n---\nb");
}

#[test]
fn block_scalar_is_replaced_completely() {
    let text = "---\nlicense_name: |\n  line one\n  line two\nlibrary_name: x\n---\nbody";
    let out = done(text, |f| f.license_name = "Plain".to_string());
    assert_eq!(out, "---\nlicense_name: Plain\nlibrary_name: x\n---\nbody");
}

#[test]
fn new_keys_follow_the_last_key_in_struct_order() {
    let out = done(BASE, |f| {
        f.tags = strings(&["a"]);
        f.pipeline_tag = "text-generation".to_string();
        f.library_name = "transformers".to_string();
    });
    assert_eq!(
        out,
        "---\nlicense: mit\nlibrary_name: transformers\npipeline_tag: text-generation\ntags:\n- a\n---\nbody\n"
    );
}

#[test]
fn card_without_front_matter_gets_a_block_only_when_a_field_is_set() {
    let text = "# Title\n\nText\n";
    assert_eq!(done(text, |_| {}), text);
    let out = done(text, |f| f.tags = strings(&["a", "b"]));
    assert_eq!(out, "---\ntags:\n- a\n- b\n---\n# Title\n\nText\n");
}

#[test]
fn block_left_empty_is_removed() {
    assert_eq!(
        done("---\nlicense: mit\n---\nbody", |f| f.license.clear()),
        "body"
    );
}

#[test]
fn comment_only_block_is_kept_when_a_field_is_removed() {
    let text = "---\n# nothing yet\nlicense: mit\n---\nbody";
    let out = done(text, |f| f.license.clear());
    assert_eq!(out, "---\n# nothing yet\n---\nbody");
}

#[test]
fn empty_block_gets_the_new_field() {
    let out = done("---\n---\nbody", |f| f.license = "mit".to_string());
    assert_eq!(out, "---\nlicense: mit\n---\nbody");
}

#[test]
fn unchanged_field_is_not_touched_even_when_the_file_value_is_invalid() {
    let text = "---\nlicense: not a license!\nlibrary_name: x\n---\nbody";
    let out = done(text, |f| f.library_name = "zz".to_string());
    assert_eq!(
        out,
        "---\nlicense: not a license!\nlibrary_name: zz\n---\nbody"
    );
}

#[test]
fn invalid_values_give_one_problem_each_with_the_parser_reason() {
    let problems = refused(BASE, |f| {
        f.license = "bad license!".to_string();
        f.license_link = "javascript:alert(1)".to_string();
        f.tags = vec!["ok".to_string(), "x".repeat(513)];
    });
    assert_eq!(
        problems,
        vec![
            problem(
                "license",
                "must be 1 to 64 letters, digits, '.', '+' or '-'"
            ),
            problem(
                "license_link",
                "must start with http:// or https://, or be a relative path without ':'"
            ),
            problem("tags", "value is longer than 512 characters"),
        ]
    );
}

#[test]
fn too_many_list_entries_are_refused() {
    let items: Vec<String> = (0..257).map(|n| format!("t{n}")).collect();
    let problems = refused(BASE, |f| f.tags = items);
    assert_eq!(problems, vec![problem("tags", "more than 256 entries")]);
}

#[test]
fn values_are_trimmed_blank_entries_dropped_and_repeats_kept_once() {
    let out = done(BASE, |f| {
        f.license_name = "  Custom  ".to_string();
        f.tags = strings(&[" a ", "", "b", "a", "   "]);
    });
    let fields = fields_of(&out);
    assert_eq!(fields.license_name, "Custom");
    assert_eq!(fields.tags, strings(&["a", "b"]));
}

#[test]
fn one_element_list_is_written_as_a_block_list() {
    let out = done(BASE, |f| f.datasets = strings(&["squad"]));
    assert!(out.contains("datasets:\n- squad\n"), "{out}");
}

#[test]
fn crlf_text_stays_crlf_and_lf_text_stays_lf() {
    let text = "---\r\nlicense: mit\r\ntags:\r\n- a\r\n---\r\n# Title\r\n";
    let out = done(text, |f| f.tags = strings(&["b"]));
    assert_eq!(
        out,
        "---\r\nlicense: mit\r\ntags:\r\n- b\r\n---\r\n# Title\r\n"
    );
    let body_crlf = done(BASE, |f| f.tags = strings(&["c"]));
    assert!(!body_crlf.contains('\r'), "{body_crlf:?}");
}

#[test]
fn crlf_body_given_with_lf_is_written_with_crlf() {
    let text = "---\r\nlicense: mit\r\n---\r\nline\r\n";
    let fields = fields_of(text);
    let out = apply_fields(text, &fields, "one\ntwo\n").expect("edit");
    assert_eq!(out, "---\r\nlicense: mit\r\n---\r\none\r\ntwo\r\n");
}

#[test]
fn byte_order_mark_is_kept() {
    let text = "\u{feff}---\nlicense: mit\n---\nbody";
    let out = done(text, |f| f.license = "apache-2.0".to_string());
    assert_eq!(out, "\u{feff}---\nlicense: apache-2.0\n---\nbody");
    let plain = done("\u{feff}# T\n", |f| f.tags = strings(&["a"]));
    assert_eq!(plain, "\u{feff}---\ntags:\n- a\n---\n# T\n");
}

#[test]
fn closing_dots_are_kept() {
    let text = "---\nlicense: mit\n...\n# Title\n";
    let out = done(text, |f| f.library_name = "x".to_string());
    assert_eq!(out, "---\nlicense: mit\nlibrary_name: x\n...\n# Title\n");
}

#[test]
fn front_matter_the_form_cannot_edit_is_one_problem() {
    let cases = [
        "---\n{license: mit}\n---\nbody",
        "---\nlicense_name: &a Foo\n---\nbody",
        "---\nlicense: [\n---\nbody",
        "---\n- license\n---\nbody",
        "---\nlicense_name: !!str Foo\n---\nbody",
    ];
    for text in cases {
        let problems = refused(text, |f| f.tags = strings(&["a"]));
        assert_eq!(problems.len(), 1, "{text}");
        assert_eq!(problems[0].field, "front_matter", "{text}");
    }
}

#[test]
fn front_matter_over_the_size_limit_is_refused() {
    let big = format!("---\nx_big: {}\n---\nbody", "a".repeat(64 * 1024));
    let problems = refused(&big, |f| f.license = "mit".to_string());
    assert_eq!(problems[0].field, "front_matter");
}

/// Known fields with a value normalized the way the editor writes it.
fn normalized(fields: &CardFields) -> CardFields {
    CardFields {
        license: fields.license.trim().to_string(),
        license_name: fields.license_name.trim().to_string(),
        license_link: fields.license_link.trim().to_string(),
        library_name: fields.library_name.trim().to_string(),
        pipeline_tag: fields.pipeline_tag.trim().to_string(),
        language: normalized_list(&fields.language),
        tags: normalized_list(&fields.tags),
        base_model: normalized_list(&fields.base_model),
        datasets: normalized_list(&fields.datasets),
        metrics: normalized_list(&fields.metrics),
    }
}

fn normalized_list(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    items
        .iter()
        .map(|item| item.trim())
        .filter(|item| !item.is_empty() && seen.insert(*item))
        .map(str::to_string)
        .collect()
}

fn any_text() -> impl Strategy<Value = String> {
    any::<String>()
}

fn license_text() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => Just(String::new()),
        3 => "[A-Za-z0-9.+ -]{0,20}",
        1 => any_text(),
    ]
}

fn any_list() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(any_text(), 0..6)
}

fn any_fields() -> impl Strategy<Value = CardFields> {
    let lists = prop::array::uniform5(any_list());
    let texts = prop::array::uniform3(any_text());
    (license_text(), license_text(), texts, lists).prop_map(|(license, link, texts, lists)| {
        let [license_name, library_name, pipeline_tag] = texts;
        let [language, tags, base_model, datasets, metrics] = lists;
        CardFields {
            license,
            license_name,
            license_link: link,
            library_name,
            pipeline_tag,
            language,
            tags,
            base_model,
            datasets,
            metrics,
        }
    })
}

proptest! {
    #[test]
    fn any_text_and_fields_never_panic(
        fields in any_fields(),
        body in any_text(),
        text in prop_oneof![Just(String::new()), Just(BASE.to_string()), any_text()],
    ) {
        let _ = apply_fields(&text, &fields, &body);
    }

    #[test]
    fn what_is_returned_parses_back_to_the_wanted_fields(fields in any_fields()) {
        if let Ok(out) = apply_fields("", &fields, "body") {
            let card = parse_card(&out);
            prop_assert_eq!(CardFields::from(&card.meta), normalized(&fields));
            prop_assert_eq!(card.body, "body");
        }
    }
}
