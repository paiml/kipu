// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the parent module.

use proptest::prelude::*;

use super::*;

/// Parses a card whose front matter is `yaml` and whose body is `body`.
fn card_of(yaml: &str) -> Card {
    parse_card(&format!("---\n{yaml}\n---\nbody"))
}

fn has_warning(card: &Card, needle: &str) -> bool {
    card.warnings.iter().any(|w| w.contains(needle))
}

fn field_problem(key: &str, reason: &str) -> String {
    format!("field \"{key}\" could not be read: {reason}")
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn text_without_front_matter_is_the_body() {
    let card = parse_card("# Title\n\nText\n");
    assert_eq!(card.body, "# Title\n\nText\n");
    assert_eq!(card.meta, CardMeta::default());
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn empty_text_is_an_empty_body() {
    let card = parse_card("");
    assert_eq!(card, Card::default());
}

#[test]
fn bom_before_the_fence_is_skipped() {
    let card = parse_card("\u{feff}---\nlicense: mit\n---\nbody");
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.body, "body");
}

#[test]
fn bom_without_front_matter_stays_in_the_body() {
    let text = "\u{feff}# Title\n";
    let card = parse_card(text);
    assert_eq!(card.body, text);
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn crlf_lines_open_close_and_keep_the_body_bytes() {
    let card = parse_card("---\r\nlicense: mit\r\n---\r\nbody\r\n");
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.body, "body\r\n");
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn dots_close_the_front_matter() {
    let card = parse_card("---\nlicense: mit\n...\nbody");
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.body, "body");
}

#[test]
fn closing_line_must_be_exact() {
    let card = parse_card("---\nlicense: mit\n--- x\n---\nbody");
    assert_eq!(card.body, "body");
}

#[test]
fn unterminated_fence_is_not_front_matter() {
    let text = "---\nlicense: mit\nbody";
    let card = parse_card(text);
    assert_eq!(card.body, text);
    assert_eq!(card.meta, CardMeta::default());
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn fence_at_end_of_text_is_not_front_matter() {
    let card = parse_card("---");
    assert_eq!(card.body, "---");
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn opening_line_must_be_exact() {
    let text = "--- \nlicense: mit\n---\nbody";
    let card = parse_card(text);
    assert_eq!(card.body, text);
    assert_eq!(card.meta, CardMeta::default());
}

#[test]
fn empty_front_matter_has_no_warnings() {
    let card = parse_card("---\n---\nbody");
    assert_eq!(card.body, "body");
    assert_eq!(card.meta, CardMeta::default());
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn comment_only_front_matter_has_no_warnings() {
    let card = card_of("# nothing here");
    assert_eq!(card.meta, CardMeta::default());
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn known_text_fields_read_their_values() {
    let card = card_of(
        "license: apache-2.0\nlicense_name: Apache License 2.0\n\
         license_link: https://example.test/LICENSE\nlibrary_name: transformers\n\
         pipeline_tag: text-generation",
    );
    assert_eq!(card.meta.license.as_deref(), Some("apache-2.0"));
    assert_eq!(
        card.meta.license_name.as_deref(),
        Some("Apache License 2.0")
    );
    assert_eq!(
        card.meta.license_link.as_deref(),
        Some("https://example.test/LICENSE")
    );
    assert_eq!(card.meta.library_name.as_deref(), Some("transformers"));
    assert_eq!(card.meta.pipeline_tag.as_deref(), Some("text-generation"));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn text_fields_accept_integers_and_keep_float_text() {
    let card = card_of("library_name: 2\npipeline_tag: 1.10");
    assert_eq!(card.meta.library_name.as_deref(), Some("2"));
    assert_eq!(card.meta.pipeline_tag.as_deref(), Some("1.10"));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn text_fields_reject_wrong_shapes() {
    for value in ["[mit]", "{a: 1}", "true", "~", ""] {
        let card = card_of(&format!("library_name: {value}"));
        assert_eq!(card.meta.library_name, None, "{value}");
        assert!(
            has_warning(
                &card,
                &field_problem("library_name", "must be a string, integer or float")
            ),
            "{value}: {:?}",
            card.warnings
        );
    }
}

#[test]
fn license_must_be_an_spdx_shaped_token() {
    let ok = "A".repeat(64);
    let card = card_of(&format!("license: {ok}"));
    assert_eq!(card.meta.license.as_deref(), Some(ok.as_str()));
    assert_eq!(card.warnings.len(), 0);

    for value in ["'GPL 2'", "'a/b'", "''", "'é'", "'x&y'", "'x:y'"] {
        let card = card_of(&format!("license: {value}"));
        assert_eq!(card.meta.license, None, "{value}");
        assert!(
            has_warning(&card, "field \"license\" could not be read"),
            "{value}"
        );
    }

    let too_long = "A".repeat(65);
    let card = card_of(&format!("license: {too_long}"));
    assert_eq!(card.meta.license, None);
    assert_eq!(card.warnings.len(), 1);
}

#[test]
fn license_link_accepts_http_and_relative_paths() {
    for value in [
        "http://example.test/a",
        "https://example.test/a",
        "LICENSE.md",
        "docs/LICENSE",
    ] {
        let card = card_of(&format!("license_link: {value}"));
        assert_eq!(card.meta.license_link.as_deref(), Some(value), "{value}");
        assert!(card.warnings.is_empty(), "{value}");
    }
}

#[test]
fn license_link_rejects_other_schemes_and_protocol_relative() {
    for value in [
        "'ftp://example.test/a'",
        "'javascript:alert(1)'",
        "'//evil.example/x'",
        "'data:text/html,x'",
        "''",
    ] {
        let card = card_of(&format!("license_link: {value}"));
        assert_eq!(card.meta.license_link, None, "{value}");
        assert!(
            has_warning(&card, "field \"license_link\" could not be read"),
            "{value}"
        );
    }
}

#[test]
fn list_fields_read_lists_of_scalars() {
    let card = card_of(
        "language: [en, fr]\ntags: [a, 2, 1.5]\nbase_model: [acme/x]\ndatasets: [wiki]\nmetrics: [acc]",
    );
    assert_eq!(card.meta.language, strings(&["en", "fr"]));
    assert_eq!(card.meta.tags, strings(&["a", "2", "1.5"]));
    assert_eq!(card.meta.base_model, strings(&["acme/x"]));
    assert_eq!(card.meta.datasets, strings(&["wiki"]));
    assert_eq!(card.meta.metrics, strings(&["acc"]));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn list_fields_accept_one_scalar_as_a_list_of_one() {
    let card = card_of("language: en\ntags: 3\nbase_model: acme/x\ndatasets: wiki\nmetrics: acc");
    assert_eq!(card.meta.language, strings(&["en"]));
    assert_eq!(card.meta.tags, strings(&["3"]));
    assert_eq!(card.meta.base_model, strings(&["acme/x"]));
    assert_eq!(card.meta.datasets, strings(&["wiki"]));
    assert_eq!(card.meta.metrics, strings(&["acc"]));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn empty_list_is_an_empty_field_without_warning() {
    let card = card_of("tags: []");
    assert_eq!(card.meta.tags.len(), 0);
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn list_fields_skip_the_whole_field_on_a_wrong_shape() {
    let cases = [
        ("tags: {a: b}", "must be a string, integer or float"),
        ("tags: [a, [b]]", "must be a string, integer or float"),
        ("tags: [a, true]", "must be a string, integer or float"),
        ("tags: [a, ~]", "must be a string, integer or float"),
        ("tags: [a, {b: c}]", "must be a string, integer or float"),
    ];
    for (yaml, reason) in cases {
        let card = card_of(yaml);
        assert!(card.meta.tags.is_empty(), "{yaml}");
        assert!(has_warning(&card, &field_problem("tags", reason)), "{yaml}");
    }
}

#[test]
fn every_list_field_gets_the_same_checks() {
    for key in ["language", "tags", "base_model", "datasets", "metrics"] {
        let card = card_of(&format!("{key}: [a, [b]]"));
        assert_eq!(card.warnings.len(), 1, "{key}");
        assert!(
            has_warning(
                &card,
                &field_problem(key, "must be a string, integer or float")
            ),
            "{key}"
        );
    }
}

#[test]
fn text_value_at_the_limit_is_kept_and_one_over_is_skipped() {
    let at_limit = "a".repeat(512);
    let card = card_of(&format!("library_name: {at_limit}"));
    assert_eq!(card.meta.library_name.as_deref(), Some(at_limit.as_str()));
    assert_eq!(card.warnings.len(), 0);

    let over = "a".repeat(513);
    let card = card_of(&format!("library_name: {over}"));
    assert_eq!(card.meta.library_name, None);
    assert!(has_warning(
        &card,
        &field_problem("library_name", "value is longer than 512 characters")
    ));
}

#[test]
fn text_limit_counts_characters_not_bytes() {
    let at_limit = "é".repeat(512);
    let card = card_of(&format!("library_name: {at_limit}"));
    assert_eq!(card.meta.library_name.as_deref(), Some(at_limit.as_str()));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn long_list_entry_is_dropped_and_the_rest_kept() {
    let long = "b".repeat(600);
    let card = card_of(&format!("tags: [ok, {long}, fine]"));
    assert_eq!(card.meta.tags, strings(&["ok", "fine"]));
    assert!(has_warning(
        &card,
        &field_problem("tags", "value is longer than 512 characters")
    ));
}

#[test]
fn list_keeps_the_first_256_entries_and_warns_once() {
    let items: Vec<String> = (0..300).map(|i| format!("t{i}")).collect();
    let card = card_of(&format!("tags: [{}]", items.join(", ")));
    assert_eq!(card.meta.tags.len(), 256);
    assert_eq!(card.meta.tags.last().map(String::as_str), Some("t255"));
    assert!(has_warning(
        &card,
        &field_problem("tags", "more than 256 entries, the rest were dropped")
    ));
    assert_eq!(card.warnings.len(), 1);
}

#[test]
fn unknown_keys_are_sorted_and_not_read() {
    let card = card_of("zeta: 1\nalpha: [x]\nmid: {a: b}\nlicense: mit");
    assert_eq!(card.meta.unknown_keys, strings(&["alpha", "mid", "zeta"]));
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn unknown_keys_are_capped_at_one_hundred_in_sorted_order() {
    let lines: Vec<String> = (0..120).rev().map(|i| format!("k{i:03}: 1")).collect();
    let card = card_of(&lines.join("\n"));
    assert_eq!(card.meta.unknown_keys.len(), 100);
    assert_eq!(
        card.meta.unknown_keys.first().map(String::as_str),
        Some("k000")
    );
    assert_eq!(
        card.meta.unknown_keys.last().map(String::as_str),
        Some("k099")
    );
}

#[test]
fn unknown_key_names_are_cut_to_64_characters() {
    let long = "n".repeat(80);
    let card = card_of(&format!("{long}: 1"));
    assert_eq!(card.meta.unknown_keys, vec!["n".repeat(64)]);
}

#[test]
fn model_index_flattens_one_result_per_metric() {
    let card = card_of(
        "model-index:\n  - name: m\n    results:\n      - task: {type: text-generation, name: Text Gen}\n        dataset: {name: wiki, type: wiki-type}\n        metrics:\n          - {type: acc, value: 0.91}\n          - {name: f1, value: 0.50}",
    );
    assert_eq!(
        card.meta.results,
        vec![
            EvalResult {
                task: "Text Gen".into(),
                dataset: "wiki".into(),
                metric: "acc".into(),
                value: "0.91".into(),
            },
            EvalResult {
                task: "Text Gen".into(),
                dataset: "wiki".into(),
                metric: "f1".into(),
                value: "0.50".into(),
            },
        ]
    );
    assert_eq!(card.warnings.len(), 0);
    assert_eq!(card.meta.unknown_keys.len(), 0);
}

#[test]
fn model_index_missing_parts_become_empty_strings() {
    let card = card_of(
        "model-index:\n  - results:\n      - dataset: {type: wiki-type}\n        metrics:\n          - {name: acc, value: 1}",
    );
    assert_eq!(card.meta.results.len(), 1);
    let result = &card.meta.results[0];
    assert_eq!(result.task, "");
    assert_eq!(result.dataset, "wiki-type");
    assert_eq!(result.metric, "acc");
    assert_eq!(result.value, "1");
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn model_index_without_results_has_no_results() {
    let card = card_of("model-index:\n  - name: m");
    assert_eq!(card.meta.results.len(), 0);
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn model_index_metric_without_value_is_skipped_with_one_warning() {
    let card = card_of(
        "model-index:\n  - results:\n      - task: {name: t}\n        dataset: {name: d}\n        metrics:\n          - {name: acc}\n          - {value: 2}\n          - {type: f1, value: 0.5}",
    );
    assert_eq!(card.meta.results.len(), 1);
    assert_eq!(card.meta.results[0].metric, "f1");
    assert_eq!(card.warnings.len(), 1);
    assert!(has_warning(
        &card,
        &field_problem(
            "model-index",
            "a metric has no name or value and was skipped"
        )
    ));
}

#[test]
fn model_index_wrong_shapes_warn_once_and_keep_what_is_valid() {
    let cases = [
        "model-index: nope",
        "model-index: [nope]",
        "model-index:\n  - results: nope",
        "model-index:\n  - results: [nope]",
        "model-index:\n  - results:\n      - task: nope\n        metrics: [{name: a, value: 1}]",
        "model-index:\n  - results:\n      - metrics: nope",
        "model-index:\n  - results:\n      - metrics: [nope]",
    ];
    for yaml in cases {
        let card = card_of(yaml);
        assert_eq!(card.warnings.len(), 1, "{yaml}: {:?}", card.warnings);
        assert!(
            has_warning(&card, "field \"model-index\" could not be read"),
            "{yaml}"
        );
    }
}

#[test]
fn model_index_keeps_results_before_a_bad_one() {
    let card = card_of(
        "model-index:\n  - results:\n      - task: {name: t}\n        dataset: {name: d}\n        metrics: [{name: acc, value: 1}]\n      - nope",
    );
    assert_eq!(card.meta.results.len(), 1);
    assert!(has_warning(
        &card,
        &field_problem("model-index", "each result must be a mapping")
    ));
}

#[test]
fn model_index_caps_results_at_two_hundred() {
    let metrics: Vec<String> = (0..201)
        .map(|i| format!("{{name: m{i}, value: {i}}}"))
        .collect();
    let card = card_of(&format!(
        "model-index:\n  - results:\n      - task: {{name: t}}\n        dataset: {{name: d}}\n        metrics: [{}]",
        metrics.join(", ")
    ));
    assert_eq!(card.meta.results.len(), 200);
    assert!(has_warning(
        &card,
        &field_problem(
            "model-index",
            "more than 200 results, the rest were dropped"
        )
    ));
    assert_eq!(card.warnings.len(), 1);
}

#[test]
fn invalid_yaml_leaves_meta_empty_and_keeps_the_body() {
    let card = parse_card("---\nlicense: [mit\n---\nbody");
    assert_eq!(card.meta, CardMeta::default());
    assert_eq!(card.body, "body");
    assert_eq!(card.warnings.len(), 1);
    assert!(card.warnings[0].starts_with("front matter is not valid YAML: "));
}

#[test]
fn top_level_that_is_not_a_mapping_is_invalid() {
    for yaml in ["- a", "just text", "42", "~"] {
        let card = card_of(yaml);
        assert_eq!(card.meta, CardMeta::default(), "{yaml}");
        assert_eq!(card.body, "body", "{yaml}");
        assert!(
            has_warning(
                &card,
                "front matter is not valid YAML: top level is not a mapping"
            ),
            "{yaml}"
        );
    }
}

#[test]
fn duplicate_keys_are_invalid_yaml() {
    let card = card_of("license: mit\nlicense: apache-2.0");
    assert_eq!(card.meta, CardMeta::default());
    assert!(has_warning(&card, "front matter is not valid YAML: "));
}

#[test]
fn more_than_one_document_is_invalid() {
    let card = parse_card("---\na: 1\n--- x\nb: 2\n---\nbody");
    assert_eq!(card.meta, CardMeta::default());
    assert!(has_warning(&card, "front matter is not valid YAML: "));
}

#[test]
fn non_string_top_level_keys_are_ignored_with_a_warning() {
    let card = card_of("1: x\nlicense: mit");
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.meta.unknown_keys.len(), 0);
    assert_eq!(card.warnings, vec![WARNING_KEY.to_string()]);
}

#[test]
fn anchors_without_aliases_are_plain_values() {
    let card = card_of("license: &x mit");
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn alias_values_are_wrong_shapes_and_other_keys_still_load() {
    let card = card_of("license: &l mit\nlibrary_name: *l\ntags: &t [a]\nlanguage: *t");
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.meta.library_name, None);
    assert_eq!(card.meta.language.len(), 0);
    assert_eq!(card.meta.tags, strings(&["a"]));
    assert!(has_warning(
        &card,
        &field_problem("library_name", "aliases and tags are not allowed")
    ));
    assert!(has_warning(
        &card,
        &field_problem("language", "aliases and tags are not allowed")
    ));
    assert_eq!(card.warnings.len(), 2);
}

#[test]
fn alias_to_a_mapping_is_not_a_model_index_list() {
    let card = card_of("base: &b {x: 1}\nmodel-index: *b");
    assert_eq!(card.meta.results.len(), 0);
    assert!(has_warning(
        &card,
        &field_problem("model-index", "must be a list of models")
    ));
}

#[test]
fn alias_inside_model_index_is_a_wrong_shape() {
    let card = card_of(
        "base: &b {name: t}\nmodel-index:\n  - results:\n      - task: *b\n        dataset: {name: d}\n        metrics: [{name: acc, value: 1}]",
    );
    assert_eq!(card.meta.results.len(), 1);
    assert_eq!(card.meta.results[0].task, "");
    assert!(has_warning(
        &card,
        &field_problem("model-index", "task and dataset must be mappings")
    ));
}

#[test]
fn tagged_values_are_wrong_shapes() {
    let cases = [
        "license: !!str mit",
        "library_name: !foo x",
        "pipeline_tag: !!float 1.10",
        "tags: !!seq [a]",
        "tags: !foo [a]",
        "language: !!str en",
    ];
    for yaml in cases {
        let card = card_of(yaml);
        assert!(
            has_warning(&card, "aliases and tags are not allowed"),
            "{yaml}: {:?}",
            card.warnings
        );
        assert_eq!(card.meta, CardMeta::default(), "{yaml}");
    }
}

#[test]
fn tagged_entry_in_a_list_skips_the_list() {
    let card = card_of("tags: [a, !!str b]");
    assert_eq!(card.meta.tags.len(), 0);
    assert!(has_warning(
        &card,
        &field_problem("tags", "aliases and tags are not allowed")
    ));
}

#[test]
fn oversized_front_matter_is_ignored_with_a_warning() {
    let yaml = format!("license: mit\n#{}", "x".repeat(70_000));
    let card = parse_card(&format!("---\n{yaml}\n---\nbody"));
    assert_eq!(card.meta, CardMeta::default());
    assert_eq!(card.body, "body");
    assert_eq!(card.warnings, vec![WARNING_TOO_LARGE.to_string()]);
}

#[test]
fn front_matter_of_exactly_64_kib_is_parsed() {
    // The filler is comment text, so the document stays valid YAML.
    let fixed = "license: mit\n#";
    let yaml = format!(
        "{fixed}{}",
        "x".repeat(FRONT_MATTER_LIMIT - fixed.len() - 1)
    );
    // The parsed block includes the newline before the closing fence.
    assert_eq!(yaml.len() + 1, FRONT_MATTER_LIMIT);
    let card = parse_card(&format!("---\n{yaml}\n---\nbody"));
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.warnings.len(), 0);
}

#[test]
fn deeply_nested_front_matter_is_invalid_not_a_crash() {
    // Deep enough to hit the parser's recursion limit, and under the 64 KiB limit.
    let yaml = format!("a: {}{}", "[".repeat(30_000), "]".repeat(30_000));
    let card = card_of(&yaml);
    assert_eq!(card.meta, CardMeta::default());
    assert!(has_warning(&card, "front matter is not valid YAML: "));
}

#[test]
fn alias_expansion_bomb_is_invalid_not_a_crash() {
    let mut lines = vec!["a0: &a0 [x, x, x, x, x, x, x, x, x]".to_string()];
    for i in 1..10 {
        let items = vec![format!("*a{}", i - 1); 9].join(", ");
        lines.push(format!("a{i}: &a{i} [{items}]"));
    }
    let card = card_of(&lines.join("\n"));
    assert_eq!(card.meta, CardMeta::default());
    assert!(has_warning(&card, "front matter is not valid YAML: "));
}

#[test]
fn parse_model_ref_accepts_valid_references_and_folds_the_namespace() {
    let cases: [(&str, Option<(&str, &str)>); 6] = [
        ("acme/bert", Some(("acme", "bert"))),
        ("ACME/BERT", Some(("acme", "BERT"))),
        ("team-42/my_model.v1", Some(("team-42", "my_model.v1"))),
        ("ab/x", Some(("ab", "x"))),
        ("9lives/a", Some(("9lives", "a"))),
        ("acme/a-b.c", Some(("acme", "a-b.c"))),
    ];
    for (text, expected) in cases {
        let expected = expected.map(|(ns, name)| (ns.to_string(), name.to_string()));
        assert_eq!(parse_model_ref(text), expected, "{text}");
    }
}

#[test]
fn parse_model_ref_refuses_everything_else() {
    let cases = [
        "acme",
        "",
        "/bert",
        "acme/",
        "acme/bert/x",
        "acme//bert",
        "a/bert",
        "api/bert",
        "acme/..",
        "acme/.git",
        "acme/bert.git",
        "acme/be rt",
        "acme/bert\n",
        "acme/bert\\x",
        "https://huggingface.co/acme/bert",
        "acme:/bert",
        "ac\u{e9}/bert",
        "acme/b\u{e9}rt",
        "acme /bert",
        "acme/bert?x=1",
    ];
    for text in cases {
        assert_eq!(parse_model_ref(text), None, "{text:?}");
    }
}

#[test]
fn span_offsets_are_characters_so_multibyte_text_reads_correctly() {
    let card = parse_card("---\nlibrary_name: ñandú\npipeline_tag: 2.50\nlicense: mit\n---\nbody");
    assert_eq!(card.meta.library_name.as_deref(), Some("ñandú"));
    assert_eq!(card.meta.pipeline_tag.as_deref(), Some("2.50"));
    assert_eq!(card.meta.license.as_deref(), Some("mit"));
    assert_eq!(card.warnings.len(), 0);
}

/// Generates text that often starts with a fence, so the YAML path runs.
fn fenced_soup() -> impl Strategy<Value = String> {
    let line = "[a-z:\\-\\[\\]{} *&!'\"#.,0-9]{0,30}";
    prop_oneof![
        ".{0,200}",
        (
            "(---|--- x)\n",
            proptest::collection::vec(line, 0..6),
            "(---|\\.\\.\\.)\n?",
            ".{0,40}"
        )
            .prop_map(|(open, lines, close, tail)| {
                format!("{open}{}\n{close}{tail}", lines.join("\n"))
            }),
    ]
}

proptest! {
    #[test]
    fn arbitrary_text_never_panics_and_body_is_a_suffix(text in fenced_soup()) {
        let card = parse_card(&text);
        prop_assert!(text.ends_with(&card.body));
    }

    #[test]
    fn arbitrary_model_refs_never_panic(text in ".{0,40}") {
        let _ = parse_model_ref(&text);
    }
}
