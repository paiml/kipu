// SPDX-License-Identifier: Apache-2.0
//! Tests for the card Markdown renderer: conversion, the sanitizer allow-list, relative URL
//! resolution, code blocks and robustness on hostile or very large input.

use super::*;

/// Base path of the card under test: the root of revision `main` of `acme/bert`.
const BASE: &str = "/models/acme/bert/resolve/main/";

/// Converts Markdown with the test base path.
fn render(markdown: &str) -> String {
    render_card_html(markdown, BASE)
}

/// Asserts that a hostile fragment disappears from the output, and that the page would not run it.
fn assert_removed(markdown: &str, forbidden: &[&str]) {
    let out = render(markdown);
    for needle in forbidden {
        assert!(!out.contains(needle), "{needle} survived in {out}");
    }
}

#[test]
fn headings_and_paragraphs_convert() {
    let out = render("# Title\n\nSome *text*.");
    assert!(out.contains("<h1>Title</h1>"), "{out}");
    assert!(out.contains("<p>Some <em>text</em>.</p>"), "{out}");
}

#[test]
fn tables_keep_their_cells() {
    let out = render("| a | b |\n|---|---|\n| 1 | 2 |\n");
    assert!(out.contains("<table>"), "{out}");
    assert!(out.contains("<th>a</th>"), "{out}");
    assert!(out.contains("<td>2</td>"), "{out}");
}

#[test]
fn task_list_boxes_are_kept_and_disabled() {
    let out = render("- [x] done\n- [ ] todo\n");
    assert_eq!(out.matches("type=\"checkbox\"").count(), 2, "{out}");
    assert_eq!(out.matches("disabled=\"\"").count(), 2, "{out}");
    assert_eq!(out.matches("checked=\"\"").count(), 1, "{out}");
    assert!(!out.contains("<form"), "{out}");
}

#[test]
fn raw_checkbox_inputs_are_forced_to_disabled_checkboxes() {
    let out = render("<input type=\"text\" name=\"q\">");
    assert!(out.contains("type=\"checkbox\""), "{out}");
    assert!(out.contains("disabled=\"\""), "{out}");
    assert!(!out.contains("type=\"text\""), "{out}");
    assert!(!out.contains("name=\"q\""), "{out}");
}

#[test]
fn footnotes_keep_the_reference_and_the_definition_text() {
    let out = render("Text[^1].\n\n[^1]: The note.\n");
    assert!(out.contains("<a href=\"#1\""), "{out}");
    assert!(out.contains("The note."), "{out}");
}

#[test]
fn strikethrough_is_kept() {
    assert!(render("~~gone~~").contains("<del>gone</del>"));
}

#[test]
fn code_block_is_wrapped_with_copy_button_and_language_class() {
    let out = render("```rust\nfn main() {}\n```\n");
    assert!(out.contains(CODE_BLOCK_OPEN), "{out}");
    assert!(
        out.contains("<pre><code class=\"language-rust\">fn main() {}"),
        "{out}"
    );
    assert!(out.ends_with(&format!("{CODE_BLOCK_CLOSE}\n")), "{out}");
}

#[test]
fn every_pre_gets_exactly_one_code_block_wrapper() {
    let out = render("```\none\n```\n\n```\ntwo\n```\n");
    assert_eq!(out.matches("class=\"code-block\"").count(), 2, "{out}");
    assert_eq!(out.matches("class=\"copy-code\"").count(), 2, "{out}");
    assert_eq!(out.matches("<pre>").count(), 2, "{out}");
}

#[test]
fn unknown_or_invalid_code_language_gets_no_class() {
    let out = render("```rust,ignore\nx\n```\n");
    assert!(out.contains("<code>x"), "{out}");
    assert!(!out.contains("language-rust,ignore"), "{out}");
    assert!(!render("```Rust\nx\n```\n").contains("language-Rust"));
}

#[test]
fn escaped_closing_pre_in_a_code_block_stays_text() {
    let out = render("```\n</pre><img src=x onerror=alert(1)>\n```\n");
    assert!(!out.contains("<img"), "{out}");
    assert!(out.contains("&lt;img"), "{out}");
    assert_eq!(out.matches("</pre>").count(), 1, "{out}");
}

#[test]
fn script_and_its_text_are_removed() {
    assert_removed("<script>alert(1)</script>", &["<script", "alert"]);
}

#[test]
fn event_handlers_are_removed() {
    assert_removed("<img src=\"/a.png\" onerror=\"alert(1)\">", &["onerror"]);
    assert_removed("<a href=\"/x\" onclick=\"alert(1)\">x</a>", &["onclick"]);
}

#[test]
fn javascript_links_are_removed() {
    assert_removed("[x](javascript:alert(1))", &["javascript", "href"]);
    assert_removed("<a href=\"javascript:alert(1)\">x</a>", &["javascript"]);
    assert_removed("<a href=\"&#106;avascript:alert(1)\">x</a>", &["avascript"]);
    assert_removed("<a href=\" JaVaScRiPt:alert(1)\">x</a>", &["alert"]);
}

#[test]
fn iframes_and_other_active_elements_are_removed() {
    assert_removed("<iframe src=\"/x\"></iframe>", &["<iframe"]);
    assert_removed("<object data=\"/x\"></object>", &["<object"]);
    assert_removed("<form action=\"/x\"><input></form>", &["<form"]);
}

#[test]
fn style_attributes_are_removed() {
    assert_removed("<p style=\"color:red\">x</p>", &["style="]);
    assert_removed("| a |\n|:-:|\n| b |\n", &["style="]);
}

#[test]
fn data_images_and_unknown_schemes_are_removed() {
    assert_removed("![x](data:image/png;base64,AAAA)", &["data:"]);
    assert_removed("[x](ftp://a.example/b)", &["ftp:"]);
    assert_removed("[x](foo:bar)", &["foo:"]);
    assert_removed("![x](mailto:a@b.example)", &["mailto", "src="]);
}

#[test]
fn https_images_and_links_are_kept() {
    let out = render("![x](https://a.example/b.png) [y](https://a.example/)");
    assert!(out.contains("src=\"https://a.example/b.png\""), "{out}");
    assert!(out.contains("href=\"https://a.example/\""), "{out}");
}

#[test]
fn relative_image_resolves_against_the_base() {
    let out = render("![i](img.png)");
    assert!(
        out.contains("src=\"/models/acme/bert/resolve/main/img.png\""),
        "{out}"
    );
}

#[test]
fn dot_relative_link_resolves_inside_the_revision() {
    let out = render("[a](./a/b.md)");
    assert!(
        out.contains("href=\"/models/acme/bert/resolve/main/a/b.md\""),
        "{out}"
    );
}

#[test]
fn climbing_above_the_revision_root_drops_the_link() {
    for path in ["../x", "../../x", "../../../../x"] {
        let out = render(&format!("[x]({path})"));
        assert!(!out.contains("href="), "{path} was not dropped: {out}");
        assert!(out.contains(">x</a>"), "{out}");
    }
}

#[test]
fn climbing_inside_a_deeper_base_is_allowed_up_to_the_root() {
    let base = "/models/acme/bert/resolve/main/docs/a/";
    let up_one = render_card_html("[x](../x)", base);
    assert!(
        up_one.contains("href=\"/models/acme/bert/resolve/main/docs/x\""),
        "{up_one}"
    );
    let up_two = render_card_html("[x](../../x)", base);
    assert!(
        up_two.contains("href=\"/models/acme/bert/resolve/main/x\""),
        "{up_two}"
    );
    let up_three = render_card_html("[x](../../../x)", base);
    assert!(!up_three.contains("href="), "{up_three}");
    let up_four = render_card_html("[x](../../../../x)", base);
    assert!(!up_four.contains("href="), "{up_four}");
}

#[test]
fn a_relative_path_cannot_reach_another_revision() {
    let out = render("[x](sub/../../../other/x)");
    assert!(!out.contains("href="), "{out}");
    let inside = render("[x](sub/../y)");
    assert!(
        inside.contains("href=\"/models/acme/bert/resolve/main/y\""),
        "{inside}"
    );
}

#[test]
fn protocol_relative_links_are_dropped() {
    assert_removed("[x](//evil.example/x)", &["evil.example"]);
    assert_removed("<img src=\"//evil.example/x.png\">", &["evil.example"]);
}

#[test]
fn backslash_tricks_are_dropped() {
    let rooted = render("[x](/\\evil.example)");
    assert!(!rooted.contains("href=\"//"), "{rooted}");
    assert!(!rooted.contains("href=\"/\\"), "{rooted}");
    assert_removed("[x](..\\..\\..\\x)", &["href"]);
    assert_removed("[x](\\\\evil.example\\x)", &["evil"]);
}

#[test]
fn encoded_dots_and_separators_are_dropped() {
    assert_removed("[x](%2e%2e/x)", &["href"]);
    assert_removed("[x](.%2E/x)", &["href"]);
    assert_removed("[x](a%2fb)", &["href"]);
}

#[test]
fn control_characters_in_urls_are_dropped() {
    assert_removed("[x](/a\tb)", &["href"]);
    assert_removed(
        "<a href=\"java\tscript:alert(1)\">x</a>",
        &["script", "alert"],
    );
}

#[test]
fn anchors_and_root_paths_are_kept() {
    let out = render("[a](#anchor) [l](/login)");
    assert!(out.contains("href=\"#anchor\""), "{out}");
    assert!(out.contains("href=\"/login\""), "{out}");
}

#[test]
fn query_strings_do_not_change_the_path_check() {
    let out = render("[q](a.md?x=../../y)");
    assert!(
        out.contains("href=\"/models/acme/bert/resolve/main/a.md?x=../../y\""),
        "{out}"
    );
}

#[test]
fn links_get_the_fixed_rel_value() {
    let out = render("[x](https://a.example/)");
    assert!(
        out.contains("rel=\"noopener noreferrer nofollow\""),
        "{out}"
    );
    assert_eq!(out.matches("rel=").count(), 1, "{out}");
    assert!(
        render("[x](/local)").contains("rel=\"noopener"),
        "rel missing"
    );
}

#[test]
fn ids_and_class_attributes_are_removed_outside_code() {
    assert_removed("<h2 id=\"x\">Head</h2>", &["id=\""]);
    assert_removed("<p class=\"x\">para</p>", &["class="]);
    assert_removed("<a href=\"/x\" target=\"_blank\">x</a>", &["target="]);
}

#[test]
fn angle_brackets_in_attribute_values_never_open_a_tag() {
    let out = render("<a title=\"<pre><img src=x onerror=alert(1)>\">x</a>");
    assert!(!out.contains("<img"), "{out}");
    assert!(!out.contains("<pre"), "{out}");
    assert!(!out.contains("<div class=\"code-block\""), "{out}");
}

#[test]
fn image_alt_text_with_markup_stays_text() {
    let out = render("![<pre><img src=x onerror=alert(1)>](a.png)");
    assert!(!out.contains("<img src=x"), "{out}");
    assert!(!out.contains("<pre"), "{out}");
}

#[test]
fn plain_text_angle_brackets_are_escaped() {
    let out = render("a < b and <i>c</i>");
    assert!(out.contains("a &lt; b"), "{out}");
}

#[test]
fn an_empty_card_renders_empty() {
    assert_eq!(render(""), "");
}

#[test]
fn deeply_nested_markup_is_flattened_and_stays_fast() {
    let depth = (1 << 20) / 12;
    let quotes = render(&">".repeat(depth));
    assert!(
        quotes.matches("<blockquote>").count() <= MAX_NESTING,
        "markdown nesting kept"
    );
    let tags = render(&"<blockquote>".repeat(depth));
    assert!(
        tags.matches("<blockquote>").count() <= RAW_TAG_BUDGET,
        "raw tags kept"
    );
    assert!(
        tags.contains("&lt;blockquote&gt;"),
        "raw markup beyond the budget is text"
    );
}

#[test]
fn interleaved_closing_tags_do_not_buy_back_the_raw_budget() {
    let text = "x <blockquote> </x> ".repeat(20_000);
    let out = render(&text);
    assert!(
        out.matches("<blockquote>").count() <= RAW_TAG_BUDGET,
        "budget exceeded"
    );
    assert!(
        out.contains("&lt;blockquote&gt;"),
        "budget was not enforced"
    );
}

#[test]
fn text_inside_removed_raw_text_elements_stays_escaped() {
    let tags = [
        "xmp",
        "noscript",
        "textarea",
        "title",
        "noembed",
        "noframes",
        "iframe",
        "plaintext",
    ];
    for tag in tags {
        let out = render(&format!(
            "<{tag}></pre><img src=x onerror=alert(1)><pre></{tag}>"
        ));
        assert!(!out.contains("<img"), "{tag}: {out}");
        assert!(!out.contains("code-block"), "{tag}: {out}");
    }
}

#[test]
fn one_mebibyte_input_does_not_panic() {
    let text = "[x](../y) ![i](a.png) | t | u |\n".repeat(32 * 1024);
    let out = render(&text);
    assert!(out.starts_with("<p>"), "unexpected output prefix");
    assert!(out.len() > 512 * 1024, "output unexpectedly short");
}

/// Deterministic pseudo-random generator for the robustness loop. Linear congruential, so a
/// failure reproduces with the same seed. Proptest is not a dependency of this crate.
struct Lcg(u64);

impl Lcg {
    /// A value in `0..bound`.
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap_or(0) % bound
    }
}

/// Characters that matter to the Markdown and HTML parsers and to the URL rules.
const FUZZ_ALPHABET: &[char] = &[
    '<', '>', '[', ']', '(', ')', '!', '*', '#', '/', '\\', '.', '%', '`', '"', '\'', '=', ' ',
    '\n', '\t', '&', ';', ':', '|', '^', '~', '_', '-', 'a', 'p', 'i', 'm', 'g', 'h', 'r', 'e',
    'f', 's', 't', 'c', 'b', 'l', 'o', '1', '2', 'x',
];

/// Checks the structural rules that hold for any input.
fn assert_structure(out: &str) {
    for tag in [
        "<script",
        "<iframe",
        "<style",
        "<object",
        "<form",
        "<svg",
        "<textarea",
    ] {
        assert!(!out.contains(tag), "{tag} in {out}");
    }
    assert!(!out.contains(" style=\""), "{out}");
    let pres = out.matches("<pre>").count();
    assert_eq!(out.matches("</pre>").count(), pres, "{out}");
    assert_eq!(out.matches("class=\"code-block\"").count(), pres, "{out}");
}

#[test]
fn random_markdown_never_panics_and_keeps_the_structure() {
    let mut rng = Lcg(0x5eed_cafe);
    for _ in 0..3_000 {
        let length = rng.below(160);
        let text: String = (0..length)
            .map(|_| FUZZ_ALPHABET[rng.below(FUZZ_ALPHABET.len())])
            .collect();
        assert_structure(&render(&text));
    }
}
