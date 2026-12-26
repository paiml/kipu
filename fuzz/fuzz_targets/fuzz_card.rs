// SPDX-License-Identifier: Apache-2.0
//! Model cards are untrusted text: the front-matter reader and the Markdown renderer never panic,
//! the body is always a suffix of the input, and rendered output never contains a script tag, an
//! event handler attribute or a `javascript:` link.

#![no_main]

use kipu_core::card::parse_card;
use kipu_core::formats::{detect, summarize_safetensors};
use libfuzzer_sys::fuzz_target;

/// The text of a tag without its quoted values. The sanitizer writes a value as `="..."` and
/// escapes a quote inside it, so a value ends at the next quote. Without one, the rest is kept.
fn without_values(tag: &str) -> String {
    let mut names = String::new();
    let mut rest = tag;
    while let Some((name, value)) = rest.split_once("=\"") {
        names.push_str(name);
        names.push_str("= ");
        rest = value.split_once('"').map_or(value, |(_, after)| after);
    }
    names.push_str(rest);
    names
}

/// Whether the text of a tag has an attribute named `on...`. Words inside a value, for example in
/// the `alt` text of an image, are not attributes.
fn has_event_attribute(tag: &str) -> bool {
    without_values(tag)
        .split_whitespace()
        .skip(1)
        .any(|part| part.starts_with("on") && part.contains('='))
}

fuzz_target!(|data: &[u8]| {
    let _ = summarize_safetensors(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = detect(text);
    let card = parse_card(text);
    assert!(text.ends_with(&card.body));
    let html = kipu_web::markdown::render_card_html(&card.body, "/ns/name/resolve/main/");
    let lower = html.to_ascii_lowercase();
    assert!(!lower.contains("<script"), "{html}");
    for tag in lower.split('<').skip(1) {
        let tag = tag.split('>').next().unwrap_or_default();
        assert!(!tag.contains("href=\"javascript"), "{html}");
        assert!(!tag.contains("src=\"javascript"), "{html}");
        assert!(!has_event_attribute(tag), "{html}");
    }
});
