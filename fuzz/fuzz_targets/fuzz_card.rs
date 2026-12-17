// SPDX-License-Identifier: Apache-2.0
//! Model cards are untrusted text: the front-matter reader and the Markdown renderer never panic,
//! the body is always a suffix of the input, and rendered output never contains a script tag, an
//! event handler attribute or a `javascript:` link.

#![no_main]

use kipu_core::card::parse_card;
use kipu_core::formats::{detect, summarize_safetensors};
use libfuzzer_sys::fuzz_target;

/// Whether the text of a tag has an attribute named `on...`.
fn has_event_attribute(tag: &str) -> bool {
    tag.split_whitespace().skip(1).any(|part| part.starts_with("on") && part.contains('='))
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
