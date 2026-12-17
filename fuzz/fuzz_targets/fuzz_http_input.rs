// SPDX-License-Identifier: Apache-2.0
//! Untrusted request input: form bodies, the post-sign-in redirect target and timestamp
//! arithmetic. The redirect must always stay on this server.

#![no_main]

use kipu_api::auth::{percent_encode, safe_next};
use kipu_api::session::plus_seconds;
use kipu_api::tokens::parse_form;
use kipu_core::timestamp::is_canonical;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(fields) = parse_form(data) {
        let _ = fields.get("csrf");
        let _ = fields.all("scope");
    }

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    let next = safe_next(Some(text));
    assert!(
        next.starts_with('/') && !next.starts_with("//"),
        "unsafe redirect: {next}"
    );
    assert!(!next.contains('\\') && next.bytes().all(|b| b.is_ascii_graphic()));

    let encoded = percent_encode(text);
    assert!(encoded
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.~%".contains(&b)));

    if let Some(later) = plus_seconds(text, i64::from(data.len() as u32) * 997) {
        assert!(is_canonical(&later), "arithmetic produced {later}");
    }
});
