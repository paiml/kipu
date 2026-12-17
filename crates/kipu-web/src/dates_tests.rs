// SPDX-License-Identifier: Apache-2.0
//! Tests for `human_date` and `time_text`.

use super::*;

#[test]
fn formats_a_canonical_timestamp() {
    assert_eq!(human_date("2026-12-16T11:09:08Z"), "16 Dec 2026");
    assert_eq!(human_date("2026-01-05T00:00:00Z"), "5 Jan 2026");
}

#[test]
fn leaves_anything_else_unchanged() {
    for text in [
        "",
        "yesterday",
        "2026-13-01T00:00:00Z",
        "2026-12-00",
        "20261216",
        "2026/12/16",
    ] {
        assert_eq!(human_date(text), text);
    }
}

#[test]
fn time_element_keeps_the_exact_timestamp_and_escapes_it() {
    let out = time_text("2026-12-16T11:09:08Z").into_string();
    assert!(out.contains("datetime=\"2026-12-16T11:09:08Z\""));
    assert!(out.contains("16 Dec 2026"));
    assert_eq!(time_text("").into_string(), "-");
    let hostile = time_text("<script>").into_string();
    assert!(!hostile.contains("<script>"));
}
