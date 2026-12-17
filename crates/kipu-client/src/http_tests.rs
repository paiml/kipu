// SPDX-License-Identifier: Apache-2.0
//! Tests for problem parsing, path and query encoding, and transport construction.

use crate::http::{encode, encode_path, parse_problem, query, slug_of, Http};
use crate::ClientError;

const PROBLEM: &str = r#"{
  "type": "https://kipu.example.internal/problems/ref-moved",
  "title": "Reference moved",
  "status": 409,
  "detail": "refs/heads/main is at blake3:00, expected blake3:11",
  "request_id": "req_0194f3c9"
}"#;

#[test]
fn problem_document_becomes_a_problem_with_its_slug() {
    match parse_problem(409, PROBLEM) {
        ClientError::Problem {
            status,
            slug,
            detail,
            request_id,
        } => {
            assert_eq!(status, 409);
            assert_eq!(slug, "ref-moved");
            assert!(detail.starts_with("refs/heads/main is at"));
            assert_eq!(request_id, "req_0194f3c9");
        }
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[test]
fn body_that_is_not_a_problem_keeps_a_short_excerpt_and_no_slug() {
    let body = "x".repeat(500);
    match parse_problem(502, &body) {
        ClientError::Problem {
            status,
            slug,
            detail,
            request_id,
        } => {
            assert_eq!(status, 502);
            assert_eq!(slug, "");
            assert_eq!(detail.chars().count(), 200);
            assert_eq!(request_id, "");
        }
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[test]
fn empty_body_is_a_problem_with_empty_fields() {
    let ClientError::Problem { slug, detail, .. } = parse_problem(404, "") else {
        panic!("expected a problem");
    };
    assert_eq!((slug.as_str(), detail.as_str()), ("", ""));
}

#[test]
fn problem_without_a_type_has_no_slug() {
    let ClientError::Problem { slug, .. } = parse_problem(400, r#"{"detail":"bad"}"#) else {
        panic!("expected a problem");
    };
    assert_eq!(slug, "");
}

#[test]
fn slug_is_the_last_segment_of_the_type() {
    assert_eq!(
        slug_of("https://x.example/problems/name-taken"),
        "name-taken"
    );
    assert_eq!(slug_of("name-only"), "name-only");
    assert_eq!(slug_of(""), "");
}

#[test]
fn unreserved_characters_are_kept_and_others_escaped() {
    assert_eq!(encode("a-b_c.d~e9"), "a-b_c.d~e9");
    assert_eq!(encode("feature/x"), "feature%2Fx");
    assert_eq!(encode("blake3:ab"), "blake3%3Aab");
    assert_eq!(encode("a b"), "a%20b");
}

#[test]
fn repository_paths_keep_their_separators() {
    assert_eq!(encode_path("dir one/b#2.bin"), "dir%20one/b%232.bin");
    assert_eq!(encode_path("plain.bin"), "plain.bin");
}

#[test]
fn query_skips_absent_values_and_encodes_present_ones() {
    let text = query(&[
        ("ref", Some("feature/x".to_owned())),
        ("cursor", None),
        ("limit", Some("2".to_owned())),
    ]);
    assert_eq!(text, "?ref=feature%2Fx&limit=2");
    assert_eq!(query(&[("cursor", None)]), "");
}

#[test]
fn transport_refuses_a_bad_endpoint() {
    assert!(matches!(
        Http::new("not a url", None),
        Err(ClientError::Config(_))
    ));
}

#[test]
fn transport_refuses_a_token_that_cannot_be_a_header_and_does_not_echo_it() {
    let err = Http::new("https://kipu.example.internal", Some("bad\ntoken"))
        .expect_err("a newline is not allowed in a header");
    let text = err.to_string();
    assert!(matches!(err, ClientError::Config(_)));
    assert!(!text.contains("bad"), "{text}");
}

#[test]
fn transport_joins_the_endpoint_and_the_path() {
    let http = Http::new("https://kipu.example.internal/", None).expect("valid endpoint");
    assert_eq!(
        http.url("/api/v1/whoami"),
        "https://kipu.example.internal/api/v1/whoami"
    );
}
