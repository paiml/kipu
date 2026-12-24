// SPDX-License-Identifier: Apache-2.0
//! Double-submit CSRF protection for the setup forms and random hex tokens.
//!
//! Each page render sets a fresh random value in an `HttpOnly; SameSite=Strict` cookie and in a
//! hidden form field. A POST is accepted only when both are present and equal.

use axum::http::HeaderMap;
use rand::rngs::OsRng;
use rand::RngCore;
use subtle::ConstantTimeEq;

/// Name of the cookie that holds the CSRF value.
pub const COOKIE_NAME: &str = "kipu_csrf";
/// Set-Cookie value that expires the CSRF cookie.
pub const CLEAR_COOKIE: &str = "kipu_csrf=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0";

const COOKIE_PREFIX: &str = "kipu_csrf=";
/// Random bytes in a page's CSRF value.
const PAGE_TOKEN_BYTES: usize = 32;

/// Operating-system randomness.
#[must_use]
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buffer = [0u8; N];
    OsRng.fill_bytes(&mut buffer);
    buffer
}

/// `bytes` of operating-system randomness, hex-encoded (twice as many characters).
#[must_use]
pub fn random_token(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// Set-Cookie value that stores `value` for the CSRF check.
#[must_use]
pub fn set_cookie(value: &str) -> String {
    format!("{COOKIE_NAME}={value}; HttpOnly; SameSite=Strict; Path=/")
}

/// The CSRF value from the request's `Cookie` header, if one is present and non-empty.
#[must_use]
pub fn from_headers(headers: &HeaderMap) -> Option<String> {
    crate::http::cookie_value(headers, COOKIE_PREFIX)
}

/// The CSRF value for a page render: the cookie's value when it is well formed, otherwise a fresh
/// one. The second item is the Set-Cookie line to send, present only when a fresh value was made.
#[must_use]
pub fn csrf_for_page(headers: &HeaderMap) -> (String, Option<String>) {
    if let Some(existing) = from_headers(headers).filter(|value| is_well_formed(value)) {
        return (existing, None);
    }
    let fresh = random_token(PAGE_TOKEN_BYTES);
    let line = set_cookie(&fresh);
    (fresh, Some(line))
}

/// Whether `value` has the shape of a token from [`random_token`] for a page: hex of the right
/// length.
fn is_well_formed(value: &str) -> bool {
    value.len() == 2 * PAGE_TOKEN_BYTES && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether the submitted form value matches the cookie. Both must be present.
#[must_use]
pub fn submitted_matches(headers: &HeaderMap, submitted: Option<&str>) -> bool {
    match (from_headers(headers), submitted) {
        (Some(cookie), Some(form)) => constant_eq(&cookie, form),
        _ => false,
    }
}

/// Compare two secrets in constant time. An empty `expected` never matches.
#[must_use]
pub fn constant_eq(expected: &str, given: &str) -> bool {
    !expected.is_empty() && bool::from(expected.as_bytes().ct_eq(given.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, HeaderValue};

    fn cookie_headers(line: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_str(line).unwrap());
        headers
    }

    #[test]
    fn random_tokens_are_hex_of_the_right_length_and_differ() {
        let first = random_token(32);
        let second = random_token(32);
        assert_eq!(first.len(), 64);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn cookie_is_found_among_other_cookies() {
        let headers = cookie_headers("theme=dark; kipu_csrf=abc123;  other=1");
        assert_eq!(from_headers(&headers).as_deref(), Some("abc123"));
    }

    #[test]
    fn missing_or_empty_cookie_is_none() {
        assert!(from_headers(&HeaderMap::new()).is_none());
        assert!(from_headers(&cookie_headers("kipu_csrf=; x=1")).is_none());
        assert!(from_headers(&cookie_headers("kipu_csrf_extra=zzz")).is_none());
    }

    #[test]
    fn matching_cookie_and_form_value_pass() {
        let headers = cookie_headers("kipu_csrf=tok");
        assert!(submitted_matches(&headers, Some("tok")));
    }

    #[test]
    fn mismatched_missing_or_absent_values_fail() {
        let headers = cookie_headers("kipu_csrf=tok");
        assert!(!submitted_matches(&headers, Some("other")));
        assert!(!submitted_matches(&headers, Some("")));
        assert!(!submitted_matches(&headers, None));
        assert!(!submitted_matches(&HeaderMap::new(), Some("tok")));
    }

    #[test]
    fn constant_eq_rejects_empty_and_unequal_secrets() {
        assert!(constant_eq("abc", "abc"));
        assert!(!constant_eq("abc", "abd"));
        assert!(!constant_eq("abc", "ab"));
        assert!(!constant_eq("", ""));
    }

    #[test]
    fn page_reuses_a_well_formed_cookie_and_mints_otherwise() {
        let existing = random_token(PAGE_TOKEN_BYTES);
        let headers = cookie_headers(&format!("kipu_csrf={existing}"));
        let (value, line) = csrf_for_page(&headers);
        assert_eq!(value, existing);
        assert!(line.is_none());

        let (fresh, line) = csrf_for_page(&HeaderMap::new());
        assert_eq!(fresh.len(), 64);
        assert_eq!(line.as_deref(), Some(set_cookie(&fresh).as_str()));
    }

    #[test]
    fn malformed_cookie_is_replaced() {
        for bad in ["short", "zz", &"g".repeat(64)] {
            let headers = cookie_headers(&format!("kipu_csrf={bad}"));
            let (value, line) = csrf_for_page(&headers);
            assert_ne!(value, bad);
            assert!(line.is_some(), "{bad} was reused");
        }
    }

    #[test]
    fn set_cookie_is_http_only_strict_and_path_wide() {
        let cookie = set_cookie("v");
        assert!(cookie.starts_with("kipu_csrf=v;"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Path=/"));
    }
}
