// SPDX-License-Identifier: Apache-2.0
//! Tests for the sealed sign-in attempt: keys, tampering, expiry, cookie and authorization URL.

use std::collections::BTreeMap;

use axum::http::{header, HeaderMap, HeaderValue};
use reqwest::Url;

use crate::config::Config;
use crate::oidc_flow::*;
use crate::oidc_settings::OidcConfig;

const NOW: i64 = 1_800_000_000;
const REDIRECT: &str = "https://kipu.example.org/login/oidc/callback?x=1&y=2";

fn config() -> OidcConfig {
    let text = "[oidc]\nissuer = \"https://id.example.org\"\nclient_id = \"kipu app\"\n\
         client_secret = \"env:KIPU_OIDC\"\n";
    Config::from_toml_str(text).unwrap().oidc.unwrap()
}

fn attempt(purpose: Purpose) -> Flow {
    Flow::start("/models".to_owned(), purpose, NOW)
}

/// The cookie with the byte at `index` replaced by a different ASCII letter.
fn with_changed_byte(cookie: &str, index: usize) -> String {
    let mut bytes = cookie.as_bytes().to_vec();
    bytes[index] = if bytes[index] == b'A' { b'B' } else { b'A' };
    String::from_utf8(bytes).unwrap()
}

#[test]
fn a_sealed_flow_opens_with_the_same_key() {
    let key = FlowKey::generate();
    let flow = attempt(Purpose::SignIn);
    let cookie = seal(&key, &flow);
    assert_eq!(open(&key, &cookie, NOW), Some(flow));
}

#[test]
fn a_link_purpose_survives_sealing() {
    let key = FlowKey::generate();
    let flow = attempt(Purpose::Link {
        session: "abc123".to_owned(),
    });
    let opened = open(&key, &seal(&key, &flow), NOW);
    assert_eq!(opened.map(|flow| flow.purpose), Some(flow.purpose));
}

#[test]
fn a_sealed_flow_does_not_open_with_another_key() {
    let key = FlowKey::generate();
    let other = FlowKey::generate();
    let cookie = seal(&key, &attempt(Purpose::SignIn));
    assert!(open(&other, &cookie, NOW).is_none());
}

#[test]
fn one_changed_byte_anywhere_is_refused() {
    let key = FlowKey::generate();
    let cookie = seal(&key, &attempt(Purpose::SignIn));
    for index in 0..cookie.len() {
        let changed = with_changed_byte(&cookie, index);
        assert!(
            open(&key, &changed, NOW).is_none(),
            "byte {index}: {changed}"
        );
    }
}

#[test]
fn a_truncated_or_extended_cookie_is_refused() {
    let key = FlowKey::generate();
    let cookie = seal(&key, &attempt(Purpose::SignIn));
    assert!(open(&key, &cookie[..cookie.len() - 1], NOW).is_none());
    assert!(open(&key, &format!("{cookie}A"), NOW).is_none());
    assert!(open(&key, &format!("{cookie}."), NOW).is_none());
}

#[test]
fn malformed_and_oversized_cookies_are_refused_without_panic() {
    let key = FlowKey::generate();
    let long = "A".repeat(MAX_COOKIE + 1);
    for junk in [
        "",
        ".",
        "x",
        "a.b",
        "....",
        "%%%.%%%",
        "\u{e9}.\u{e9}",
        long.as_str(),
    ] {
        assert!(open(&key, junk, NOW).is_none(), "{junk}");
    }
}

#[test]
fn an_expired_flow_is_refused() {
    let key = FlowKey::generate();
    let cookie = seal(&key, &attempt(Purpose::SignIn));
    assert!(open(&key, &cookie, NOW + LIFETIME - 1).is_some());
    assert!(open(&key, &cookie, NOW + LIFETIME).is_none());
    assert!(open(&key, &cookie, NOW + 10 * LIFETIME).is_none());
}

#[test]
fn the_verifier_of_rfc_7636_appendix_b_gives_its_challenge() {
    let flow = Flow {
        verifier: "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".to_owned(),
        ..attempt(Purpose::SignIn)
    };
    assert_eq!(
        flow.challenge(),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
fn random_values_are_unpadded_base64url_of_32_bytes() {
    let flow = attempt(Purpose::SignIn);
    for value in [&flow.state, &flow.nonce, &flow.verifier] {
        assert_eq!(value.len(), 43, "{value}");
        assert!(value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }
}

#[test]
fn the_url_keeps_existing_query_parameters_and_escapes_values() {
    let endpoint =
        Url::parse("https://id.example.org/authorize?prompt=login&audience=a%20b").unwrap();
    let flow = attempt(Purpose::SignIn);
    let url = authorization_url(endpoint, &config(), &flow, REDIRECT, true);
    assert!(url.starts_with("https://id.example.org/authorize?prompt=login&audience=a%20b&"));
    assert!(url.contains(
        "redirect_uri=https%3A%2F%2Fkipu.example.org%2Flogin%2Foidc%2Fcallback%3Fx%3D1%26y%3D2"
    ));
    let pairs: BTreeMap<String, String> = Url::parse(&url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect();
    assert_eq!(pairs["prompt"], "login");
    assert_eq!(pairs["audience"], "a b");
    assert_eq!(pairs["response_type"], "code");
    assert_eq!(pairs["client_id"], "kipu app");
    assert_eq!(pairs["redirect_uri"], REDIRECT);
    assert_eq!(pairs["scope"], "openid profile email offline_access");
    assert_eq!(pairs["state"], flow.state);
    assert_eq!(pairs["nonce"], flow.nonce);
    assert_eq!(pairs["code_challenge"], flow.challenge());
    assert_eq!(pairs["code_challenge_method"], "S256");
}

#[test]
fn the_cookie_is_http_only_lax_short_lived_and_limited_to_the_flow_path() {
    let line = set_cookie("v1.v2", true);
    assert!(line.starts_with("kipu_oidc=v1.v2; "), "{line}");
    for attribute in [
        "HttpOnly",
        "SameSite=Lax",
        "Path=/login/oidc",
        "Max-Age=600",
        "Secure",
    ] {
        assert!(line.contains(attribute), "{attribute}: {line}");
    }
    assert!(!set_cookie("v", false).contains("Secure"));
}

#[test]
fn the_clearing_cookie_expires_at_once_with_the_same_attributes() {
    let line = clear_cookie(true);
    assert!(line.starts_with("kipu_oidc=; "), "{line}");
    assert!(line.contains("Max-Age=0"));
    assert!(line.contains("Path=/login/oidc"));
    assert!(line.contains("HttpOnly") && line.contains("SameSite=Lax"));
    assert!(line.ends_with("; Secure"));
    assert!(!clear_cookie(false).contains("Secure"));
}

#[test]
fn the_cookie_is_found_among_other_cookies() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("kipu_csrf=x; kipu_oidc=abc.def; other=1"),
    );
    assert_eq!(from_headers(&headers).as_deref(), Some("abc.def"));
    assert!(from_headers(&HeaderMap::new()).is_none());
}

#[test]
fn two_flows_share_nothing() {
    let key = FlowKey::generate();
    let first = attempt(Purpose::SignIn);
    let second = attempt(Purpose::SignIn);
    assert_ne!(first.state, second.state);
    assert_ne!(first.nonce, second.nonce);
    assert_ne!(first.verifier, second.verifier);
    assert_ne!(first.challenge(), second.challenge());
    let sealed = seal(&key, &first);
    assert_ne!(sealed, seal(&key, &second));
    let opened = open(&key, &sealed, NOW).unwrap();
    assert_eq!(opened, first);
    assert_ne!(opened.state, second.state);
}

#[test]
fn two_keys_are_different() {
    let key = FlowKey::generate();
    let other = FlowKey::generate();
    let flow = attempt(Purpose::SignIn);
    assert_ne!(seal(&key, &flow), seal(&other, &flow));
    assert_eq!(format!("{key:?}"), "FlowKey(..)");
}
