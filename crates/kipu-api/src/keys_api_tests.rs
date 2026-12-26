// SPDX-License-Identifier: Apache-2.0
//! Tests for the signing key routes over JSON: every accepted form of a public key, refusals for
//! a private key, names, duplicates, revocation, other people's keys, token scopes and
//! namespace limits, owners against members, sessions and their CSRF value, and audit events.

use axum::body::Body;
use axum::http::{header, HeaderValue, Request, StatusCode};
use serde_json::{json, Value};

use kipu_core::signing::SecretKey;
use kipu_core::{EntityId, OrgRole};
use kipu_meta::OrgProfile;

use crate::access_tests::{account, audit_of, join, token_with, world};
use crate::api_csrf::CSRF_HEADER;
use crate::auth_tests::make_token;
use crate::browser_tests::{browser, Browser};
use crate::lifecycle_tests::is_problem;
use crate::tests::Fixture;
use crate::transfer_tests::{api, call, FAR_FUTURE};

const KEYS: &str = "/api/v1/keys";
const ACME_KEYS: &str = "/api/v1/orgs/acme/keys";
const MANAGE: &str = "tokens:manage";
const NAME_DETAIL: &str = "Use 1 to 100 characters, on one line.";
const PRIVATE_DETAIL: &str = "this is a private key; register the public key";
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The public key of the secret key made from `seed`, in its stored base64 form.
fn key_text(seed: u8) -> String {
    SecretKey::from_seed(&[seed; 32]).public().to_base64()
}

/// The fingerprint of the key made from `seed`.
fn fingerprint_of(seed: u8) -> String {
    SecretKey::from_seed(&[seed; 32]).public().fingerprint()
}

/// Standard base64 with padding.
fn b64_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let at = |i: usize| u32::from(*chunk.get(i).unwrap_or(&0));
        let n = (at(0) << 16) | (at(1) << 8) | at(2);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// The bytes of standard base64 text.
fn b64_decode(text: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in text.bytes().filter(|c| *c != b'=') {
        let value = B64
            .iter()
            .position(|a| *a == c)
            .and_then(|i| u32::try_from(i).ok());
        let value = value.unwrap_or(0);
        acc = ((acc << 6) | value) & 0xff_ffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap_or(0));
        }
    }
    out
}

/// The public key of `seed` in form number `index`: base64 of the DER form, a PEM block around
/// that, or a PEM block around the bare key.
fn key_form(seed: u8, index: usize) -> String {
    let spki = key_text(seed);
    let der = b64_decode(&spki);
    match index {
        0 => spki,
        1 => format!("-----BEGIN PUBLIC KEY-----\n{spki}\n-----END PUBLIC KEY-----\n"),
        _ => format!(
            "-----BEGIN PACHA ED25519 VERIFYING KEY-----\n{}\n-----END PACHA ED25519 VERIFYING KEY-----\n",
            b64_encode(&der[der.len() - 32..])
        ),
    }
}

/// A token of `owner` that may register and revoke its keys.
async fn manager(fx: &Fixture, owner: EntityId) -> String {
    make_token(fx, &owner.to_string(), &[MANAGE], FAR_FUTURE).await
}

/// POST a key to `path` with a bearer `token`: the status and the body.
async fn add(fx: &Fixture, path: &str, token: &str, name: &str, key: &str) -> (StatusCode, Value) {
    let body = json!({"name": name, "public_key": key});
    call(fx, api("POST", path, Some(token), Some(&body))).await
}

/// GET `path` with a bearer `token`, and the number of keys in the answer.
async fn count(fx: &Fixture, path: &str, token: &str) -> usize {
    let (status, list) = call(fx, api("GET", path, Some(token), None)).await;
    assert_eq!(status, StatusCode::OK);
    list["keys"].as_array().unwrap().len()
}

/// A request of a signed-in browser, with its cookies and, when `csrf` is set, the CSRF header.
fn as_browser(b: &Browser, mut request: Request<Body>, csrf: bool) -> Request<Body> {
    let cookie = HeaderValue::from_str(&b.header()).unwrap();
    request.headers_mut().insert(header::COOKIE, cookie);
    if csrf {
        let value = HeaderValue::from_str(&b.csrf).unwrap();
        request.headers_mut().insert(CSRF_HEADER, value);
    }
    request
}

/// Register the key made from `seed` for `acme` with `token`, and return its id.
async fn acme_key(fx: &Fixture, token: &str, seed: u8) -> String {
    let (status, body) = add(fx, ACME_KEYS, token, "acme key", &key_text(seed)).await;
    assert_eq!(status, StatusCode::CREATED);
    body["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn an_account_key_is_registered_and_listed() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let public = key_text(1);
    let (status, body) = add(&w.fx, KEYS, &token, "laptop", &public).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(body["id"].as_str().unwrap().starts_with("key_"));
    assert_eq!(body["alg"], "ed25519");
    assert_eq!(body["name"], "laptop");
    assert_eq!(body["public_key"], public.as_str());
    assert_eq!(body["fingerprint"], fingerprint_of(1).as_str());
    assert!(body["revoked_at"].is_null());
    assert_eq!(count(&w.fx, KEYS, &token).await, 1);
}

#[tokio::test]
async fn every_accepted_form_of_a_public_key_is_read() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    for (index, seed) in (30u8..33).enumerate() {
        let text = key_form(seed, index);
        let (status, body) = add(&w.fx, KEYS, &token, "form", &text).await;
        assert_eq!(status, StatusCode::CREATED, "form {index}");
        assert_eq!(body["public_key"], key_text(seed).as_str(), "form {index}");
        assert_eq!(body["fingerprint"], fingerprint_of(seed).as_str());
    }
    assert_eq!(count(&w.fx, KEYS, &token).await, 3);
}

#[tokio::test]
async fn a_bare_seed_is_refused_as_a_public_key() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    for text in [hex::encode([44u8; 32]), b64_encode(&[45; 32])] {
        let (status, body) = add(&w.fx, KEYS, &token, "laptop", &text).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body.to_string().contains(&text));
    }
    assert_eq!(count(&w.fx, KEYS, &token).await, 0);
}

#[tokio::test]
async fn an_account_has_a_limited_number_of_keys_in_use() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let limit = u8::try_from(crate::keys_api::MAX_KEYS_IN_USE).unwrap();
    let mut last = Value::Null;
    for seed in 1..=limit {
        let (status, body) = add(&w.fx, KEYS, &token, "key", &key_text(seed)).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        last = body;
    }
    let next = key_text(limit + 1);
    let (status, _) = add(&w.fx, KEYS, &token, "key", &next).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let path = format!("{KEYS}/{}", last["id"].as_str().unwrap());
    let (status, _) = call(&w.fx, api("DELETE", &path, Some(&token), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = add(&w.fx, KEYS, &token, "key", &next).await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_pasted_private_key_is_refused_and_its_text_is_never_answered() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let pem = SecretKey::from_seed(&[40; 32]).to_pem();
    let (status, body) = add(&w.fx, KEYS, &token, "laptop", &pem).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(is_problem(&body, "invalid-request"));
    assert_eq!(body["detail"], PRIVATE_DETAIL);
    let secret_line = pem.lines().nth(1).unwrap();
    assert!(!body.to_string().contains(secret_line));
    assert_eq!(count(&w.fx, KEYS, &token).await, 0);
}

#[tokio::test]
async fn a_key_that_is_not_a_point_on_the_curve_is_refused() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let junk = "not a key at all";
    let (status, body) = add(&w.fx, KEYS, &token, "laptop", junk).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(is_problem(&body, "invalid-request"));
    assert!(!body.to_string().contains(junk));
    assert_eq!(count(&w.fx, KEYS, &token).await, 0);
}

#[tokio::test]
async fn names_are_one_to_one_hundred_characters_without_control_characters() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let refused = [
        String::new(),
        " ".repeat(3),
        "a".repeat(101),
        "bad\u{7}name".to_owned(),
        "tab\tname".to_owned(),
    ];
    for name in &refused {
        let (status, body) = add(&w.fx, KEYS, &token, name, &key_text(50)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "name {name:?}");
        assert!(is_problem(&body, "invalid-request"));
        assert_eq!(body["detail"], NAME_DETAIL);
    }
    assert_eq!(count(&w.fx, KEYS, &token).await, 0);
    let (status, body) = add(&w.fx, KEYS, &token, &"a".repeat(100), &key_text(51)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["name"].as_str().unwrap().len(), 100);
    let (status, body) = add(&w.fx, KEYS, &token, "  padded  ", &key_text(52)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["name"], "padded");
}

#[tokio::test]
async fn the_same_key_twice_is_a_name_taken_even_after_revoking() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let (status, created) = add(&w.fx, KEYS, &token, "one", &key_text(60)).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, body) = add(&w.fx, KEYS, &token, "two", &key_text(60)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(is_problem(&body, "name-taken"));
    let id = created["id"].as_str().unwrap();
    let path = format!("{KEYS}/{id}");
    let (status, _) = call(&w.fx, api("DELETE", &path, Some(token.as_str()), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = add(&w.fx, KEYS, &token, "three", &key_text(60)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(is_problem(&body, "name-taken"));
    assert_eq!(audit_of(&w.fx, "key.add").await.len(), 1);
}

#[tokio::test]
async fn a_key_is_revoked_once_and_the_second_revoke_is_not_found() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let (_, created) = add(&w.fx, KEYS, &token, "laptop", &key_text(61)).await;
    let id = created["id"].as_str().unwrap().to_owned();
    let path = format!("{KEYS}/{id}");
    let (status, _) = call(&w.fx, api("DELETE", &path, Some(token.as_str()), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(&w.fx, api("DELETE", &path, Some(token.as_str()), None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&body, "not-found"));
    let (_, list) = call(&w.fx, api("GET", KEYS, Some(token.as_str()), None)).await;
    assert!(list["keys"][0]["revoked_at"].is_string());
    let revoked = audit_of(&w.fx, "key.revoke").await;
    assert_eq!(revoked.len(), 1);
    assert_eq!(revoked[0].0, id);
    assert_eq!(revoked[0].1, json!({"fingerprint": fingerprint_of(61)}));
}

#[tokio::test]
async fn another_accounts_key_id_is_not_found_and_stays_in_use() {
    let w = world().await;
    let ada = manager(&w.fx, w.ada_id).await;
    let (grace_id, _) = account(&w.fx, "grace").await;
    let grace = manager(&w.fx, grace_id).await;
    let (_, created) = add(&w.fx, KEYS, &grace, "grace", &key_text(62)).await;
    let path = format!("{KEYS}/{}", created["id"].as_str().unwrap());
    let (status, body) = call(&w.fx, api("DELETE", &path, Some(ada.as_str()), None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&body, "not-found"));
    let (_, list) = call(&w.fx, api("GET", KEYS, Some(grace.as_str()), None)).await;
    assert!(list["keys"][0]["revoked_at"].is_null());
    let (status, _) = call(
        &w.fx,
        api("DELETE", "/api/v1/keys/nope", Some(ada.as_str()), None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_token_needs_tokens_manage_to_change_keys_but_any_token_may_list_them() {
    let w = world().await;
    let (status, body) = add(&w.fx, KEYS, &w.ada, "laptop", &key_text(63)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_problem(&body, "forbidden"));
    let read_only = make_token(&w.fx, &w.ada_id.to_string(), &["models:read"], FAR_FUTURE).await;
    assert_eq!(count(&w.fx, KEYS, &read_only).await, 0);
    let path = format!("{KEYS}/key_00000000-0000-0000-0000-000000000000");
    let (status, _) = call(&w.fx, api("DELETE", &path, Some(w.ada.as_str()), None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_namespace_limited_token_cannot_change_account_keys() {
    let w = world().await;
    let limited = token_with(&w.fx, w.ada_id, &[MANAGE], &["ada"]).await;
    let (status, body) = add(&w.fx, KEYS, &limited, "laptop", &key_text(64)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_problem(&body, "forbidden"));
    assert_eq!(count(&w.fx, KEYS, &limited).await, 0);
}

#[tokio::test]
async fn anonymous_callers_are_unauthenticated() {
    let w = world().await;
    let body = json!({"name": "laptop", "public_key": key_text(65)});
    let (status, body) = call(&w.fx, api("POST", KEYS, None, Some(&body))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(is_problem(&body, "unauthenticated"));
}

#[tokio::test]
async fn an_organization_owner_registers_and_revokes_its_key() {
    let w = world().await;
    let id = acme_key(&w.fx, &w.ada, 70).await;
    assert_eq!(count(&w.fx, ACME_KEYS, &w.ada).await, 1);
    let path = format!("{ACME_KEYS}/{id}");
    let (status, _) = call(&w.fx, api("DELETE", &path, Some(w.ada.as_str()), None)).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) = call(&w.fx, api("DELETE", &path, Some(w.ada.as_str()), None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&body, "not-found"));
    let events = audit_of(&w.fx, "key.add").await;
    assert_eq!(events[0].0, id);
    assert_eq!(events[0].1, json!({"fingerprint": fingerprint_of(70)}));
}

#[tokio::test]
async fn maintainers_and_members_read_but_only_owners_change_organization_keys() {
    let w = world().await;
    let id = acme_key(&w.fx, &w.ada, 71).await;
    let (maria_id, maria) = account(&w.fx, "maria").await;
    join(&w.fx, "acme", maria_id, OrgRole::Maintainer, w.ada_id).await;
    let (dan_id, dan) = account(&w.fx, "dan").await;
    join(&w.fx, "acme", dan_id, OrgRole::Member, w.ada_id).await;
    let (_, erin) = account(&w.fx, "erin").await;
    let path = format!("{ACME_KEYS}/{id}");
    for token in [maria.as_str(), dan.as_str()] {
        assert_eq!(count(&w.fx, ACME_KEYS, token).await, 1);
        let (status, body) = add(&w.fx, ACME_KEYS, token, "more", &key_text(72)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(is_problem(&body, "forbidden"));
        let (status, _) = call(&w.fx, api("DELETE", &path, Some(token), None)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, body) = call(&w.fx, api("GET", ACME_KEYS, Some(erin.as_str()), None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_problem(&body, "forbidden"));
    let (status, body) = call(&w.fx, api("GET", ACME_KEYS, None, None)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(is_problem(&body, "unauthenticated"));
}

#[tokio::test]
async fn organization_keys_need_the_org_scopes_and_an_unlimited_token() {
    let w = world().await;
    let id = acme_key(&w.fx, &w.ada, 73).await;
    let read_only = make_token(&w.fx, &w.ada_id.to_string(), &["orgs:read"], FAR_FUTURE).await;
    assert_eq!(count(&w.fx, ACME_KEYS, &read_only).await, 1);
    let (status, _) = add(&w.fx, ACME_KEYS, &read_only, "more", &key_text(74)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let limited = token_with(&w.fx, w.ada_id, &["orgs:admin"], &["acme"]).await;
    let (status, _) = add(&w.fx, ACME_KEYS, &limited, "more", &key_text(75)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let path = format!("{ACME_KEYS}/{id}");
    let (status, _) = call(&w.fx, api("DELETE", &path, Some(limited.as_str()), None)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_organization_key_id_from_another_organization_is_not_found() {
    let w = world().await;
    let id = acme_key(&w.fx, &w.ada, 76).await;
    w.fx.state
        .meta
        .create_org("beta", OrgProfile::named("Beta"), w.ada_id)
        .await
        .unwrap();
    let path = format!("/api/v1/orgs/beta/keys/{id}");
    let (status, body) = call(&w.fx, api("DELETE", &path, Some(w.ada.as_str()), None)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&body, "not-found"));
    assert_eq!(count(&w.fx, ACME_KEYS, &w.ada).await, 1);
}

#[tokio::test]
async fn a_private_key_is_refused_for_an_organization_too() {
    let w = world().await;
    let pem = SecretKey::from_seed(&[77; 32]).to_pem();
    let (status, body) = add(&w.fx, ACME_KEYS, &w.ada, "acme", &pem).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["detail"], PRIVATE_DETAIL);
    assert!(!body.to_string().contains(pem.lines().nth(1).unwrap()));
    assert_eq!(count(&w.fx, ACME_KEYS, &w.ada).await, 0);
}

#[tokio::test]
async fn a_session_must_repeat_the_csrf_value_to_change_keys() {
    let w = world().await;
    let b = browser(&w.fx, "ada").await;
    let list = api("GET", KEYS, None, None);
    let (status, _) = call(&w.fx, as_browser(&b, list, false)).await;
    assert_eq!(status, StatusCode::OK);
    let body = json!({"name": "laptop", "public_key": key_text(80)});
    let bare = api("POST", KEYS, None, Some(&body));
    let (status, refusal) = call(&w.fx, as_browser(&b, bare, false)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_problem(&refusal, "forbidden"));
    let (status, _) = call(
        &w.fx,
        as_browser(&b, api("POST", KEYS, None, Some(&body)), true),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let org = json!({"name": "acme", "public_key": key_text(81)});
    let bare = api("POST", ACME_KEYS, None, Some(&org));
    let (status, _) = call(&w.fx, as_browser(&b, bare, false)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call(
        &w.fx,
        as_browser(&b, api("POST", ACME_KEYS, None, Some(&org)), true),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(count(&w.fx, KEYS, &w.ada).await, 1);
    assert_eq!(count(&w.fx, ACME_KEYS, &w.ada).await, 1);
}

#[tokio::test]
async fn a_session_revoke_without_the_csrf_value_changes_nothing() {
    let w = world().await;
    let b = browser(&w.fx, "ada").await;
    let body = json!({"name": "laptop", "public_key": key_text(82)});
    let (_, created) = call(
        &w.fx,
        as_browser(&b, api("POST", KEYS, None, Some(&body)), true),
    )
    .await;
    let path = format!("{KEYS}/{}", created["id"].as_str().unwrap());
    let (status, _) = call(
        &w.fx,
        as_browser(&b, api("DELETE", &path, None, None), false),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(audit_of(&w.fx, "key.revoke").await.len(), 0);
    let (status, _) = call(
        &w.fx,
        as_browser(&b, api("DELETE", &path, None, None), true),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_refused_add_writes_no_audit_event_and_a_registered_one_writes_one() {
    let w = world().await;
    let token = manager(&w.fx, w.ada_id).await;
    let (status, _) = add(&w.fx, KEYS, &token, "", &key_text(90)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(audit_of(&w.fx, "key.add").await.len(), 0);
    let (status, created) = add(&w.fx, KEYS, &token, "laptop", &key_text(90)).await;
    assert_eq!(status, StatusCode::CREATED);
    let events = audit_of(&w.fx, "key.add").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, created["id"].as_str().unwrap());
    assert_eq!(events[0].1.as_object().unwrap().len(), 1);
    assert_eq!(events[0].1["fingerprint"], fingerprint_of(90).as_str());
}
