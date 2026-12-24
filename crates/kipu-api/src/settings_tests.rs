// SPDX-License-Identifier: Apache-2.0
//! Tests for the account settings, tokens and audit pages, driven through the real router, and
//! for the form reader and the validation rules behind them.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use kipu_core::{timestamp, Digest};
use kipu_meta::{AuditEvent, NewAccount, NewIdentity, NewSession, NewToken};
use kipu_web::account::TOKEN_SCOPES;

use crate::auth_tests::{
    account_id, add_grace, form_request, get_with, make_token, session_value_of, sign_in,
    signed_in_cookie, WithHeader,
};
use crate::csrf;
use crate::oidc_mock::Mock;
use crate::oidc_settings::NewPeople;
use crate::password::verify_password;
use crate::session;
use crate::settings::{check_display_name, check_email, check_profile};
use crate::tests::{
    complete_setup, contains, cookie_of, database_files, encode, fixture, fixture_with_config,
    send, text_of, Fixture, HTML, JSON, PASSWORD,
};
use crate::tokens::{
    parse_form, validate_days, validate_name, validate_namespaces, validate_request,
    validate_scopes, FormError, MAX_FORM_BYTES, MAX_TOKENS_PER_ACCOUNT, MAX_TOKEN_DAYS,
};

const FORM: &str = "application/x-www-form-urlencoded";
const PROBLEM: &str = "application/problem+json";
const NEW_PASSWORD: &str = "a brand new passphrase";
const FAR_FUTURE: &str = "2999-01-01T00:00:00Z";
const UNKNOWN_TOKEN: &str = "/settings/tokens/tok_0190f2a0-0000-7000-8000-000000000000/revoke";
const NAME_ERROR: &str = "Use 1 to 100 characters";
const EMAIL_ERROR: &str = "Enter an address with one @";
const TAKEN_ERROR: &str = "You already have a token with this name.";
const LIMIT_ERROR: &str = "You can hold at most 50 tokens.";
const NAMESPACE_LIMIT_ERROR: &str = "Use at most 20 namespaces.";
/// Length of a token secret: the five characters of `kipu_` and 64 hex digits.
const SECRET_LEN: usize = 69;

/// Every settings and audit route, with its method. The revoke path names an unknown token.
const ROUTES: [(&str, &str); 8] = [
    ("GET", "/settings"),
    ("GET", "/settings/profile"),
    ("POST", "/settings/profile"),
    ("POST", "/settings/password"),
    ("GET", "/settings/tokens"),
    ("POST", "/settings/tokens"),
    ("POST", UNKNOWN_TOKEN),
    ("GET", "/admin/audit"),
];

/// A signed-in browser for `ada`: the session cookie, and the CSRF value that the browser holds.
pub(crate) struct Browser {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

impl Browser {
    /// The `Cookie` header that carries both values.
    pub(crate) fn header(&self) -> String {
        format!("{}; kipu_csrf={}", self.cookie, self.csrf)
    }
}

/// A form request with a cookie header and an `Accept` header when given.
pub(crate) fn request(
    method: &str,
    path: &str,
    cookie: Option<&str>,
    accept: Option<&str>,
    fields: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, FORM);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(accept) = accept {
        builder = builder.header(header::ACCEPT, accept);
    }
    builder.body(Body::from(encode(fields))).unwrap()
}

/// Complete setup, sign `ada` in, and fetch a page so that the browser holds a CSRF value.
pub(crate) async fn ada_browser(fx: &Fixture) -> Browser {
    let cookie = signed_in_cookie(fx).await;
    let page = send(
        &fx.app,
        get_with("/settings/profile", Some(&cookie), Some(HTML)),
    )
    .await;
    let csrf = cookie_of(&page).unwrap();
    Browser { cookie, csrf }
}

/// The `kipu_session` cookie header of a fresh sign-in as `handle`.
pub(crate) async fn session_for(fx: &Fixture, handle: &str, password: &str) -> String {
    let response = sign_in(fx, handle, password, None).await;
    format!("kipu_session={}", session_value_of(&response).unwrap())
}

/// Send a form as `browser`, with its CSRF value added to `fields`.
pub(crate) async fn post(
    fx: &Fixture,
    browser: &Browser,
    path: &str,
    fields: &[(&str, &str)],
) -> Response {
    let mut all = fields.to_vec();
    all.push(("csrf", browser.csrf.as_str()));
    send(
        &fx.app,
        request("POST", path, Some(&browser.header()), Some(HTML), &all),
    )
    .await
}

/// Fetch a page as `browser`.
pub(crate) async fn get_page(fx: &Fixture, browser: &Browser, path: &str) -> Response {
    send(&fx.app, get_with(path, Some(&browser.header()), Some(HTML))).await
}

/// The fields of a token request.
fn token_fields<'a>(
    name: &'a str,
    scope: &'a str,
    namespaces: &'a str,
    days: &'a str,
) -> Vec<(&'a str, &'a str)> {
    vec![
        ("name", name),
        ("scope", scope),
        ("namespaces", namespaces),
        ("expires_days", days),
    ]
}

/// The token secret in a page, if it has one: `kipu_` and 64 lowercase hex digits, not followed
/// by another hex digit.
fn secret_in(text: &str) -> Option<String> {
    text.match_indices("kipu_").find_map(|(start, _)| {
        let candidate = text.get(start..start + SECRET_LEN)?;
        let digits = &candidate[5..];
        let next = text[start + SECRET_LEN..].chars().next();
        let lowercase_hex = digits
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        let ends_here = !next.is_some_and(|c| c.is_ascii_hexdigit());
        (lowercase_hex && ends_here).then(|| candidate.to_owned())
    })
}

/// The first audit event with `action`, newest first.
async fn audit_event(fx: &Fixture, action: &str) -> AuditEvent {
    let events = fx.state.meta.list_audit(500).await.unwrap();
    events
        .into_iter()
        .find(|event| event.action == action)
        .unwrap()
}

/// The tokens that `handle` holds.
async fn tokens_of(fx: &Fixture, handle: &str) -> Vec<kipu_meta::Token> {
    let owner = account_id(fx, handle).await.to_string();
    fx.state.meta.list_tokens(&owner).await.unwrap()
}

#[tokio::test]
async fn anonymous_browsers_are_sent_to_sign_in_on_every_route() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    for (method, path) in ROUTES {
        let response = send(&fx.app, request(method, path, None, Some(HTML), &[])).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{method} {path}");
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        assert!(
            location.starts_with("/login?next="),
            "{method} {path}: {location}"
        );
    }
}

#[tokio::test]
async fn anonymous_api_clients_get_401_on_every_route() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    for (method, path) in ROUTES {
        let response = send(&fx.app, request(method, path, None, Some(JSON), &[])).await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            PROBLEM,
            "{method} {path}"
        );
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
    }
}

#[tokio::test]
async fn bearer_tokens_get_403_on_every_route_even_with_every_scope() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let owner = account_id(&fx, "ada").await.to_string();
    let token = make_token(&fx, &owner, &TOKEN_SCOPES, FAR_FUTURE).await;
    let bearer = format!("Bearer {token}");
    for (method, path) in ROUTES {
        let req = request(method, path, None, None, &[("csrf", "x")])
            .map_header(header::AUTHORIZATION, &bearer);
        let response = send(&fx.app, req).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{method} {path}");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            PROBLEM,
            "{method} {path}"
        );
    }
}

#[tokio::test]
async fn every_post_refuses_a_wrong_or_missing_csrf_value_with_403() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    for (method, path) in ROUTES.into_iter().filter(|(method, _)| *method == "POST") {
        let mismatched = format!("{}; kipu_csrf={}", browser.cookie, csrf::random_token(32));
        let wrong = request(
            method,
            path,
            Some(&mismatched),
            Some(HTML),
            &[("csrf", browser.csrf.as_str())],
        );
        assert_eq!(
            send(&fx.app, wrong).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
        let absent = request(
            method,
            path,
            Some(&browser.header()),
            Some(HTML),
            &[("name", "x")],
        );
        assert_eq!(
            send(&fx.app, absent).await.status(),
            StatusCode::FORBIDDEN,
            "{path}"
        );
    }
}

#[tokio::test]
async fn settings_redirects_to_the_profile_which_shows_the_account() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let root = send(
        &fx.app,
        get_with("/settings", Some(&browser.header()), Some(HTML)),
    )
    .await;
    assert_eq!(root.status(), StatusCode::SEE_OTHER);
    assert_eq!(root.headers()[header::LOCATION], "/settings/profile");
    let page = get_page(&fx, &browser, "/settings/profile").await;
    assert_eq!(page.status(), StatusCode::OK);
    assert_eq!(page.headers()[header::CACHE_CONTROL], "no-store");
    let body = text_of(page).await;
    assert!(body.contains("value=\"ada\""), "handle shown");
    assert!(body.contains("value=\"ada@example.org\""), "email shown");
}

#[tokio::test]
async fn invalid_profile_values_are_refused_with_422_and_the_typed_values_stay() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let long_name = "n".repeat(101);
    let cases = [
        ("   ", "ada@example.org", NAME_ERROR),
        (long_name.as_str(), "ada@example.org", NAME_ERROR),
        ("Ada\u{7}", "ada@example.org", NAME_ERROR),
        ("Ada Lovelace", "no-at-sign", EMAIL_ERROR),
        ("Ada Lovelace", "a@b@example.org", EMAIL_ERROR),
        ("Ada Lovelace", "a@localhost", EMAIL_ERROR),
        ("Ada Lovelace", "a b@example.org", EMAIL_ERROR),
    ];
    for (name, email, message) in cases {
        let fields = [("display_name", name), ("email", email)];
        let response = post(&fx, &browser, "/settings/profile", &fields).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{email}"
        );
        let body = text_of(response).await;
        assert!(body.contains(message), "{email}: {message} not shown");
    }
    let fields = [("display_name", "Ada Lovelace"), ("email", "no-at-sign")];
    let body = text_of(post(&fx, &browser, "/settings/profile", &fields).await).await;
    assert!(body.contains("value=\"no-at-sign\""), "typed email kept");
    assert!(body.contains("value=\"Ada Lovelace\""), "typed name kept");
}

#[tokio::test]
async fn a_valid_profile_is_saved_audited_and_confirmed() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = [
        ("display_name", "  Ada Lovelace  "),
        ("email", " ada@example.net "),
    ];
    let response = post(&fx, &browser, "/settings/profile", &fields).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(text_of(response).await.contains("Profile saved."));
    let id = account_id(&fx, "ada").await;
    let stored = fx.state.meta.get_account(id).await.unwrap().unwrap();
    assert_eq!(stored.display_name, "Ada Lovelace");
    assert_eq!(stored.email, "ada@example.net");
    let event = audit_event(&fx, "profile.update").await;
    assert_eq!(event.actor, id.to_string());
    assert_eq!(event.target, format!("account:{id}"));
    assert_eq!(event.detail, "{}");
}

#[tokio::test]
async fn a_wrong_current_password_is_refused_and_the_sixth_try_is_throttled() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let wrong = [
        ("current_password", "not the password"),
        ("new_password", NEW_PASSWORD),
        ("confirm_password", NEW_PASSWORD),
    ];
    for _ in 0..5 {
        let response = post(&fx, &browser, "/settings/password", &wrong).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(text_of(response)
            .await
            .contains("That is not your current password."));
    }
    let right = [
        ("current_password", PASSWORD),
        ("new_password", NEW_PASSWORD),
        ("confirm_password", NEW_PASSWORD),
    ];
    let blocked = post(&fx, &browser, "/settings/password", &right).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = blocked.headers()[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=900).contains(&wait), "{wait}");
    assert!(text_of(blocked)
        .await
        .contains("Too many wrong current passwords"));
    let id = account_id(&fx, "ada").await;
    let stored = fx.state.meta.get_account(id).await.unwrap().unwrap();
    assert!(verify_password(PASSWORD, &stored.password_hash));
}

#[tokio::test]
async fn mismatched_short_and_unchanged_new_passwords_are_refused() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let cases = [
        (
            PASSWORD,
            NEW_PASSWORD,
            "different passphrase",
            "do not match",
        ),
        (
            PASSWORD,
            "too short",
            "too short",
            "Use at least 12 characters",
        ),
        (
            PASSWORD,
            PASSWORD,
            PASSWORD,
            "differs from your current one",
        ),
    ];
    for (current, new, confirm, message) in cases {
        let fields = [
            ("current_password", current),
            ("new_password", new),
            ("confirm_password", confirm),
        ];
        let response = post(&fx, &browser, "/settings/password", &fields).await;
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY, "{new}");
        assert!(text_of(response).await.contains(message), "{message}");
    }
    let id = account_id(&fx, "ada").await;
    let stored = fx.state.meta.get_account(id).await.unwrap().unwrap();
    assert!(verify_password(PASSWORD, &stored.password_hash));
}

#[tokio::test]
async fn a_password_change_signs_out_other_sessions_and_keeps_this_one() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let other = session_for(&fx, "ada", PASSWORD).await;
    let fields = [
        ("current_password", PASSWORD),
        ("new_password", NEW_PASSWORD),
        ("confirm_password", NEW_PASSWORD),
    ];
    let response = post(&fx, &browser, "/settings/password", &fields).await;
    assert_eq!(response.status(), StatusCode::OK);
    let fresh = format!("kipu_session={}", session_value_of(&response).unwrap());
    let body = text_of(response).await;
    assert!(body.contains("Password changed. Other sessions were signed out."));
    assert!(!body.contains(PASSWORD) && !body.contains(NEW_PASSWORD));

    for old in [browser.cookie.as_str(), other.as_str()] {
        let refused = send(
            &fx.app,
            get_with("/settings/profile", Some(old), Some(HTML)),
        )
        .await;
        assert_eq!(
            refused.status(),
            StatusCode::SEE_OTHER,
            "old session still works"
        );
    }
    let kept = send(
        &fx.app,
        get_with("/settings/profile", Some(&fresh), Some(HTML)),
    )
    .await;
    assert_eq!(kept.status(), StatusCode::OK, "new session refused");
    assert_eq!(
        sign_in(&fx, "ada", PASSWORD, None).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        sign_in(&fx, "ada", NEW_PASSWORD, None).await.status(),
        StatusCode::SEE_OTHER
    );

    let event = audit_event(&fx, "password.change").await;
    assert_eq!(event.detail, "{}");
    let events = format!("{:?}", fx.state.meta.list_audit(500).await.unwrap());
    assert!(!events.contains(PASSWORD) && !events.contains(NEW_PASSWORD));
}

#[tokio::test]
async fn the_token_page_says_when_there_are_no_tokens() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let response = get_page(&fx, &browser, "/settings/tokens").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert!(text_of(response).await.contains("No tokens yet"));
}

#[tokio::test]
async fn a_new_token_shows_its_secret_once_on_the_creating_response() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = token_fields("ci", "models:read", "", "30");
    let response = post(&fx, &browser, "/settings/tokens", &fields).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let shown = text_of(response).await;
    let secret = secret_in(&shown).expect("the creating response shows the secret");
    assert_eq!(secret.len(), SECRET_LEN);
    assert!(shown.contains("Token ci was created"));
    let list = text_of(get_page(&fx, &browser, "/settings/tokens").await).await;
    assert!(list.contains(">ci<"), "token listed");
    assert!(!list.contains(&secret), "secret on the list page");
}

#[tokio::test]
async fn only_the_sha256_of_a_token_is_stored_and_never_the_secret() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = token_fields("ci", "models:read", "Lab, lab ,ml", "30");
    let secret =
        secret_in(&text_of(post(&fx, &browser, "/settings/tokens", &fields).await).await).unwrap();
    let now = timestamp::now_rfc3339();
    let hash = Digest::sha256_of(secret.as_bytes()).hex();
    assert!(fx
        .state
        .meta
        .get_live_token(&hash, &now)
        .await
        .unwrap()
        .is_some());
    assert!(fx
        .state
        .meta
        .get_live_token(&secret, &now)
        .await
        .unwrap()
        .is_none());
    let stored = tokens_of(&fx, "ada").await;
    assert_eq!(stored[0].namespaces, ["lab", "ml"]);
    let event = audit_event(&fx, "token.create").await;
    assert!(event.target.starts_with("token:tok_"));
    assert!(event.detail.contains("\"name\":\"ci\""));
    assert!(!event.detail.contains(&secret));
    let events = format!("{:?}", fx.state.meta.list_audit(500).await.unwrap());
    assert!(!events.contains(&secret));
    for file in database_files(&fx.data_dir()) {
        let bytes = std::fs::read(&file).unwrap();
        assert!(
            !contains(&bytes, secret.as_bytes()),
            "secret in {}",
            file.display()
        );
    }
}

#[tokio::test]
async fn invalid_token_requests_are_refused_and_create_nothing() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let long_name = "t".repeat(65);
    let cases = [
        ("", "models:read", "", "30"),
        (long_name.as_str(), "models:read", "", "30"),
        ("bad\u{7}name", "models:read", "", "30"),
        ("ci", "", "", "30"),
        ("ci", "admin:everything", "", "30"),
        ("ci", "models:read", "bad name!", "30"),
        ("ci", "models:read", "a", "30"),
        ("ci", "models:read", "lab", "0"),
        ("ci", "models:read", "lab", "366"),
        ("ci", "models:read", "lab", "abc"),
        ("ci", "models:read", "lab", "+5"),
    ];
    for (name, scope, namespaces, days) in cases {
        let fields = token_fields(name, scope, namespaces, days);
        let response = post(&fx, &browser, "/settings/tokens", &fields).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{name} {scope} {days}"
        );
        assert!(secret_in(&text_of(response).await).is_none());
    }
    assert_eq!(tokens_of(&fx, "ada").await.len(), 0);
}

#[tokio::test]
async fn too_many_namespaces_are_refused() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let names: Vec<String> = (0..21).map(|index| format!("team{index:02}")).collect();
    let joined = names.join(",");
    let fields = token_fields("ci", "models:read", &joined, "30");
    let response = post(&fx, &browser, "/settings/tokens", &fields).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text_of(response).await.contains(NAMESPACE_LIMIT_ERROR));
    assert_eq!(tokens_of(&fx, "ada").await.len(), 0);
}

#[tokio::test]
async fn a_lifetime_is_honoured_by_the_stored_expiry() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let before = timestamp::now_rfc3339();
    let fields = token_fields("short", "models:read", "", "1");
    let shown = text_of(post(&fx, &browser, "/settings/tokens", &fields).await).await;
    let after = timestamp::now_rfc3339();
    let secret = secret_in(&shown).expect("the secret is shown once");
    let stored = tokens_of(&fx, "ada").await;
    let lowest = crate::session::plus_seconds(&before, 86_400).unwrap();
    let highest = crate::session::plus_seconds(&after, 86_400).unwrap();
    assert!(stored[0].expires_at >= lowest && stored[0].expires_at <= highest);
    let hash = Digest::sha256_of(secret.as_bytes()).hex();
    let later = crate::session::plus_seconds(&before, 2 * 86_400).unwrap();
    assert!(fx
        .state
        .meta
        .get_live_token(&hash, &after)
        .await
        .unwrap()
        .is_some());
    assert!(fx
        .state
        .meta
        .get_live_token(&hash, &later)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_duplicate_token_name_is_a_field_error() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = token_fields("ci", "models:read", "", "30");
    assert_eq!(
        post(&fx, &browser, "/settings/tokens", &fields)
            .await
            .status(),
        StatusCode::OK
    );
    let again = post(&fx, &browser, "/settings/tokens", &fields).await;
    assert_eq!(again.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = text_of(again).await;
    assert!(body.contains(TAKEN_ERROR));
    assert!(
        secret_in(&body).is_none(),
        "a refused create shows a secret"
    );
    assert_eq!(tokens_of(&fx, "ada").await.len(), 1);
}

#[tokio::test]
async fn the_fifty_first_token_is_refused() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let owner = account_id(&fx, "ada").await.to_string();
    for index in 0..MAX_TOKENS_PER_ACCOUNT {
        let new = NewToken {
            owner_id: owner.clone(),
            name: format!("seed {index}"),
            token_hash: Digest::sha256_of(format!("seed {index}").as_bytes()).hex(),
            scopes: vec!["models:read".to_owned()],
            namespaces: Vec::new(),
            expires_at: FAR_FUTURE.to_owned(),
        };
        fx.state.meta.create_token(new).await.unwrap();
    }
    let fields = token_fields("ci", "models:read", "", "30");
    let response = post(&fx, &browser, "/settings/tokens", &fields).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text_of(response).await.contains(LIMIT_ERROR));
    assert_eq!(tokens_of(&fx, "ada").await.len(), MAX_TOKENS_PER_ACCOUNT);
}

#[tokio::test]
async fn a_created_token_authenticates_and_a_revoked_one_stops() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = token_fields("ci", "models:read", "", "30");
    let secret =
        secret_in(&text_of(post(&fx, &browser, "/settings/tokens", &fields).await).await).unwrap();
    let bearer = format!("Bearer {secret}");
    let used = send(
        &fx.app,
        get_with("/settings/profile", None, None).map_header(header::AUTHORIZATION, &bearer),
    )
    .await;
    assert_eq!(
        used.status(),
        StatusCode::FORBIDDEN,
        "the token was not accepted"
    );
    let id = tokens_of(&fx, "ada").await[0].id.to_string();
    let revoke = post(&fx, &browser, &format!("/settings/tokens/{id}/revoke"), &[]).await;
    assert_eq!(revoke.status(), StatusCode::SEE_OTHER);
    assert_eq!(revoke.headers()[header::LOCATION], "/settings/tokens");
    let after = send(
        &fx.app,
        get_with("/settings/profile", None, None).map_header(header::AUTHORIZATION, &bearer),
    )
    .await;
    assert_eq!(
        after.status(),
        StatusCode::UNAUTHORIZED,
        "a revoked token still works"
    );
    let event = audit_event(&fx, "token.revoke").await;
    assert_eq!(event.target, format!("token:{id}"));
}

#[tokio::test]
async fn revoking_another_accounts_token_or_an_unknown_id_is_404() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let grace = add_grace(&fx).await;
    let theirs = fx
        .state
        .meta
        .create_token(NewToken {
            owner_id: grace.id.to_string(),
            name: "grace ci".to_owned(),
            token_hash: Digest::sha256_of(b"graces token").hex(),
            scopes: vec!["models:read".to_owned()],
            namespaces: Vec::new(),
            expires_at: FAR_FUTURE.to_owned(),
        })
        .await
        .unwrap();
    let paths = [
        format!("/settings/tokens/{}/revoke", theirs.id),
        UNKNOWN_TOKEN.to_owned(),
        "/settings/tokens/not-an-id/revoke".to_owned(),
        format!("/settings/tokens/{}/revoke", grace.id),
    ];
    for path in &paths {
        let response = post(&fx, &browser, path, &[]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        fx.state
            .meta
            .list_tokens(&grace.id.to_string())
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn an_administrator_reads_the_audit_log_with_setup_and_sign_ins() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = [
        ("display_name", "Ada Lovelace"),
        ("email", "ada@example.net"),
    ];
    assert_eq!(
        post(&fx, &browser, "/settings/profile", &fields)
            .await
            .status(),
        StatusCode::OK
    );
    let token_fields = token_fields("ci", "models:read", "", "30");
    let created = post(&fx, &browser, "/settings/tokens", &token_fields).await;
    let secret = secret_in(&text_of(created).await).expect("the secret is shown once");
    let id = tokens_of(&fx, "ada").await[0].id.to_string();
    let revoke = format!("/settings/tokens/{id}/revoke");
    assert_eq!(
        post(&fx, &browser, &revoke, &[]).await.status(),
        StatusCode::SEE_OTHER
    );
    let response = get_page(&fx, &browser, "/admin/audit").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = text_of(response).await;
    for action in [
        "setup.completed",
        "login.succeeded",
        "profile.update",
        "token.create",
        "token.revoke",
    ] {
        assert!(
            body.contains(action),
            "{action} missing from the audit page"
        );
    }
    assert!(
        !body.contains(&secret),
        "the secret appears on the audit page"
    );
}

#[tokio::test]
async fn a_signed_in_non_administrator_is_forbidden_from_the_audit_log() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    let cookie = session_for(&fx, "grace", PASSWORD).await;
    let page = send(&fx.app, get_with("/admin/audit", Some(&cookie), Some(HTML))).await;
    assert_eq!(page.status(), StatusCode::FORBIDDEN);
    assert!(text_of(page).await.contains("Only instance administrators"));
    let api = send(&fx.app, get_with("/admin/audit", Some(&cookie), Some(JSON))).await;
    assert_eq!(api.status(), StatusCode::FORBIDDEN);
    assert_eq!(api.headers()[header::CONTENT_TYPE], PROBLEM);
}

#[tokio::test]
async fn audit_details_are_escaped_on_the_admin_page() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let event = AuditEvent {
        at: timestamp::now_rfc3339(),
        actor: "system".to_owned(),
        action: "test.injected".to_owned(),
        target: "handle:x".to_owned(),
        detail: "<script>alert(1)</script>".to_owned(),
        ip: None,
    };
    fx.state.meta.append_audit(event).await.unwrap();
    let body = text_of(get_page(&fx, &browser, "/admin/audit").await).await;
    assert!(body.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!body.contains("<script>alert(1)"));
}

#[tokio::test]
async fn an_oversized_form_is_refused_before_anything_changes() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let padding = "x".repeat(MAX_FORM_BYTES);
    let req = request(
        "POST",
        "/settings/tokens",
        Some(&browser.header()),
        Some(HTML),
        &[("name", padding.as_str()), ("csrf", browser.csrf.as_str())],
    );
    assert_eq!(send(&fx.app, req).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(tokens_of(&fx, "ada").await.len(), 0);
}

#[test]
fn repeated_names_are_kept_in_order() {
    let fields = parse_form(b"scope=models%3Aread&scope=models%3Awrite&name=ci").unwrap();
    assert_eq!(fields.all("scope"), ["models:read", "models:write"]);
    assert_eq!(fields.get("name"), Some("ci"));
    assert_eq!(fields.get("missing"), None);
}

#[test]
fn percent_escapes_decode_in_either_case_and_a_plus_is_a_space() {
    let fields = parse_form(b"a=one+two%20three&b=%2B%2b&c=%C3%A9%41").unwrap();
    assert_eq!(fields.get("a"), Some("one two three"));
    assert_eq!(fields.get("b"), Some("++"));
    assert_eq!(fields.get("c"), Some("\u{e9}A"));
}

#[test]
fn only_the_first_equals_sign_splits_and_empty_pairs_are_skipped() {
    let fields = parse_form(b"x=a%3Db=c&flag&&").unwrap();
    assert_eq!(fields.get("x"), Some("a=b=c"));
    assert_eq!(fields.get("flag"), Some(""));
    assert_eq!(fields.all("flag").len(), 1);
}

#[test]
fn invalid_utf8_and_malformed_escapes_are_refused() {
    assert_eq!(parse_form(b"name=%FF"), Err(FormError::Malformed));
    assert_eq!(parse_form(b"name=%C3"), Err(FormError::Malformed));
    for bad in [&b"name=%G1"[..], b"name=%2", b"name=%"] {
        assert_eq!(parse_form(bad), Err(FormError::Malformed), "{bad:?}");
    }
}

#[test]
fn the_size_limit_is_inclusive_and_one_byte_more_is_refused() {
    let at_limit = vec![b'a'; MAX_FORM_BYTES];
    assert!(parse_form(&at_limit).is_ok());
    let over = vec![b'a'; MAX_FORM_BYTES + 1];
    assert_eq!(parse_form(&over), Err(FormError::Unreadable));
}

#[test]
fn debug_output_names_the_fields_without_their_values() {
    let fields = parse_form(b"current_password=hunter2hunter2").unwrap();
    let shown = format!("{fields:?}");
    assert!(shown.contains("current_password"));
    assert!(!shown.contains("hunter2"));
}

#[test]
fn profile_checks_trim_and_reject_bad_names_and_addresses() {
    assert_eq!(check_display_name("  Ada  ").unwrap(), "Ada");
    assert_eq!(check_display_name(&"n".repeat(100)).unwrap().len(), 100);
    let too_long = "n".repeat(101);
    for bad in ["", "   ", too_long.as_str(), "A\tB", "A\u{0}"] {
        assert_eq!(
            check_display_name(bad).unwrap_err().field,
            "display_name",
            "{bad:?}"
        );
    }
    assert_eq!(check_email(" a@b.co ").unwrap(), "a@b.co");
    for bad in [
        "a@b", "@b.co", "a@@b.co", "a@b@c.co", "a b@c.co", "ab", "a@",
    ] {
        assert_eq!(check_email(bad).unwrap_err().field, "email", "{bad}");
    }
    let too_long = format!("{}@b.co", "a".repeat(250));
    assert!(check_email(&too_long).is_err());
}

#[test]
fn a_profile_with_two_bad_fields_reports_both() {
    let errors = check_profile("", "nope").unwrap_err();
    let fields: Vec<&str> = errors.iter().map(|error| error.field).collect();
    assert_eq!(fields, ["display_name", "email"]);
}

#[test]
fn token_names_are_trimmed_and_limited() {
    assert_eq!(validate_name(Some("  ci ")).unwrap(), "ci");
    let sixty_four = "x".repeat(64);
    let sixty_five = "x".repeat(65);
    assert_eq!(validate_name(Some(&sixty_four)).unwrap().len(), 64);
    let cases = [
        None,
        Some(""),
        Some("   "),
        Some(sixty_five.as_str()),
        Some("a\u{1b}b"),
    ];
    for bad in cases {
        assert!(validate_name(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn scopes_must_be_listed_and_repeats_are_dropped() {
    assert_eq!(
        validate_scopes(&["models:read", "models:read", "tokens:manage"]).unwrap(),
        ["models:read", "tokens:manage"]
    );
    assert!(validate_scopes(&[]).is_err());
    assert!(validate_scopes(&["models:read "]).is_err());
    assert!(validate_scopes(&["models:delete"]).is_err());
}

#[test]
fn namespaces_are_normalized_deduplicated_and_capped() {
    assert_eq!(validate_namespaces(None).unwrap().len(), 0);
    assert_eq!(
        validate_namespaces(Some("Lab, ML, lab,")).unwrap(),
        ["lab", "ml"]
    );
    for bad in ["api", "a", "bad name", "caf\u{e9}"] {
        assert!(validate_namespaces(Some(bad)).is_err(), "{bad}");
    }
    let twenty: Vec<String> = (0..20).map(|index| format!("team{index:02}")).collect();
    let listed = twenty.join(",");
    assert_eq!(validate_namespaces(Some(&listed)).unwrap().len(), 20);
    let twenty_one: Vec<String> = (0..21).map(|index| format!("team{index:02}")).collect();
    let listed = twenty_one.join(",");
    let error = validate_namespaces(Some(&listed)).unwrap_err();
    assert_eq!(error.message, NAMESPACE_LIMIT_ERROR);
}

#[test]
fn lifetimes_are_whole_days_from_one_to_the_maximum() {
    assert_eq!(MAX_TOKEN_DAYS, 365);
    assert_eq!(validate_days(Some("1")).unwrap(), 1);
    assert_eq!(validate_days(Some(" 365 ")).unwrap(), 365);
    for bad in [
        None,
        Some(""),
        Some("0"),
        Some("366"),
        Some("-1"),
        Some("+5"),
        Some("7.5"),
    ] {
        assert!(validate_days(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_token_request_reports_every_bad_field_at_once() {
    let fields = parse_form(b"name=&expires_days=0").unwrap();
    let errors = validate_request(&fields).unwrap_err();
    let names: Vec<&str> = errors.iter().map(|error| error.field).collect();
    assert_eq!(names, ["name", "scope", "expires_days"]);
    let good = parse_form(b"name=ci&scope=models%3Aread&namespaces=lab&expires_days=90").unwrap();
    let request = validate_request(&good).unwrap();
    assert_eq!(request.name, "ci");
    assert_eq!(request.days, 90);
    assert_eq!(request.namespaces, ["lab"]);
}

#[test]
fn the_secret_finder_needs_lowercase_hex_and_no_longer_run() {
    let secret = format!("kipu_{}", "ab".repeat(32));
    assert_eq!(secret_in(&format!("x {secret} y")), Some(secret.clone()));
    assert!(secret_in(&format!("{secret}0")).is_none());
    assert!(secret_in(&format!("kipu_{}", "AB".repeat(32))).is_none());
    assert!(secret_in("kipu_session").is_none());
}

/// The address of the sign-in service that the linked accounts of these tests name.
const SERVICE: &str = "https://id.example.org";
/// The values that must never pass an old-password check: empty, blank, and a missing field.
const EMPTY_PASSWORDS: [Option<&str>; 3] = [Some(""), Some(" "), None];

/// A fixture whose instance has the external sign-in service configured, with new people
/// handled as `accounts` says. The mock is returned as well, because it stops when dropped.
pub(crate) async fn fixture_with_service(accounts: NewPeople) -> (Fixture, Mock) {
    let service = Mock::start().await;
    let mut config = service.config();
    config.accounts = accounts;
    let fx = fixture_with_config(move |settings| settings.oidc = Some(config)).await;
    (fx, service)
}

/// Create `handle` as an account without a password, linked to the sign-in service, and return a
/// browser that holds a session made now.
pub(crate) async fn linked_browser(fx: &Fixture, handle: &str) -> Browser {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: handle.to_owned(),
        email: format!("{handle}@example.org"),
        password_hash: String::new(),
        instance_admin: false,
    };
    let identity = NewIdentity {
        issuer: SERVICE.to_owned(),
        subject: format!("subject-{handle}"),
        label: handle.to_owned(),
    };
    let now = timestamp::now_rfc3339();
    let account = fx
        .state
        .meta
        .create_linked_account(new, identity, &now)
        .await
        .unwrap();
    let value = session::new_cookie_value();
    let new_session = NewSession {
        id_hash: session::hash_cookie_value(&value),
        account_id: account.id,
        ip: None,
        user_agent: None,
        expires_at: session::expires_at_from_now(7),
    };
    fx.state.meta.create_session(new_session).await.unwrap();
    let cookie = format!("kipu_session={value}");
    let page = send(
        &fx.app,
        get_with("/settings/profile", Some(&cookie), Some(HTML)),
    )
    .await;
    Browser {
        csrf: cookie_of(&page).unwrap(),
        cookie,
    }
}

/// The fields of a password change: the current password as given (missing when `None`), and
/// the same new password twice.
fn change_fields(current: Option<&str>) -> Vec<(&'static str, &str)> {
    let mut fields: Vec<(&'static str, &str)> = current
        .map(|text| ("current_password", text))
        .into_iter()
        .collect();
    fields.push(("new_password", NEW_PASSWORD));
    fields.push(("confirm_password", NEW_PASSWORD));
    fields
}

/// The stored password hash of the account `handle`.
async fn hash_of(fx: &Fixture, handle: &str) -> String {
    fx.state
        .meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .unwrap()
        .password_hash
}

/// Post a sign-in form for `handle` with `password` (missing when `None`) and a fresh CSRF value.
async fn login_attempt(fx: &Fixture, handle: &str, password: Option<&str>) -> Response {
    let page = send(&fx.app, get_with("/login", None, Some(HTML))).await;
    let csrf = cookie_of(&page).unwrap();
    let mut fields = vec![("handle", handle), ("csrf", csrf.as_str())];
    if let Some(text) = password {
        fields.push(("password", text));
    }
    let cookie = format!("kipu_csrf={csrf}");
    send(&fx.app, form_request("/login", Some(&cookie), &fields)).await
}

#[tokio::test]
async fn the_password_form_is_not_offered_and_refused_for_an_account_without_one() {
    let (fx, _service) = fixture_with_service(NewPeople::Existing).await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let linus = linked_browser(&fx, "linus").await;
    let page = text_of(get_page(&fx, &linus, "/settings/profile").await).await;
    assert!(page.contains("Your account has no password."), "{page}");
    assert!(!page.contains("current_password"), "{page}");
    for current in [Some(""), Some(" "), None, Some(NEW_PASSWORD)] {
        let response = post(&fx, &linus, "/settings/password", &change_fields(current)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{current:?}");
        let body = text_of(response).await;
        assert!(body.contains("Your account has no password."), "{body}");
    }
    assert_eq!(hash_of(&fx, "linus").await, "");
}

#[tokio::test]
async fn an_empty_current_password_never_passes_for_an_account_with_one() {
    let fx = fixture().await;
    let ada = ada_browser(&fx).await;
    for current in EMPTY_PASSWORDS {
        let response = post(&fx, &ada, "/settings/password", &change_fields(current)).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{current:?}"
        );
        let body = text_of(response).await;
        assert!(body.contains("That is not your current password."));
    }
    assert!(verify_password(PASSWORD, &hash_of(&fx, "ada").await));
}

#[tokio::test]
async fn sign_in_never_passes_with_an_empty_password_and_signs_in_with_the_right_one() {
    let (fx, _service) = fixture_with_service(NewPeople::Existing).await;
    complete_setup(&fx, "ada", PASSWORD).await;
    linked_browser(&fx, "linus").await;
    for handle in ["ada", "linus"] {
        for password in EMPTY_PASSWORDS {
            let response = login_attempt(&fx, handle, password).await;
            assert!(
                session_value_of(&response).is_none(),
                "{handle} {password:?}"
            );
        }
    }
    let response = login_attempt(&fx, "ada", Some(PASSWORD)).await;
    assert!(session_value_of(&response).is_some());
}
