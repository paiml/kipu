// SPDX-License-Identifier: Apache-2.0
//! Sign-in, sign-out, sessions, bearer tokens, the open-redirect rules and the throttle, driven
//! through the real router. The helpers are `pub(crate)` so that later route tests can reuse them.

use axum::body::Body;
use axum::extract::{Extension, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::get as route_get;
use axum::Router;
use kipu_core::{timestamp, Digest, EntityId, IdKind};
use kipu_meta::{NewAccount, NewSession, NewToken};

use crate::auth::{authenticate, require_scope, require_signed_in, Auth};
use crate::csrf;
use crate::password::hash_password;
use crate::session;
use crate::state::AppState;
use crate::tests::{
    complete_setup, cookie_of, encode, fixture, fixture_with_base_url, get, send, text_of, Fixture,
    HTML, PASSWORD,
};

const PROBLEM: &str = "application/problem+json";
const FAR_FUTURE: &str = "2999-01-01T00:00:00Z";
const LONG_PAST: &str = "2020-01-01T00:00:00Z";
const SVG_NAMESPACE: &str = r#"xmlns="http://www.w3.org/2000/svg""#;
const INCORRECT: &str = "Handle or password is incorrect.";

/// Builder-style header setting for test requests.
pub(crate) trait WithHeader {
    /// The request with `name` set to `value`.
    fn map_header(self, name: HeaderName, value: &str) -> Self;
}

impl WithHeader for Request<Body> {
    fn map_header(mut self, name: HeaderName, value: &str) -> Self {
        self.headers_mut()
            .insert(name, HeaderValue::from_str(value).unwrap());
        self
    }
}

/// A POST with an arbitrary `Cookie` header, or none.
pub(crate) fn form_request(
    path: &str,
    cookie_header: Option<&str>,
    fields: &[(&str, &str)],
) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookies) = cookie_header {
        builder = builder.header(header::COOKIE, cookies);
    }
    builder.body(Body::from(encode(fields))).unwrap()
}

/// A GET with an arbitrary `Cookie` header and `Accept` header.
pub(crate) fn get_with(
    path: &str,
    cookie_header: Option<&str>,
    accept: Option<&str>,
) -> Request<Body> {
    let request = get(path, accept);
    if let Some(cookies) = cookie_header {
        return request.map_header(header::COOKIE, cookies);
    }
    request
}

/// Every `Set-Cookie` line of a response.
pub(crate) fn set_cookie_lines(response: &Response) -> Vec<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(str::to_owned)
        .collect()
}

/// The session value that a response sets, when it sets a non-empty one.
pub(crate) fn session_value_of(response: &Response) -> Option<String> {
    let lines = set_cookie_lines(response);
    lines
        .iter()
        .find_map(|line| line.strip_prefix("kipu_session="))
        .and_then(|rest| rest.split(';').next())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// A CSRF value from a fresh sign-in page.
async fn login_csrf(fx: &Fixture) -> String {
    let page = send(&fx.app, get("/login", Some(HTML))).await;
    cookie_of(&page).unwrap()
}

/// Submit the sign-in form as `handle` with `password`, optionally with a `next` path.
pub(crate) async fn sign_in(
    fx: &Fixture,
    handle: &str,
    password: &str,
    next: Option<&str>,
) -> Response {
    let csrf = login_csrf(fx).await;
    let cookie = format!("kipu_csrf={csrf}");
    let mut fields = vec![
        ("handle", handle),
        ("password", password),
        ("csrf", csrf.as_str()),
    ];
    if let Some(next) = next {
        fields.push(("next", next));
    }
    send(&fx.app, form_request("/login", Some(&cookie), &fields)).await
}

/// A second, non-administrator account named `grace`, with the shared test password.
pub(crate) async fn add_grace(fx: &Fixture) -> kipu_meta::Account {
    let new = NewAccount {
        handle: "grace".to_owned(),
        display_name: "Grace".to_owned(),
        email: "grace@example.org".to_owned(),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    fx.state.meta.create_account(new).await.unwrap()
}

/// Complete setup as `ada`, sign in, and return the `Cookie` header value of the session.
pub(crate) async fn signed_in_cookie(fx: &Fixture) -> String {
    complete_setup(fx, "ada", PASSWORD).await;
    let response = sign_in(fx, "ada", PASSWORD, None).await;
    let value = session_value_of(&response).unwrap();
    format!("kipu_session={value}")
}

/// The stored id of the account with `handle`.
pub(crate) async fn account_id(fx: &Fixture, handle: &str) -> EntityId {
    fx.state
        .meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .unwrap()
        .id
}

/// Create a token for `owner` and return its plaintext. Only its SHA-256 is stored.
pub(crate) async fn make_token(
    fx: &Fixture,
    owner: &str,
    scopes: &[&str],
    expires_at: &str,
) -> String {
    let token = format!("kipu_{}", csrf::random_token(32));
    fx.state
        .meta
        .create_token(NewToken {
            owner_id: owner.to_owned(),
            name: format!("token {}", csrf::random_token(4)),
            token_hash: Digest::sha256_of(token.as_bytes()).hex(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            namespaces: Vec::new(),
            expires_at: expires_at.to_owned(),
        })
        .await
        .unwrap();
    token
}

/// Every page must satisfy the shared document rules: shape, landmarks, no third-party URLs, and
/// no script or inline style.
fn assert_page_rules(html: &str) {
    assert_shared_rules(html);
    for landmark in ["<header", "<nav", "<footer"] {
        assert!(html.contains(landmark), "missing {landmark}");
    }
    assert!(html.contains(r##"href="#main""##), "missing skip link");
}

/// The log in page is a card of its own: it needs a main landmark but no header, navigation or
/// footer.
fn assert_bare_page_rules(html: &str) {
    assert_shared_rules(html);
    assert!(
        !html.contains("<header") && !html.contains("<nav"),
        "site chrome on a bare page"
    );
}

fn assert_shared_rules(html: &str) {
    assert!(html.starts_with("<!DOCTYPE html>"), "missing doctype");
    assert!(html.contains(r#"<html lang="en">"#), "missing lang");
    for landmark in ["<main", "<title>"] {
        assert!(html.contains(landmark), "missing {landmark}");
    }
    let stripped = html.replace(SVG_NAMESPACE, "");
    assert!(!stripped.contains("http://") && !stripped.contains("https://"));
    for (start, _) in html.match_indices("<script") {
        let tag = html[start..].split('>').next().unwrap_or_default();
        assert!(tag.contains(" src=\""), "inline script: {tag}");
    }
    assert!(!html.contains(" style=\""), "inline style");
    assert!(!html.contains(" onclick="), "inline handler");
}

/// The probe route answers for any caller, using the real middleware and helpers.
async fn probe(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    headers: HeaderMap,
) -> Response {
    let principal = match require_signed_in(&auth, "/probe", &headers, &state) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    match require_scope(&principal, "models:write", &state) {
        Ok(()) => format!("hello {}", principal.account.handle).into_response(),
        Err(response) => response,
    }
}

/// A router with only the probe route, behind the real authentication middleware.
fn probe_app(fx: &Fixture) -> Router {
    Router::new()
        .route("/probe", route_get(probe))
        .layer(from_fn_with_state(fx.state.clone(), authenticate))
        .with_state(fx.state.clone())
}

#[tokio::test]
async fn sign_in_page_carries_a_csrf_cookie_and_the_next_path() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = send(&fx.app, get("/login?next=/models", Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::OK);
    let csrf = cookie_of(&response).unwrap();
    let body = text_of(response).await;
    assert!(body.contains("name=\"next\""));
    assert!(body.contains("/models"));
    assert!(body.contains(&csrf));
    assert!(body.contains("name=\"handle\""));
}

#[tokio::test]
async fn sign_in_page_and_signed_in_home_pass_the_document_rules() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let login = text_of(send(&fx.app, get("/login", Some(HTML))).await).await;
    assert_bare_page_rules(&login);
    let home = send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await;
    assert_page_rules(&text_of(home).await);
}

#[tokio::test]
async fn successful_sign_in_sets_a_hardened_cookie_and_redirects() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = sign_in(&fx, "ada", PASSWORD, None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/");
    let lines = set_cookie_lines(&response);
    let session_line = lines
        .iter()
        .find(|line| line.starts_with("kipu_session="))
        .unwrap();
    assert!(session_line.contains("HttpOnly"), "{session_line}");
    assert!(session_line.contains("SameSite=Lax"), "{session_line}");
    assert!(session_line.contains("Path=/"), "{session_line}");
    assert!(session_line.contains("Max-Age=604800"), "{session_line}");
    assert!(!session_line.contains("Secure"), "{session_line}");
    assert!(lines
        .iter()
        .any(|line| line.starts_with("kipu_csrf=") && line.contains("Max-Age=0")));
}

#[tokio::test]
async fn https_base_url_marks_the_session_cookie_secure() {
    let fx = fixture_with_base_url("https://kipu.example.org").await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = sign_in(&fx, "ada", PASSWORD, None).await;
    let lines = set_cookie_lines(&response);
    let session_line = lines
        .iter()
        .find(|line| line.starts_with("kipu_session="))
        .unwrap();
    assert!(session_line.ends_with("; Secure"), "{session_line}");
}

#[tokio::test]
async fn the_database_holds_only_the_hash_of_the_session_value() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = sign_in(&fx, "ada", PASSWORD, None).await;
    let value = session_value_of(&response).unwrap();
    let now = timestamp::now_rfc3339();
    let stored = fx
        .state
        .meta
        .get_live_session(&session::hash_cookie_value(&value), &now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.account_id, account_id(&fx, "ada").await);
    assert!(fx
        .state
        .meta
        .get_live_session(&value, &now)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn wrong_password_and_unknown_handle_answer_the_same() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let wrong = sign_in(&fx, "ada", "not the password at all", None).await;
    let unknown = sign_in(&fx, "nobody-here", PASSWORD, None).await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    let wrong_csrf = cookie_of(&wrong).unwrap();
    let unknown_csrf = cookie_of(&unknown).unwrap();
    let wrong_body = text_of(wrong).await.replace(&wrong_csrf, "CSRF");
    let unknown_body = text_of(unknown).await.replace(&unknown_csrf, "CSRF");
    assert_eq!(wrong_body, unknown_body);
    assert!(wrong_body.contains(INCORRECT));
    assert!(!wrong_body.contains(PASSWORD));
}

#[tokio::test]
async fn five_failures_block_the_handle_and_a_correct_password_is_refused_too() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    for _ in 0..5 {
        let response = sign_in(&fx, "ada", "wrong guess here", None).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = sign_in(&fx, "ada", PASSWORD, None).await;
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = blocked.headers()[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=900).contains(&wait), "{wait}");
    assert_eq!(blocked.headers()[header::CONTENT_TYPE], PROBLEM);
    let body = text_of(blocked).await;
    assert!(body.contains("rate-limited"));
    assert!(!body.contains("name=\"handle\""));
    assert_eq!(
        sign_in(&fx, "ADA", PASSWORD, None).await.status(),
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn a_different_handle_is_not_blocked() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    for _ in 0..5 {
        sign_in(&fx, "ada", "wrong guess here", None).await;
    }
    let other = sign_in(&fx, "grace", PASSWORD, None).await;
    assert_eq!(other.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_successful_sign_in_clears_the_failure_count() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    for _ in 0..4 {
        sign_in(&fx, "ada", "wrong guess here", None).await;
    }
    assert_eq!(
        sign_in(&fx, "ada", PASSWORD, None).await.status(),
        StatusCode::SEE_OTHER
    );
    for _ in 0..4 {
        assert_eq!(
            sign_in(&fx, "ada", "wrong guess here", None).await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        sign_in(&fx, "ada", PASSWORD, None).await.status(),
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn failed_sign_ins_are_audited_without_the_password() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let long_handle = "x".repeat(100);
    let refused = sign_in(&fx, &long_handle, "wrong guess here", None).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let events = fx.state.meta.list_audit(10).await.unwrap();
    let failed = events
        .iter()
        .find(|event| event.action == "login.failed")
        .unwrap();
    assert_eq!(failed.actor, "anonymous");
    assert_eq!(failed.target, format!("handle:{}", "x".repeat(64)));
    assert_eq!(failed.detail, "{}");
    assert!(failed.ip.is_none());
    assert!(!format!("{events:?}").contains("wrong guess here"));
}

#[tokio::test]
async fn successful_sign_in_and_sign_out_are_audited() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let ada = account_id(&fx, "ada").await.to_string();
    let csrf =
        cookie_of(&send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await).unwrap();
    let csrf_cookie = format!("{cookie}; kipu_csrf={csrf}");
    send(
        &fx.app,
        form_request("/logout", Some(&csrf_cookie), &[("csrf", csrf.as_str())]),
    )
    .await;
    let events = fx.state.meta.list_audit(10).await.unwrap();
    let succeeded = events
        .iter()
        .find(|event| event.action == "login.succeeded")
        .unwrap();
    assert_eq!(succeeded.actor, ada);
    assert_eq!(succeeded.target, format!("account:{ada}"));
    let logout = events
        .iter()
        .find(|event| event.action == "logout")
        .unwrap();
    assert_eq!(logout.actor, ada);
}

#[tokio::test]
async fn sign_out_ends_the_session_and_the_old_cookie_no_longer_works() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let home = send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await;
    let csrf = cookie_of(&home).unwrap();
    assert!(text_of(home).await.contains("action=\"/logout\""));

    let cookies = format!("{cookie}; kipu_csrf={csrf}");
    let response = send(
        &fx.app,
        form_request("/logout", Some(&cookies), &[("csrf", csrf.as_str())]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/");
    assert!(set_cookie_lines(&response)
        .iter()
        .any(|line| line.starts_with("kipu_session=") && line.contains("Max-Age=0")));

    let after = send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await;
    let body = text_of(after).await;
    assert!(body.contains("Log in"));
    assert!(!body.contains("action=\"/logout\""));
}

#[tokio::test]
async fn sign_out_is_idempotent_for_anonymous_callers() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let csrf = login_csrf(&fx).await;
    let cookie = format!("kipu_csrf={csrf}");
    let response = send(
        &fx.app,
        form_request("/logout", Some(&cookie), &[("csrf", csrf.as_str())]),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/");
}

#[tokio::test]
async fn sign_in_and_sign_out_without_a_matching_csrf_are_forbidden() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let csrf = login_csrf(&fx).await;

    let login_no_cookie = form_request(
        "/login",
        None,
        &[("handle", "ada"), ("password", PASSWORD), ("csrf", "abc")],
    );
    assert_eq!(
        send(&fx.app, login_no_cookie).await.status(),
        StatusCode::FORBIDDEN
    );

    let login_no_field = form_request(
        "/login",
        Some(&format!("kipu_csrf={csrf}")),
        &[("handle", "ada"), ("password", PASSWORD)],
    );
    assert_eq!(
        send(&fx.app, login_no_field).await.status(),
        StatusCode::FORBIDDEN
    );

    let logout_wrong = form_request(
        "/logout",
        Some(&format!("{cookie}; kipu_csrf={csrf}")),
        &[("csrf", "not-the-value")],
    );
    assert_eq!(
        send(&fx.app, logout_wrong).await.status(),
        StatusCode::FORBIDDEN
    );

    let still_in = send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await;
    assert!(text_of(still_in).await.contains("action=\"/logout\""));
}

#[tokio::test]
async fn unsafe_next_values_all_land_on_the_root() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    for next in [
        "//evil.example",
        "https://evil.example",
        "/\\evil",
        "javascript:alert(1)",
        "/with space",
        "/tab\there",
        "/line\nbreak",
        "relative/path",
    ] {
        let response = sign_in(&fx, "ada", PASSWORD, Some(next)).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{next:?}");
        assert_eq!(response.headers()[header::LOCATION], "/", "{next:?}");
    }
}

#[tokio::test]
async fn a_safe_next_is_followed() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = sign_in(&fx, "ada", PASSWORD, Some("/models/ada/x?tab=files")).await;
    assert_eq!(
        response.headers()[header::LOCATION],
        "/models/ada/x?tab=files"
    );
}

#[tokio::test]
async fn signed_in_visitors_to_the_sign_in_page_are_sent_on() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let response = send(
        &fx.app,
        get_with("/login?next=/models", Some(&cookie), Some(HTML)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/models");
}

#[tokio::test]
async fn a_valid_bearer_token_gives_access_and_records_its_use() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let owner = account_id(&fx, "ada").await.to_string();
    let token = make_token(&fx, &owner, &["models:write"], FAR_FUTURE).await;
    let response = send(
        &probe_app(&fx),
        get_with("/probe", None, None)
            .map_header(header::AUTHORIZATION, &format!("Bearer {token}")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text_of(response).await, "hello ada");
    let tokens = fx.state.meta.list_tokens(&owner).await.unwrap();
    assert!(tokens.iter().any(|stored| stored.last_used_at.is_some()));
}

#[tokio::test]
async fn a_token_without_the_needed_scope_is_forbidden_as_json() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let owner = account_id(&fx, "ada").await.to_string();
    let token = make_token(&fx, &owner, &["models:read"], FAR_FUTURE).await;
    let response = send(
        &probe_app(&fx),
        get_with("/probe", None, None)
            .map_header(header::AUTHORIZATION, &format!("Bearer {token}")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(response.headers()[header::CONTENT_TYPE], PROBLEM);
    assert!(text_of(response).await.contains("forbidden"));
}

#[tokio::test]
async fn anonymous_probe_is_a_401_challenge_for_api_clients_and_a_redirect_for_browsers() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let api = send(
        &probe_app(&fx),
        get_with("/probe", None, Some("application/json")),
    )
    .await;
    assert_eq!(api.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(api.headers()[header::WWW_AUTHENTICATE], "Bearer");
    let browser = send(&probe_app(&fx), get_with("/probe", None, Some(HTML))).await;
    assert_eq!(browser.status(), StatusCode::SEE_OTHER);
    assert_eq!(browser.headers()[header::LOCATION], "/login?next=%2Fprobe");
}

#[tokio::test]
async fn unknown_or_malformed_bearer_is_a_401_problem() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let unknown = format!("Bearer kipu_{}", csrf::random_token(32));
    for value in [unknown.as_str(), "Bearer nope", "Bearer kipu_xyz"] {
        let response = send(
            &fx.app,
            get_with("/", None, Some(HTML)).map_header(header::AUTHORIZATION, value),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{value}");
        assert_eq!(response.headers()[header::CONTENT_TYPE], PROBLEM, "{value}");
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
        let body = text_of(response).await;
        assert!(body.contains("/problems/unauthenticated"), "{body}");
    }
}

#[tokio::test]
async fn expired_bearer_is_a_401() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let owner = account_id(&fx, "ada").await.to_string();
    let token = make_token(&fx, &owner, &["models:read"], LONG_PAST).await;
    let response = send(
        &fx.app,
        get_with("/", None, None).map_header(header::AUTHORIZATION, &format!("Bearer {token}")),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_bad_bearer_never_falls_back_but_other_schemes_are_ignored() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let bogus = format!("Bearer kipu_{}", csrf::random_token(32));
    let response = send(
        &fx.app,
        get_with("/models", Some(&cookie), Some(HTML)).map_header(header::AUTHORIZATION, &bogus),
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    let basic = send(
        &fx.app,
        get_with("/models", Some(&cookie), Some(HTML))
            .map_header(header::AUTHORIZATION, "Basic YWRhOnB3"),
    )
    .await;
    assert_eq!(basic.status(), StatusCode::OK);
    let page = text_of(basic).await;
    assert!(
        page.contains("Log out"),
        "a proxy's Basic header must not hide the session"
    );
}

#[tokio::test]
async fn a_token_owned_by_an_organization_or_a_missing_account_is_refused() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let org = EntityId::generate(IdKind::Org).to_string();
    let missing = EntityId::generate(IdKind::Account).to_string();
    for owner in [org, missing] {
        let token = make_token(&fx, &owner, &["models:write"], FAR_FUTURE).await;
        let response = send(
            &probe_app(&fx),
            get_with("/probe", None, None)
                .map_header(header::AUTHORIZATION, &format!("Bearer {token}")),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{owner}");
    }
}

#[tokio::test]
async fn an_expired_session_cookie_is_anonymous() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let value = session::new_cookie_value();
    fx.state
        .meta
        .create_session(NewSession {
            id_hash: session::hash_cookie_value(&value),
            account_id: account_id(&fx, "ada").await,
            ip: None,
            user_agent: None,
            expires_at: LONG_PAST.to_owned(),
        })
        .await
        .unwrap();
    let response = send(
        &fx.app,
        get_with(
            "/models",
            Some(&format!("kipu_session={value}")),
            Some(HTML),
        ),
    )
    .await;
    let body = text_of(response).await;
    assert!(body.contains("Log in"));
}

#[tokio::test]
async fn sign_in_and_sign_out_are_503_while_setup_is_pending() {
    let fx = fixture().await;
    let page = send(&fx.app, get("/login", Some(HTML))).await;
    assert_eq!(page.status(), StatusCode::SERVICE_UNAVAILABLE);
    let submit = send(
        &fx.app,
        form_request(
            "/login",
            Some("kipu_csrf=abc"),
            &[("handle", "ada"), ("password", PASSWORD), ("csrf", "abc")],
        ),
    )
    .await;
    assert_eq!(submit.status(), StatusCode::SERVICE_UNAVAILABLE);
    let logout = send(
        &fx.app,
        form_request("/logout", Some("kipu_csrf=abc"), &[("csrf", "abc")]),
    )
    .await;
    assert_eq!(logout.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn passwords_and_session_values_never_appear_in_response_bodies() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let failed = sign_in(&fx, "ada", "wrong guess here", None).await;
    let failed_body = text_of(failed).await;
    let success = sign_in(&fx, "ada", PASSWORD, None).await;
    let value = session_value_of(&success).unwrap();
    let cookie = format!("kipu_session={value}");
    let mut bodies = vec![failed_body];
    bodies.push(text_of(success).await);
    bodies.push(text_of(send(&fx.app, get("/login", Some(HTML))).await).await);
    bodies.push(text_of(send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await).await);
    for body in &bodies {
        assert!(!body.contains(PASSWORD), "password in body");
        assert!(!body.contains(&value), "session value in body");
    }
}

#[tokio::test]
async fn signed_in_home_mints_a_csrf_value_when_none_is_sent() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let response = send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await;
    let csrf = cookie_of(&response).unwrap();
    assert_eq!(csrf.len(), 64);
}
