// SPDX-License-Identifier: Apache-2.0
//! The external sign-in through the real router, against the test provider of `oidc_mock`: the
//! sign-in and link flows, the refusals of the callback, and the answers when `[oidc]` is absent.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::Url;
use serde_json::{json, Value};

use crate::auth::percent_encode;
use crate::auth_tests::get_with;
use crate::browser_tests::{browser, page, Browser, FORM};
use crate::config::Config;
use crate::oidc_mock::{Answer, Mock, Route, CLIENT_ID};
use crate::oidc_settings::NewPeople;
use crate::s3_settings::CredentialRef;
use crate::state::AppState;
use crate::tests::{
    complete_setup, cookie_of, encode, fixture, fixture_with_config, get, send, text_of, Fixture,
    HTML, PASSWORD,
};

const SERVICE: &str = "Test service";
const INCORRECT: &str = "Handle or password is incorrect.";
const INVALID: &str = "The sign-in could not be verified. Start again.";
const REFUSED: &str = "The sign-in service refused the sign-in.";
const UNREACHABLE: &str = "The sign-in service could not be reached.";
const UNTRUSTED: &str = "The sign-in service gave an answer that cannot be trusted.";
const NO_ACCOUNT: &str = "No account here is linked to this sign-in.";
const UNLINKED: &str = "The sign-in is unlinked from this account.";
const LINK_BUTTON: &str = "Link account";

/// A fixture whose `[oidc]` table points at `mock`, with the administrator `ada` set up.
async fn with_service(mock: &Mock) -> Fixture {
    let oidc = mock.config();
    let fx = fixture_with_config(move |config| config.oidc = Some(oidc)).await;
    complete_setup(&fx, "ada", PASSWORD).await;
    fx
}

/// The value of the cookie `name` that a response sets, or `None` when it sets none or clears it.
pub(crate) fn cookie_value(response: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .and_then(|rest| rest.split(';').next())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Whether the response clears the sign-in cookie.
fn clears_flow(response: &Response) -> bool {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .any(|line| line.starts_with("kipu_oidc=;") && line.contains("Max-Age=0"))
}

/// The rules of every callback answer: never stored, and the sign-in cookie cleared.
fn assert_callback_rules(response: &Response) {
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert!(clears_flow(response), "the sign-in cookie is not cleared");
}

/// The `Location` header of a response, or an empty text.
pub(crate) fn location_of(response: &Response) -> String {
    response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

/// One query value of an address, or an empty text when it has none.
pub(crate) fn param(address: &str, key: &str) -> String {
    Url::parse(address)
        .ok()
        .and_then(|url| {
            url.query_pairs()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.into_owned())
        })
        .unwrap_or_default()
}

/// The service address that a page offers in a link, with its `&amp;` escapes undone.
pub(crate) fn authorize_href(body: &str) -> String {
    body.split("href=\"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .find(|href| href.contains("/authorize"))
        .map(|href| href.replace("&amp;", "&"))
        .unwrap_or_default()
}

/// A GET of the callback with the cookies given and the query text.
pub(crate) async fn callback(fx: &Fixture, cookies: Option<&str>, query: &str) -> Response {
    let path = format!("/login/oidc/callback?{query}");
    send(&fx.app, get_with(&path, cookies, Some(HTML))).await
}

/// A form post of a signed-in browser, which carries its own CSRF value.
pub(crate) async fn post(
    fx: &Fixture,
    browser: &Browser,
    path: &str,
    fields: &[(&str, &str)],
) -> Response {
    let mut all = fields.to_vec();
    all.push(("csrf", browser.csrf.as_str()));
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, browser.header())
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&all)))
        .unwrap();
    send(&fx.app, request).await
}

/// Start a sign-in with `next`, from a browser with no session. Returns the sign-in cookie value
/// and the service address that the redirect gave.
pub(crate) async fn start_flow(fx: &Fixture, next: &str) -> (String, String) {
    let path = format!("/login/oidc?next={}", percent_encode(next));
    let started = send(&fx.app, get_with(&path, None, Some(HTML))).await;
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    let flow = cookie_value(&started, "kipu_oidc").unwrap();
    (flow, location_of(&started))
}

/// The query text of a callback that carries a code of `mock` for the flow at `address`.
pub(crate) fn query_for(mock: &Mock, address: &str, claims: Value) -> String {
    let code = mock.issue(&param(address, "nonce"), claims);
    format!("code={code}&state={}", param(address, "state"))
}

/// Sign in through the service from a browser with no session. Returns the callback's answer and
/// the service address of the sign-in.
async fn sign_in_through(
    fx: &Fixture,
    mock: &Mock,
    next: &str,
    claims: Value,
) -> (Response, String) {
    let (flow, address) = start_flow(fx, next).await;
    let query = query_for(mock, &address, claims);
    let answer = callback(fx, Some(&format!("kipu_oidc={flow}")), &query).await;
    (answer, address)
}

/// Start the link from `browser`. Returns the sign-in cookie value and the service address.
async fn begin_link(fx: &Fixture, browser: &Browser) -> (String, String) {
    let response = post(
        fx,
        browser,
        "/settings/identity/link",
        &[("current_password", PASSWORD)],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let flow = cookie_value(&response, "kipu_oidc").unwrap();
    let body = text_of(response).await;
    assert!(body.contains("Continue to Test service"));
    (flow, authorize_href(&body))
}

/// Link the account of `browser` through the service, as the person would, and return the answer.
async fn link_through(fx: &Fixture, mock: &Mock, browser: &Browser) -> Response {
    let (flow, address) = begin_link(fx, browser).await;
    let query = query_for(mock, &address, json!({}));
    let cookies = format!("kipu_oidc={flow}; {}", browser.header());
    callback(fx, Some(&cookies), &query).await
}

/// Check a refused callback: its status, its sentence, and the rules of every callback answer.
async fn expect_refusal(answer: Response, status: StatusCode, sentence: &str) {
    assert_eq!(answer.status(), status);
    assert_callback_rules(&answer);
    let body = text_of(answer).await;
    assert!(body.contains(sentence), "{body}");
}

#[tokio::test]
async fn the_button_shows_on_the_login_page_only_when_configured() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let body = text_of(send(&fx.app, get("/login", Some(HTML))).await).await;
    assert!(body.contains(&format!("Log in with {SERVICE}")));
    assert!(body.contains("/login/oidc?next="));

    let plain = fixture().await;
    let body = text_of(send(&plain.app, get("/login", Some(HTML))).await).await;
    assert!(!body.contains("Log in with"));
}

#[tokio::test]
async fn the_service_gets_the_exact_redirect_pkce_scopes_and_a_hardened_cookie() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let path = "/login/oidc?next=/models";
    let started = send(&fx.app, get_with(path, None, Some(HTML))).await;
    assert_eq!(started.status(), StatusCode::SEE_OTHER);
    let address = location_of(&started);
    let redirect = format!("{}/login/oidc/callback", fx.state.config.server.base_url);
    assert_eq!(param(&address, "redirect_uri"), redirect);
    assert_eq!(param(&address, "code_challenge_method"), "S256");
    assert_eq!(param(&address, "response_type"), "code");
    assert_eq!(param(&address, "client_id"), CLIENT_ID);
    assert_eq!(
        param(&address, "scope"),
        "openid profile email offline_access"
    );
    assert_ne!(param(&address, "state"), "");
    assert_ne!(param(&address, "nonce"), "");
    assert_ne!(param(&address, "code_challenge"), "");

    let line = started
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .find(|line| line.starts_with("kipu_oidc="))
        .unwrap()
        .to_owned();
    assert!(line.contains("HttpOnly") && line.contains("SameSite=Lax"));
    assert!(line.contains("Path=/login/oidc") && line.contains("Max-Age=600"));
}

#[tokio::test]
async fn link_then_sign_out_then_sign_in_through_the_service_starts_a_session() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let ada = browser(&fx, "ada").await;
    let linked = link_through(&fx, &mock, &ada).await;
    assert_eq!(location_of(&linked), "/settings/identity?notice=linked");
    assert_callback_rules(&linked);
    let signed_out = post(&fx, &ada, "/logout", &[]).await;
    assert_eq!(signed_out.status(), StatusCode::SEE_OTHER);

    let (signed, address) = sign_in_through(&fx, &mock, "/models", json!({})).await;
    assert_eq!(signed.status(), StatusCode::SEE_OTHER);
    assert_eq!(location_of(&signed), "/models");
    assert_callback_rules(&signed);
    let session = cookie_value(&signed, "kipu_session").unwrap();
    let home = send(
        &fx.app,
        get_with(
            "/models",
            Some(&format!("kipu_session={session}")),
            Some(HTML),
        ),
    )
    .await;
    assert_eq!(home.status(), StatusCode::OK);

    let request = mock.last_token_request().unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, request.code_verifier.as_bytes());
    assert_eq!(
        URL_SAFE_NO_PAD.encode(digest.as_ref()),
        param(&address, "code_challenge")
    );
    assert_eq!(
        request.redirect_uri,
        format!("{}/login/oidc/callback", fx.state.config.server.base_url)
    );
    assert_eq!(request.grant_type, "authorization_code");
}

#[tokio::test]
async fn unlink_needs_the_password_and_then_the_service_no_longer_signs_in() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let ada = browser(&fx, "ada").await;
    link_through(&fx, &mock, &ada).await;

    let wrong = post(
        &fx,
        &ada,
        "/settings/identity/unlink",
        &[("current_password", "nope")],
    )
    .await;
    assert_eq!(wrong.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text_of(wrong).await.contains("not right"));

    let removed = post(
        &fx,
        &ada,
        "/settings/identity/unlink",
        &[("current_password", PASSWORD)],
    )
    .await;
    assert_eq!(removed.status(), StatusCode::OK);
    assert!(text_of(removed).await.contains(UNLINKED));
    let (status, body) = page(&fx, &ada, "/settings/identity").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(LINK_BUTTON));

    let (answer, _) = sign_in_through(&fx, &mock, "/", json!({})).await;
    expect_refusal(answer, StatusCode::FORBIDDEN, NO_ACCOUNT).await;
}

#[tokio::test]
async fn every_refusal_of_the_callback_is_a_fixed_sentence_with_the_cookie_cleared() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;

    let no_cookie = callback(&fx, None, "code=x&state=y").await;
    expect_refusal(no_cookie, StatusCode::BAD_REQUEST, INVALID).await;

    let (flow, address) = start_flow(&fx, "/").await;
    let cookies = format!("kipu_oidc={flow}");
    let code = mock.issue(&param(&address, "nonce"), json!({}));
    let wrong_state = callback(&fx, Some(&cookies), &format!("code={code}&state=other")).await;
    expect_refusal(wrong_state, StatusCode::BAD_REQUEST, INVALID).await;

    let state = param(&address, "state");
    let foreign = format!("code={code}&state={state}&iss=https%3A%2F%2Felsewhere.example");
    expect_refusal(
        callback(&fx, Some(&cookies), &foreign).await,
        StatusCode::BAD_REQUEST,
        INVALID,
    )
    .await;

    let hostile =
        format!("state={state}&error=%3Cscript%3Ealert(1)%3C%2Fscript%3E&error_description=x");
    let refused = callback(&fx, Some(&cookies), &hostile).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    let body = text_of(refused).await;
    assert!(
        body.contains(REFUSED) && !body.contains("alert(1)"),
        "{body}"
    );

    mock.replace(
        Route::Token,
        Answer::Body(StatusCode::BAD_REQUEST, "{}".into()),
    );
    let token_refused = callback(&fx, Some(&cookies), &format!("code={code}&state={state}")).await;
    mock.restore(Route::Token);
    expect_refusal(token_refused, StatusCode::FORBIDDEN, REFUSED).await;

    let (flow, address) = start_flow(&fx, "/").await;
    let wrong_nonce = mock.issue("not-the-nonce", json!({}));
    let untrusted = callback(
        &fx,
        Some(&format!("kipu_oidc={flow}")),
        &format!("code={wrong_nonce}&state={}", param(&address, "state")),
    )
    .await;
    expect_refusal(untrusted, StatusCode::BAD_GATEWAY, UNTRUSTED).await;

    let (answer, _) = sign_in_through(&fx, &mock, "/", json!({"sub": "stranger"})).await;
    expect_refusal(answer, StatusCode::FORBIDDEN, NO_ACCOUNT).await;
}

#[tokio::test]
async fn a_callback_used_twice_signs_in_only_once() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let ada = browser(&fx, "ada").await;
    link_through(&fx, &mock, &ada).await;
    post(&fx, &ada, "/logout", &[]).await;

    let (flow, address) = start_flow(&fx, "/models").await;
    let cookies = format!("kipu_oidc={flow}");
    let query = query_for(&mock, &address, json!({}));
    let first = callback(&fx, Some(&cookies), &query).await;
    assert_eq!(location_of(&first), "/models");

    let second = callback(&fx, Some(&cookies), &query).await;
    assert_ne!(second.status(), StatusCode::SEE_OTHER);
    assert!(cookie_value(&second, "kipu_session").is_none());
    assert_callback_rules(&second);
}

#[tokio::test]
async fn a_link_cannot_be_finished_from_another_session_or_without_one() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let ada = browser(&fx, "ada").await;
    let (flow, address) = begin_link(&fx, &ada).await;
    let query = query_for(&mock, &address, json!({}));

    let other = browser(&fx, "ada").await;
    let elsewhere = callback(
        &fx,
        Some(&format!("kipu_oidc={flow}; {}", other.header())),
        &query,
    )
    .await;
    expect_refusal(elsewhere, StatusCode::BAD_REQUEST, INVALID).await;
    let fresh = query_for(&mock, &address, json!({}));
    let anonymous = callback(&fx, Some(&format!("kipu_oidc={flow}")), &fresh).await;
    expect_refusal(anonymous, StatusCode::BAD_REQUEST, INVALID).await;
    assert_eq!(mock.hits(Route::Token), 0, "no code was spent");

    let (_, body) = page(&fx, &ada, "/settings/identity").await;
    assert!(body.contains(LINK_BUTTON));
}

#[tokio::test]
async fn hostile_next_values_never_leave_the_site() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let ada = browser(&fx, "ada").await;
    link_through(&fx, &mock, &ada).await;
    let hostile = [
        "//evil.example/x",
        "https://evil.example/",
        "/\\evil.example",
        "javascript:alert(1)",
        "/models\r\nSet-Cookie: x=1",
        "relative/path",
    ];
    for next in hostile {
        let (answer, _) = sign_in_through(&fx, &mock, next, json!({})).await;
        assert_eq!(location_of(&answer), "/", "next {next:?}");
        assert_callback_rules(&answer);
    }
}

#[tokio::test]
async fn without_an_oidc_table_every_path_is_404_and_nothing_is_offered() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    for path in [
        "/login/oidc",
        "/login/oidc/callback?code=x&state=y",
        "/settings/identity",
    ] {
        let response = send(&fx.app, get_with(path, None, Some(HTML))).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
    }
    let request = Request::builder()
        .method("POST")
        .uri("/settings/identity/link")
        .header(header::CONTENT_TYPE, FORM)
        .body(Body::from("csrf=x"))
        .unwrap();
    assert_eq!(send(&fx.app, request).await.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_service_that_cannot_be_reached_gives_a_502_page_and_no_cookie() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    mock.stop().await;
    let started = send(&fx.app, get_with("/login/oidc", None, Some(HTML))).await;
    assert_eq!(started.status(), StatusCode::BAD_GATEWAY);
    assert!(cookie_value(&started, "kipu_oidc").is_none());
    let body = text_of(started).await;
    assert!(body.contains(UNREACHABLE), "{body}");
}

#[tokio::test]
async fn a_passwordless_account_made_by_the_service_cannot_sign_in_with_a_password() {
    let mock = Mock::start().await;
    let mut oidc = mock.config();
    oidc.accounts = NewPeople::Create;
    let fx = fixture_with_config(move |config| config.oidc = Some(oidc)).await;
    complete_setup(&fx, "ada", PASSWORD).await;

    let (signed, _) = sign_in_through(&fx, &mock, "/", json!({"sub": "newcomer"})).await;
    assert_eq!(location_of(&signed), "/");
    let csrf = cookie_of(&send(&fx.app, get("/login", Some(HTML))).await).unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/login")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, format!("kipu_csrf={csrf}"))
        .body(Body::from(encode(&[
            ("handle", "user"),
            ("password", "guess"),
            ("csrf", &csrf),
        ])))
        .unwrap();
    let refused = send(&fx.app, request).await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(text_of(refused).await.contains(INCORRECT));
}

#[tokio::test]
async fn the_data_export_names_the_linked_sign_in() {
    let mock = Mock::start().await;
    let fx = with_service(&mock).await;
    let ada = browser(&fx, "ada").await;
    link_through(&fx, &mock, &ada).await;
    let (status, body) = page(&fx, &ada, "/settings/privacy/export").await;
    assert_eq!(status, StatusCode::OK);
    let export: Value = serde_json::from_str(&body).unwrap();
    let listed = export["external_sign_ins"].as_array().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["issuer"], mock.issuer());
    assert!(listed[0]["subject"].is_string() && listed[0]["linked_at"].is_string());
}

#[tokio::test]
async fn a_secret_that_cannot_be_read_stops_the_start() {
    let mock = Mock::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut oidc = mock.config();
    oidc.client_secret = CredentialRef::File(dir.path().join("missing"));
    let mut config = Config::defaults(dir.path().join("data"));
    config.oidc = Some(oidc);
    let message = AppState::open(config).await.unwrap_err().to_string();
    assert!(message.contains("oidc.client_secret"), "{message}");
    assert!(!dir.path().join("data").exists(), "nothing was created");
}
