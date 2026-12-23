// SPDX-License-Identifier: Apache-2.0
//! The browser side of model settings: the settings tab, visibility, deletion with a typed name,
//! restoring from the deleted list, and choosing the storage backend when a model is created.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_meta::RepoState;
use serde_json::{json, Value};
use tempfile::TempDir;

use crate::auth_tests::{account_id, get_with, make_token, session_value_of, sign_in};
use crate::config::StorageKind;
use crate::tests::{
    complete_setup, cookie_of, encode, fixture, fixture_with_config, send, text_of, Fixture, HTML,
    PASSWORD,
};
use crate::transfer_tests::{ada, api, call, create, FAR_FUTURE};

const FORM: &str = "application/x-www-form-urlencoded";

/// A signed-in `ada` with the CSRF value the browser holds.
struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    fn header(&self) -> String {
        format!("{}; kipu_csrf={}", self.cookie, self.csrf)
    }
}

async fn browser(fx: &Fixture) -> Browser {
    let response = sign_in(fx, "ada", PASSWORD, None).await;
    let cookie = format!("kipu_session={}", session_value_of(&response).unwrap());
    let page = send(&fx.app, get_with("/models/new", Some(&cookie), Some(HTML))).await;
    let csrf = cookie_of(&page).unwrap();
    Browser { cookie, csrf }
}

async fn post(
    fx: &Fixture,
    browser: &Browser,
    path: &str,
    fields: &[(&str, &str)],
) -> (StatusCode, String, String) {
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
    let response = send(&fx.app, request).await;
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (status, location, text_of(response).await)
}

async fn page(fx: &Fixture, browser: &Browser, path: &str) -> (StatusCode, String) {
    let response = send(&fx.app, get_with(path, Some(&browser.header()), Some(HTML))).await;
    (response.status(), text_of(response).await)
}

async fn state_of(fx: &Fixture, name: &str) -> RepoState {
    fx.state
        .meta
        .get_repo("ada", name)
        .await
        .unwrap()
        .unwrap()
        .state
}

#[tokio::test]
async fn the_owner_sees_the_settings_tab_and_forms() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx).await;
    let (status, html) = page(&fx, &b, "/models/ada/m/settings").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("action=\"/models/ada/m/settings/visibility\""));
    assert!(html.contains("action=\"/models/ada/m/settings/delete\""));
    assert!(html.contains("<option value=\"view_only\">"));
    let (_, card) = page(&fx, &b, "/models/ada/m").await;
    assert!(
        card.contains("href=\"/models/ada/m/settings\""),
        "the tab is offered"
    );
}

#[tokio::test]
async fn a_visitor_who_cannot_change_settings_gets_not_found() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "open", "public").await;
    let anonymous = send(
        &fx.app,
        get_with("/models/ada/open/settings", None, Some(HTML)),
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::NOT_FOUND);
    let card = send(&fx.app, get_with("/models/ada/open", None, Some(HTML))).await;
    let html = text_of(card).await;
    assert!(
        !html.contains("/models/ada/open/settings"),
        "no tab for visitors"
    );
}

#[tokio::test]
async fn saving_visibility_changes_it_and_confirms() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx).await;
    let fields = [("visibility", "view_only")];
    let (status, location, _) = post(&fx, &b, "/models/ada/m/settings/visibility", &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/models/ada/m/settings?saved=1");
    let repo = fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    assert_eq!(repo.visibility.as_str(), "view_only");
    let (_, html) = page(&fx, &b, &location).await;
    assert!(html.contains("Visibility saved."));
    assert!(html.contains("<option value=\"view_only\" selected>"));
}

#[tokio::test]
async fn an_unknown_visibility_changes_nothing() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx).await;
    let (status, _, _) = post(
        &fx,
        &b,
        "/models/ada/m/settings/visibility",
        &[("visibility", "secret")],
    )
    .await;
    assert!(status.is_client_error());
    let repo = fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    assert_eq!(repo.visibility.as_str(), "private");
}

#[tokio::test]
async fn deleting_needs_the_typed_name_and_can_be_restored() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx).await;
    let (status, _, html) = post(
        &fx,
        &b,
        "/models/ada/m/settings/delete",
        &[("confirm", "m")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("That is not the name of this model."));
    assert_eq!(state_of(&fx, "m").await, RepoState::Active);

    let typed = [("confirm", "ada/m")];
    let (status, location, _) = post(&fx, &b, "/models/ada/m/settings/delete", &typed).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/settings/deleted?deleted=ada/m");
    assert_eq!(state_of(&fx, "m").await, RepoState::SoftDeleted);
    let gone = send(
        &fx.app,
        get_with("/models/ada/m", Some(&b.header()), Some(HTML)),
    )
    .await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    let (status, html) = page(&fx, &b, &location).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Deleted ada/m."));
    assert!(html.contains("action=\"/models/ada/m/settings/restore\""));

    let (status, location, _) = post(&fx, &b, "/models/ada/m/settings/restore", &[]).await;
    assert_eq!(
        (status, location.as_str()),
        (StatusCode::SEE_OTHER, "/models/ada/m")
    );
    assert_eq!(state_of(&fx, "m").await, RepoState::Active);
}

#[tokio::test]
async fn a_post_without_the_csrf_value_is_refused() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx).await;
    let request = Request::builder()
        .method("POST")
        .uri("/models/ada/m/settings/delete")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, b.header())
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&[("confirm", "ada/m")])))
        .unwrap();
    let response = send(&fx.app, request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(state_of(&fx, "m").await, RepoState::Active);
}

#[tokio::test]
async fn the_deleted_list_is_empty_until_something_is_deleted() {
    let (fx, _token, _) = ada().await;
    let b = browser(&fx).await;
    let (status, html) = page(&fx, &b, "/settings/deleted").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("You have no deleted models."));
}

/// A server with `default` and a second local backend called `archive`, and `ada` with a write
/// token. The returned directory is the second backend and must outlive the test.
async fn two_backends() -> (Fixture, String, TempDir) {
    let archive = TempDir::new().unwrap();
    let root = archive.path().to_path_buf();
    let fx = fixture_with_config(move |config| {
        config
            .storage
            .insert("archive".to_owned(), StorageKind::Local { root });
    })
    .await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &["models:write"], FAR_FUTURE).await;
    (fx, token, archive)
}

async fn backend_of(fx: &Fixture, name: &str) -> Option<String> {
    let repo = fx.state.meta.get_repo("ada", name).await.unwrap()?;
    Some(repo.storage_backend)
}

async fn create_json(fx: &Fixture, token: &str, body: &Value) -> (StatusCode, Value) {
    call(fx, api("POST", "/api/v1/models", Some(token), Some(body))).await
}

#[tokio::test]
async fn a_json_create_names_the_backend_the_model_uses() {
    let (fx, token, _archive) = two_backends().await;
    let body = json!({"namespace": "ada", "name": "m", "storage": "archive"});
    let (status, value) = create_json(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(backend_of(&fx, "m").await.as_deref(), Some("archive"));
}

#[tokio::test]
async fn a_json_create_without_a_backend_uses_the_default() {
    let (fx, token, _archive) = two_backends().await;
    let body = json!({"namespace": "ada", "name": "m"});
    let (status, value) = create_json(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(backend_of(&fx, "m").await.as_deref(), Some("default"));
}

#[tokio::test]
async fn an_unknown_backend_is_refused_without_listing_the_others() {
    let (fx, token, _archive) = two_backends().await;
    let body = json!({"namespace": "ada", "name": "m", "storage": "nowhere"});
    let (status, value) = create_json(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let text = value.to_string();
    assert!(text.contains("storage"), "{text}");
    assert!(!text.contains("archive"), "{text}");
    assert!(backend_of(&fx, "m").await.is_none());
}

#[tokio::test]
async fn the_form_offers_a_storage_choice_only_when_there_are_several() {
    let (fx, _token, _archive) = two_backends().await;
    let b = browser(&fx).await;
    let (status, html) = page(&fx, &b, "/models/new").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("name=\"storage\""), "{html}");
    assert!(html.contains("archive"), "{html}");
    let single = fixture().await;
    complete_setup(&single, "ada", PASSWORD).await;
    let b = browser(&single).await;
    let (_, html) = page(&single, &b, "/models/new").await;
    assert!(!html.contains("name=\"storage\""), "{html}");
}

#[tokio::test]
async fn the_form_creates_the_model_on_the_chosen_backend() {
    let (fx, _token, _archive) = two_backends().await;
    let b = browser(&fx).await;
    let (status, location, _) = post(
        &fx,
        &b,
        "/models/new",
        &[
            ("name", "m"),
            ("visibility", "private"),
            ("storage", "archive"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/models/ada/m");
    assert_eq!(backend_of(&fx, "m").await.as_deref(), Some("archive"));
}

#[tokio::test]
async fn an_unknown_backend_in_the_form_creates_nothing() {
    let (fx, _token, _archive) = two_backends().await;
    let b = browser(&fx).await;
    let (status, _, html) = post(
        &fx,
        &b,
        "/models/new",
        &[
            ("name", "m"),
            ("visibility", "private"),
            ("storage", "nowhere"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("does not have"), "{html}");
    assert!(backend_of(&fx, "m").await.is_none());
}

#[tokio::test]
async fn the_settings_tab_shows_the_backend_read_only() {
    let (fx, token, _archive) = two_backends().await;
    let body = json!({"namespace": "ada", "name": "m", "storage": "archive"});
    assert_eq!(create_json(&fx, &token, &body).await.0, StatusCode::CREATED);
    let b = browser(&fx).await;
    let (status, html) = page(&fx, &b, "/models/ada/m/settings").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("value=\"archive\""), "{html}");
    assert!(html.contains("readonly"), "{html}");
}
