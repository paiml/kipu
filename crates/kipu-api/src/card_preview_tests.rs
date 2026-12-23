// SPDX-License-Identifier: Apache-2.0
//! Tests of the card preview: who may call it, both modes, the HTML it returns, the problems it
//! reports, and the fact that a preview stores and commits nothing.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::Digest;
use serde_json::{json, Value};

use crate::auth_tests::{account_id, make_token};
use crate::browser_tests::{browser, Browser};
use crate::card_tests::{page as model_page, push_files};
use crate::models::default_head;
use crate::tests::{send, Fixture};
use crate::transfer_tests::{ada, api, call, create, FAR_FUTURE};

const CARD: &str = "---\nlicense: mit\n---\n# Tiny model\n\nSome **bold** text.\n";
const PREVIEW: &str = "/api/v1/models/ada/m/card/preview";

/// POST `body` as a bearer-token caller.
async fn preview_as(fx: &Fixture, token: &str, body: &Value) -> (StatusCode, Value) {
    call(fx, api("POST", PREVIEW, Some(token), Some(body))).await
}

/// POST `body` in a browser session, with the CSRF header when `csrf` is given.
fn browser_post(browser: &Browser, body: &Value, csrf: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(PREVIEW)
        .header(header::COOKIE, browser.header())
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(value) = csrf {
        builder = builder.header("x-csrf-token", value);
    }
    builder.body(Body::from(body.to_string())).unwrap()
}

/// A repository `m` with a card pushed to it; returns its revision.
async fn with_card(fx: &Fixture, token: &str) -> Digest {
    let id = account_id(fx, "ada").await;
    push_files(
        fx,
        token,
        id,
        "m",
        &[("README.md", CARD.as_bytes())],
        Vec::new(),
    )
    .await
}

fn source(text: &str) -> Value {
    json!({"mode": "source", "text": text})
}

fn errors_of(value: &Value) -> Vec<(String, String)> {
    value["errors"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let field = item["field"].as_str().unwrap_or_default();
                    let message = item["message"].as_str().unwrap_or_default();
                    (field.to_owned(), message.to_owned())
                })
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn a_token_without_write_scope_is_refused() {
    let (fx, token, id) = ada().await;
    create(&fx, &token, "m", "public").await;
    let read_only = make_token(&fx, &id.to_string(), &["models:read"], FAR_FUTURE).await;
    let (status, _) = preview_as(&fx, &read_only, &source("# Hi")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_anonymous_caller_is_refused() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let response = send(&fx.app, api("POST", PREVIEW, None, Some(&source("# Hi")))).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_browser_session_must_repeat_the_csrf_value() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let session = browser(&fx, "ada").await;
    let body = source("# Hi");
    let without = send(&fx.app, browser_post(&session, &body, None)).await;
    assert_eq!(without.status(), StatusCode::FORBIDDEN);
    let with = send(&fx.app, browser_post(&session, &body, Some(&session.csrf))).await;
    assert_eq!(with.status(), StatusCode::OK);
}

#[tokio::test]
async fn the_preview_is_the_model_page_html_for_the_same_text() {
    let (fx, token, _) = ada().await;
    let revision = with_card(&fx, &token).await;
    let body = json!({"mode": "source", "text": CARD, "expected_head": revision.to_string()});
    let (status, value) = preview_as(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let html = value["html"].as_str().unwrap();
    assert!(html.contains("<h1>Tiny model</h1>"), "{html}");
    let (_, page) = model_page(&fx, "/models/ada/m").await;
    assert!(page.contains(html), "preview is not the model page's html");
    assert_eq!(value["errors"], json!([]));
}

#[tokio::test]
async fn form_mode_renders_the_body_with_the_fields_applied() {
    let (fx, token, _) = ada().await;
    let revision = with_card(&fx, &token).await;
    let body = json!({
        "expected_head": revision.to_string(),
        "fields": {"license": "apache-2.0"},
        "body": "# Changed\n\nNew text.\n",
    });
    let (status, value) = preview_as(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["html"].as_str().unwrap().contains("<h1>Changed</h1>"));
}

#[tokio::test]
async fn script_tags_in_the_draft_are_removed() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let text = "# Hi\n\n<script>alert(1)</script>\n\nafter\n";
    let (status, value) = preview_as(&fx, &token, &source(text)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let html = value["html"].as_str().unwrap();
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains("alert(1)</script>"), "{html}");
}

#[tokio::test]
async fn an_invalid_field_is_reported_at_its_name_and_the_body_still_shows() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let body = json!({"fields": {"license": "bad license!"}, "body": "# Still here\n"});
    let (status, value) = preview_as(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let errors = errors_of(&value);
    assert_eq!(errors.len(), 1, "{value}");
    assert_eq!(errors[0].0, "license");
    assert!(value["html"]
        .as_str()
        .unwrap()
        .contains("<h1>Still here</h1>"));
}

#[tokio::test]
async fn broken_yaml_in_source_mode_is_a_problem_of_text() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let text = "---\nlicense: [unclosed\n---\n# Body survives\n";
    let (status, value) = preview_as(&fx, &token, &source(text)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let errors = errors_of(&value);
    assert_eq!(errors.len(), 1, "{value}");
    assert_eq!(errors[0].0, "text");
    assert!(value["html"]
        .as_str()
        .unwrap()
        .contains("<h1>Body survives</h1>"));
}

#[tokio::test]
async fn an_unknown_revision_is_not_found() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let unknown = format!("blake3:{}", "0".repeat(64));
    let body = json!({"expected_head": unknown, "body": "# Hi"});
    let (status, _) = preview_as(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_empty_model_previews_the_typed_body() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let body = json!({"expected_head": null, "body": "# New model\n"});
    let (status, value) = preview_as(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(value["html"]
        .as_str()
        .unwrap()
        .contains("<h1>New model</h1>"));
    assert_eq!(value["errors"], json!([]));
}

#[tokio::test]
async fn a_card_over_one_mebibyte_is_a_problem_of_text() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "public").await;
    let text = "a".repeat(1024 * 1024 + 1);
    let (status, value) = preview_as(&fx, &token, &source(&text)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let errors = errors_of(&value);
    assert_eq!(errors.len(), 1, "{value}");
    assert_eq!(errors[0].0, "text");
}

#[tokio::test]
async fn a_preview_stores_and_commits_nothing() {
    let (fx, token, _) = ada().await;
    let revision = with_card(&fx, &token).await;
    let repo = fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    let before = default_head(&fx.state, &repo).await;
    let body = json!({"expected_head": revision.to_string(), "body": "# Other\n"});
    let (status, _) = preview_as(&fx, &token, &body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(default_head(&fx.state, &repo).await, before);
    assert_eq!(before, Some(revision));
}
