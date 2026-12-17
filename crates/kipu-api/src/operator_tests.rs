// SPDX-License-Identifier: Apache-2.0
//! Tests for the operator token command's core.

use crate::operator::{issue_token, IssueError, MAX_TOKEN_DAYS};
use crate::tests::{complete_setup, fixture, PASSWORD};

fn scopes() -> Vec<String> {
    vec!["models:write".to_owned()]
}

#[tokio::test]
async fn an_issued_token_authenticates_with_its_scopes() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let secret = issue_token(fx.state.meta.as_ref(), "ada", "ci", &scopes(), 7)
        .await
        .unwrap();
    assert!(secret.starts_with("kipu_") && secret.len() == 69);
    let request = axum::http::Request::builder()
        .uri("/api/v1/whoami")
        .header("authorization", format!("Bearer {secret}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = crate::tests::send(&fx.app, request).await;
    assert_eq!(response.status(), axum::http::StatusCode::OK);
}

#[tokio::test]
async fn unknown_accounts_duplicate_names_and_bad_lifetimes_are_refused() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let meta = fx.state.meta.as_ref();
    assert!(matches!(
        issue_token(meta, "nobody", "ci", &scopes(), 7).await,
        Err(IssueError::NoSuchAccount(_))
    ));
    issue_token(meta, "ada", "ci", &scopes(), 7).await.unwrap();
    assert!(matches!(
        issue_token(meta, "ada", "ci", &scopes(), 7).await,
        Err(IssueError::NameTaken)
    ));
    assert!(matches!(
        issue_token(meta, "ada", "x", &scopes(), 0).await,
        Err(IssueError::BadDays)
    ));
    assert!(matches!(
        issue_token(meta, "ada", "x", &scopes(), MAX_TOKEN_DAYS + 1).await,
        Err(IssueError::BadDays)
    ));
}
