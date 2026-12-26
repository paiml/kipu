// SPDX-License-Identifier: Apache-2.0
//! Tests for the operator token command's core.

use kipu_meta::{AccountState, NewAccount, NewSession};

use crate::operator::{
    issue_token, reset_password, IssueError, ResetError, ResetSummary, MAX_TOKEN_DAYS,
    OPERATOR_ACTOR, PASSWORD_RESET_ACTION,
};
use crate::password::{hash_password, verify_password};
use crate::session;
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

const NEW_PASSWORD: &str = "a different long passphrase";

/// Open a session for `handle` directly in the store and return its cookie value.
async fn session_for(fx: &crate::tests::Fixture, handle: &str) -> String {
    let meta = fx.state.meta.as_ref();
    let id = meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .unwrap()
        .id;
    let value = session::new_cookie_value();
    meta.create_session(NewSession {
        id_hash: session::hash_cookie_value(&value),
        account_id: id,
        ip: None,
        user_agent: None,
        expires_at: session::expires_at_from_now(7),
    })
    .await
    .unwrap();
    value
}

/// A whoami request that authenticates with a session cookie or a bearer token.
fn whoami_request(
    cookie: Option<&str>,
    token: Option<&str>,
) -> axum::http::Request<axum::body::Body> {
    let mut builder = axum::http::Request::builder().uri("/api/v1/whoami");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", format!("kipu_session={cookie}"));
    }
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    builder.body(axum::body::Body::empty()).unwrap()
}

async fn whoami_status(
    fx: &crate::tests::Fixture,
    cookie: Option<&str>,
    token: Option<&str>,
) -> axum::http::StatusCode {
    crate::tests::send(&fx.app, whoami_request(cookie, token))
        .await
        .status()
}

#[tokio::test]
async fn reset_sets_the_password_ends_sessions_and_keeps_tokens() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let cookie = session_for(&fx, "ada").await;
    let meta = fx.state.meta.as_ref();
    let secret = issue_token(meta, "ada", "ci", &scopes(), 7).await.unwrap();
    assert_eq!(
        whoami_status(&fx, Some(&cookie), None).await,
        axum::http::StatusCode::OK
    );
    let summary = reset_password(meta, "ada", NEW_PASSWORD, false)
        .await
        .unwrap();
    assert_eq!(
        summary,
        ResetSummary {
            sessions_ended: 1,
            tokens_kept: 1,
            tokens_revoked: 0,
            suspended: false
        }
    );
    assert_ne!(
        whoami_status(&fx, Some(&cookie), None).await,
        axum::http::StatusCode::OK
    );
    assert_eq!(
        whoami_status(&fx, None, Some(&secret)).await,
        axum::http::StatusCode::OK
    );
    let account = meta.get_account_by_handle("ada").await.unwrap().unwrap();
    assert!(verify_password(NEW_PASSWORD, &account.password_hash));
    assert!(!verify_password(PASSWORD, &account.password_hash));
}

#[tokio::test]
async fn revoke_tokens_deletes_every_token_of_the_account() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let meta = fx.state.meta.as_ref();
    let first = issue_token(meta, "ada", "ci", &scopes(), 7).await.unwrap();
    issue_token(meta, "ada", "deploy", &scopes(), 7)
        .await
        .unwrap();
    let summary = reset_password(meta, "ada", NEW_PASSWORD, true)
        .await
        .unwrap();
    assert_eq!((summary.tokens_kept, summary.tokens_revoked), (0, 2));
    let remaining = meta.list_tokens(&account_id(&fx).await).await.unwrap();
    assert_eq!(remaining.len(), 0);
    assert_eq!(
        whoami_status(&fx, None, Some(&first)).await,
        axum::http::StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn refused_resets_change_nothing() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let cookie = session_for(&fx, "ada").await;
    let meta = fx.state.meta.as_ref();
    assert!(matches!(
        reset_password(meta, "nobody", NEW_PASSWORD, false).await,
        Err(ResetError::NoSuchAccount(_))
    ));
    assert!(matches!(
        reset_password(meta, "ada", "too short", false).await,
        Err(ResetError::Policy(_))
    ));
    assert_eq!(
        whoami_status(&fx, Some(&cookie), None).await,
        axum::http::StatusCode::OK
    );
    let account = meta.get_account_by_handle("ada").await.unwrap().unwrap();
    assert!(verify_password(PASSWORD, &account.password_hash));
    let events = meta.list_audit(10).await.unwrap();
    assert!(events
        .iter()
        .all(|event| event.action != PASSWORD_RESET_ACTION));
}

#[tokio::test]
async fn a_suspended_account_stays_suspended_after_a_reset() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let meta = fx.state.meta.as_ref();
    let bert = meta
        .create_account(NewAccount {
            handle: "bert".to_owned(),
            display_name: "Bert".to_owned(),
            email: "bert@example.invalid".to_owned(),
            password_hash: hash_password(PASSWORD).unwrap(),
            instance_admin: false,
        })
        .await
        .unwrap();
    meta.suspend_account(bert.id, "2026-12-24T10:00:00Z")
        .await
        .unwrap();
    let summary = reset_password(meta, "bert", NEW_PASSWORD, false)
        .await
        .unwrap();
    assert!(summary.suspended);
    let account = meta.get_account_by_handle("bert").await.unwrap().unwrap();
    assert_eq!(account.state, AccountState::Suspended);
}

#[tokio::test]
async fn the_audit_event_names_the_operator_and_never_the_password() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let meta = fx.state.meta.as_ref();
    reset_password(meta, "ada", NEW_PASSWORD, false)
        .await
        .unwrap();
    let events = meta.list_audit(10).await.unwrap();
    let event = events
        .iter()
        .find(|event| event.action == PASSWORD_RESET_ACTION)
        .expect("the reset is audited");
    assert_eq!(event.actor, OPERATOR_ACTOR);
    assert!(!event.detail.contains(NEW_PASSWORD));
}

#[tokio::test]
async fn a_reset_password_gets_in_although_the_old_one_was_tried_too_often() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let meta = fx.state.meta.as_ref();
    let login =
        |password: &'static str| crate::oidc_attack_tests::password_login(&fx, "ada", password);
    for _ in 0..6 {
        login("not the password 1").await;
    }
    let locked = login(PASSWORD).await;
    assert_eq!(locked.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
    reset_password(meta, "ada", NEW_PASSWORD, false)
        .await
        .unwrap();
    let back = login(NEW_PASSWORD).await;
    assert_eq!(back.status(), axum::http::StatusCode::SEE_OTHER);
    for _ in 0..6 {
        login("not the password 1").await;
    }
    let again = login(NEW_PASSWORD).await;
    assert_eq!(again.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
}

async fn account_id(fx: &crate::tests::Fixture) -> String {
    let meta = fx.state.meta.as_ref();
    meta.get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap()
        .id
        .to_string()
}
