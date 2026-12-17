// SPDX-License-Identifier: Apache-2.0
//! Tests for visibility changes, soft delete, restore, the deleted list and the hard delete, plus
//! the helpers that the other lifecycle test files share.

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use kipu_core::wire::{CommitResult, DeletedModels, LifecycleResponse, ModelSummary};
use kipu_core::{Digest, EntityId};
use serde_json::{json, Value};
use tempfile::TempDir;

use crate::auth_tests::{account_id, add_grace, make_token};
use crate::config::Config;
use crate::session::plus_seconds;
use crate::state::AppState;
use crate::tests::{complete_setup, send, text_of, Fixture, PASSWORD};
use crate::transfer_tests::{api, call, commit, commit_body, create, manifest, upload, FAR_FUTURE};

const ADMIN_SCOPE: [&str; 1] = ["models:admin"];

/// A server with `ada` (instance administrator) and `grace` (an ordinary account), each with a
/// token that carries `models:admin`.
pub(crate) struct Users {
    pub(crate) fx: Fixture,
    pub(crate) ada: String,
    pub(crate) ada_id: EntityId,
    pub(crate) grace: String,
}

/// Set up a server whose configuration `adjust` has changed.
pub(crate) async fn users_with(adjust: impl FnOnce(&mut Config)) -> Users {
    let dir = TempDir::new().unwrap();
    let mut config = Config::defaults(dir.path().join("data"));
    adjust(&mut config);
    let state = AppState::open(config).await.unwrap();
    let app = crate::router(state.clone());
    let fx = Fixture { dir, state, app };
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada_id = account_id(&fx, "ada").await;
    let ada = make_token(&fx, &ada_id.to_string(), &ADMIN_SCOPE, FAR_FUTURE).await;
    let grace_id = add_grace(&fx).await.id;
    let grace = make_token(&fx, &grace_id.to_string(), &ADMIN_SCOPE, FAR_FUTURE).await;
    Users {
        fx,
        ada,
        ada_id,
        grace,
    }
}

/// A server with default configuration.
pub(crate) async fn users() -> Users {
    users_with(|_| {}).await
}

/// A JSON request to the server and its status and JSON body.
pub(crate) async fn req(
    fx: &Fixture,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> (StatusCode, Value) {
    call(fx, api(method, path, token, body)).await
}

/// Commit `files` to `ada/name` on `main`, uploading their bytes first.
pub(crate) async fn commit_files(
    u: &Users,
    name: &str,
    files: &[(&str, &[u8])],
    parent: Option<Digest>,
) -> Digest {
    for (_, data) in files {
        assert_eq!(upload(&u.fx, &u.ada, name, data).await, StatusCode::CREATED);
    }
    let m = manifest(u.ada_id, files, parent.into_iter().collect());
    let (status, value) = commit(&u.fx, &u.ada, name, &commit_body(&m, parent)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

/// Create `ada/name` with `visibility` and commit `files` to it.
pub(crate) async fn push(
    u: &Users,
    name: &str,
    visibility: &str,
    files: &[(&str, &[u8])],
) -> Digest {
    assert_eq!(
        create(&u.fx, &u.ada, name, visibility).await,
        StatusCode::CREATED
    );
    commit_files(u, name, files, None).await
}

/// A GET with an optional bearer token and extra headers: status, headers and body text.
pub(crate) async fn fetch(
    fx: &Fixture,
    path: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let response = send(&fx.app, builder.body(Body::empty()).unwrap()).await;
    let (status, headers) = (response.status(), response.headers().clone());
    (status, headers, text_of(response).await)
}

/// Whether the problem document `value` has the type slug `kind`.
pub(crate) fn is_problem(value: &Value, kind: &str) -> bool {
    value["type"]
        .as_str()
        .is_some_and(|t| t.ends_with(&format!("/{kind}")))
}

/// Every audit action recorded so far, newest first.
pub(crate) async fn audit_actions(fx: &Fixture) -> Vec<String> {
    let events = fx.state.meta.list_audit(500).await.unwrap();
    events.into_iter().map(|e| e.action).collect()
}

/// Number of audit events with `action`.
pub(crate) async fn audit_count(fx: &Fixture, action: &str) -> usize {
    audit_actions(fx)
        .await
        .iter()
        .filter(|a| *a == action)
        .count()
}

const MODEL: &str = "/api/v1/models/ada/m";

#[tokio::test]
async fn every_listed_visibility_can_be_chosen_and_is_audited() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    for keyword in ["public", "view_only", "internal", "private"] {
        let body = json!({"visibility": keyword});
        let (status, value) = req(&u.fx, "PATCH", MODEL, Some(&u.ada), Some(&body)).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let summary: ModelSummary = serde_json::from_value(value).unwrap();
        assert_eq!(summary.visibility, keyword);
        assert!(summary.head.is_some());
    }
    assert_eq!(audit_count(&u.fx, "model.visibility").await, 4);
    let events = u.fx.state.meta.list_audit(1).await.unwrap();
    assert_eq!(events[0].target, "ada/m");
    assert_eq!(events[0].detail, r#"{"from":"internal","to":"private"}"#);
}

#[tokio::test]
async fn a_repository_can_be_created_view_only_but_not_gated() {
    let u = users().await;
    assert_eq!(
        create(&u.fx, &u.ada, "v", "view_only").await,
        StatusCode::CREATED
    );
    assert_eq!(
        create(&u.fx, &u.ada, "g", "gated").await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_bad_visibility_keyword_is_a_400_and_changes_nothing() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    for keyword in ["secret", "gated", "view-only", ""] {
        let body = json!({"visibility": keyword});
        let (status, value) = req(&u.fx, "PATCH", MODEL, Some(&u.ada), Some(&body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{keyword}");
        assert!(is_problem(&value, "invalid-request"));
    }
    let (_, value) = req(&u.fx, "GET", MODEL, Some(&u.ada), None).await;
    assert_eq!(value["visibility"], "private");
    assert_eq!(audit_count(&u.fx, "model.visibility").await, 0);
}

#[tokio::test]
async fn an_empty_update_changes_nothing() {
    let u = users().await;
    push(&u, "m", "internal", &[("f", b"x")]).await;
    let (status, value) = req(&u.fx, "PATCH", MODEL, Some(&u.ada), Some(&json!({}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["visibility"], "internal");
    let same = json!({"visibility": "internal"});
    req(&u.fx, "PATCH", MODEL, Some(&u.ada), Some(&same)).await;
    assert_eq!(audit_count(&u.fx, "model.visibility").await, 0);
}

#[tokio::test]
async fn only_someone_who_manages_the_model_can_change_its_visibility() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    let body = json!({"visibility": "public"});
    let (status, _) = req(&u.fx, "PATCH", MODEL, Some(&u.grace), Some(&body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "private is hidden");
    let (anonymous, _) = req(&u.fx, "PATCH", MODEL, None, Some(&body)).await;
    assert_eq!(anonymous, StatusCode::NOT_FOUND);
    req(&u.fx, "PATCH", MODEL, Some(&u.ada), Some(&body)).await;
    let (status, value) = req(&u.fx, "PATCH", MODEL, Some(&u.grace), Some(&body)).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "public is visible, not manageable"
    );
    assert!(is_problem(&value, "forbidden"));
    let (anonymous, _) = req(&u.fx, "PATCH", MODEL, None, Some(&body)).await;
    assert_eq!(anonymous, StatusCode::UNAUTHORIZED);
    let (seen, _) = req(&u.fx, "GET", MODEL, None, None).await;
    assert_eq!(seen, StatusCode::OK, "now public");
}

#[tokio::test]
async fn a_token_without_the_admin_scope_cannot_change_visibility() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    let write = make_token(&u.fx, &u.ada_id.to_string(), &["models:write"], FAR_FUTURE).await;
    let body = json!({"visibility": "public"});
    let (status, _) = req(&u.fx, "PATCH", MODEL, Some(&write), Some(&body)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn soft_delete_hides_every_route_and_keeps_the_name() {
    let u = users().await;
    push(&u, "m", "public", &[("f", b"x")]).await;
    let (status, value) = req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let done: LifecycleResponse = serde_json::from_value(value).unwrap();
    assert_eq!((done.namespace.as_str(), done.name.as_str()), ("ada", "m"));
    assert_eq!(done.state, "soft_deleted");
    let deleted_at = done.deleted_at.unwrap();
    let until = plus_seconds(&deleted_at, 30 * 86_400);
    assert_eq!(done.restorable_until, until);
    for path in [
        MODEL,
        "/api/v1/models/ada/m/refs",
        "/api/v1/models/ada/m/tree/main",
        "/api/v1/models/ada/m/commits",
    ] {
        assert_eq!(
            req(&u.fx, "GET", path, Some(&u.ada), None).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            req(&u.fx, "GET", path, None, None).await.0,
            StatusCode::NOT_FOUND
        );
    }
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        create(&u.fx, &u.ada, "m", "private").await,
        StatusCode::CONFLICT
    );
    let (again, _) = req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    assert_eq!(again, StatusCode::NOT_FOUND);
    assert_eq!(audit_count(&u.fx, "model.delete").await, 1);
}

#[tokio::test]
async fn the_retention_period_comes_from_the_configuration() {
    let u = users_with(|config| config.limits.soft_delete_days = 2).await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    let (_, value) = req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    let at = value["deleted_at"].as_str().unwrap();
    assert_eq!(
        value["restorable_until"],
        plus_seconds(at, 2 * 86_400).unwrap()
    );
}

#[tokio::test]
async fn deleting_needs_the_owner_or_an_administrator_and_the_admin_scope() {
    let u = users().await;
    push(&u, "m", "public", &[("f", b"x")]).await;
    let (status, _) = req(&u.fx, "DELETE", MODEL, Some(&u.grace), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(&u.fx, "DELETE", MODEL, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let write = make_token(&u.fx, &u.ada_id.to_string(), &["models:write"], FAR_FUTURE).await;
    let (status, _) = req(&u.fx, "DELETE", MODEL, Some(&write), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(&u.fx, "GET", MODEL, None, None).await;
    assert_eq!(status, StatusCode::OK, "still there");
}

#[tokio::test]
async fn an_owner_who_is_not_an_administrator_can_delete_and_restore() {
    let u = users().await;
    let body = json!({"namespace": "grace", "name": "mine"});
    let (status, _) = req(&u.fx, "POST", "/api/v1/models", Some(&u.grace), Some(&body)).await;
    assert_eq!(status, StatusCode::CREATED);
    let path = "/api/v1/models/grace/mine";
    let (status, _) = req(&u.fx, "DELETE", path, Some(&u.grace), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, value) = req(
        &u.fx,
        "POST",
        &format!("{path}/restore"),
        Some(&u.grace),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        req(&u.fx, "GET", path, Some(&u.grace), None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn restore_brings_the_model_back_with_its_data() {
    let u = users().await;
    let head = push(&u, "m", "private", &[("f", b"keep")]).await;
    req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    let (status, value) = req(
        &u.fx,
        "POST",
        &format!("{MODEL}/restore"),
        Some(&u.ada),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let done: LifecycleResponse = serde_json::from_value(value).unwrap();
    assert_eq!(done.state, "active");
    assert!(done.deleted_at.is_none() && done.restorable_until.is_none());
    let (_, value) = req(&u.fx, "GET", MODEL, Some(&u.ada), None).await;
    assert_eq!(value["head"], head.to_string());
    let (_, _, body) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!(body, "keep");
    assert_eq!(audit_count(&u.fx, "model.restore").await, 1);
}

#[tokio::test]
async fn restoring_an_active_or_foreign_or_missing_model_is_a_404() {
    let u = users().await;
    push(&u, "m", "public", &[("f", b"x")]).await;
    let restore = format!("{MODEL}/restore");
    assert_eq!(
        req(&u.fx, "POST", &restore, Some(&u.ada), None).await.0,
        StatusCode::NOT_FOUND
    );
    req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    assert_eq!(
        req(&u.fx, "POST", &restore, Some(&u.grace), None).await.0,
        StatusCode::NOT_FOUND
    );
    let nothing = "/api/v1/models/ada/none/restore";
    assert_eq!(
        req(&u.fx, "POST", nothing, Some(&u.ada), None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        req(&u.fx, "POST", &restore, None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        req(&u.fx, "POST", &restore, Some(&u.ada), None).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn restore_is_refused_after_the_retention_period() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    let repo = u.fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    let long_ago = Some("2000-01-01T00:00:00Z");
    let moved = u.fx.state.meta.transition_repo(
        repo.id,
        kipu_meta::RepoState::Active,
        kipu_meta::RepoState::SoftDeleted,
        long_ago,
    );
    assert!(moved.await.unwrap());
    let (status, _) = req(
        &u.fx,
        "POST",
        &format!("{MODEL}/restore"),
        Some(&u.ada),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, value) = req(&u.fx, "GET", "/api/v1/deleted-models", Some(&u.ada), None).await;
    let list: DeletedModels = serde_json::from_value(value).unwrap();
    assert_eq!(
        list.models[0].restorable_until.as_deref(),
        Some("2000-01-31T00:00:00Z")
    );
}

#[tokio::test]
async fn the_deleted_list_is_scoped_to_the_caller() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    let body = json!({"namespace": "grace", "name": "g"});
    req(&u.fx, "POST", "/api/v1/models", Some(&u.grace), Some(&body)).await;
    req(
        &u.fx,
        "DELETE",
        "/api/v1/models/grace/g",
        Some(&u.grace),
        None,
    )
    .await;
    let list_for = |token: String| {
        let fx = &u.fx;
        async move {
            let (status, value) =
                req(fx, "GET", "/api/v1/deleted-models", Some(&token), None).await;
            assert_eq!(status, StatusCode::OK, "{value}");
            let list: DeletedModels = serde_json::from_value(value).unwrap();
            list.models
                .into_iter()
                .map(|m| format!("{}/{}", m.namespace, m.name))
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(list_for(u.grace.clone()).await, ["grace/g"]);
    assert_eq!(list_for(u.ada.clone()).await, ["ada/m", "grace/g"]);
    let (anonymous, _) = req(&u.fx, "GET", "/api/v1/deleted-models", None, None).await;
    assert_eq!(anonymous, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn only_an_administrator_can_remove_a_deleted_model_for_good() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"x")]).await;
    let path = "/api/v1/admin/models/ada/m";
    let hard = |token: Option<String>| {
        let fx = &u.fx;
        async move { req(fx, "DELETE", path, token.as_deref(), None).await.0 }
    };
    assert_eq!(
        hard(Some(u.ada.clone())).await,
        StatusCode::NOT_FOUND,
        "still active"
    );
    req(&u.fx, "DELETE", MODEL, Some(&u.ada), None).await;
    assert_eq!(hard(Some(u.grace.clone())).await, StatusCode::NOT_FOUND);
    assert_eq!(hard(None).await, StatusCode::NOT_FOUND);
    assert_eq!(hard(Some(u.ada.clone())).await, StatusCode::NO_CONTENT);
    assert_eq!(audit_count(&u.fx, "model.purge").await, 1);
    assert_eq!(
        hard(Some(u.ada.clone())).await,
        StatusCode::NOT_FOUND,
        "already gone"
    );
    let restore = format!("{MODEL}/restore");
    assert_eq!(
        req(&u.fx, "POST", &restore, Some(&u.ada), None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        create(&u.fx, &u.ada, "m", "private").await,
        StatusCode::CREATED,
        "name is free"
    );
}
