// SPDX-License-Identifier: Apache-2.0
//! The life of a repository over JSON: changing its visibility, soft delete, restore, the list of
//! deleted repositories and the administrator's hard delete.
//!
//! A soft-deleted repository keeps its name and its data until an administrator removes it.
//! Every normal route filters on the active state, so a soft-deleted repository answers 404.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::timestamp;
use kipu_core::wire::{DeletedModels, LifecycleResponse, ModelSummary, UpdateModelRequest};
use kipu_core::{RepoRole, Visibility};
use kipu_meta::{Repo, RepoState};
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::{Auth, Principal};
use crate::models::{api_principal, parse_visibility, summary_of};
use crate::problem::ProblemKind;
use crate::repo_auth::{
    api_problem, authorize, record_audit, role_on, store_failed, token_permits,
};
use crate::session::plus_seconds;
use crate::state::AppState;

const SECONDS_PER_DAY: i64 = 86_400;
/// Most soft-deleted repositories one listing reads.
const LIST_LIMIT: u32 = 10_000;
const NOT_FOUND_DETAIL: &str = "No such model, or you cannot see it.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/models/{ns}/{name}",
            axum::routing::patch(update_model).delete(delete_model),
        )
        .route("/api/v1/models/{ns}/{name}/restore", post(restore_model))
        .route("/api/v1/deleted-models", get(deleted_models))
        .route("/api/v1/admin/models/{ns}/{name}", delete(purge_model))
}

fn not_found(state: &AppState) -> Response {
    api_problem(state, ProblemKind::NotFound, NOT_FOUND_DETAIL)
}

/// `PATCH /api/v1/models/{ns}/{name}`.
async fn update_model(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    ApiJson(request): ApiJson<UpdateModelRequest>,
) -> Response {
    match apply_update(&state, &auth, (&namespace, &name), &request).await {
        Ok(summary) => Json(summary).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn apply_update(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
    request: &UpdateModelRequest,
) -> Result<ModelSummary, Response> {
    let mut repo = authorize(state, auth, namespace, name, Action::ManageSettings)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    if let Some(text) = request.visibility.as_deref() {
        let wanted = parse_visibility(Some(text)).map_err(|failure| failure.into_api(state))?;
        change_visibility(state, &principal, &mut repo, wanted).await?;
    }
    Ok(summary_of(state, &repo).await)
}

/// Store a new visibility and record the change; asking for the current one changes nothing.
async fn change_visibility(
    state: &AppState,
    principal: &Principal,
    repo: &mut Repo,
    wanted: Visibility,
) -> Result<(), Response> {
    if repo.visibility == wanted {
        return Ok(());
    }
    match state.meta.set_visibility(repo.id, wanted).await {
        Ok(true) => {}
        Ok(false) => return Err(not_found(state)),
        Err(err) => return Err(store_failed(state, "changing visibility", &err)),
    }
    let detail = json!({"from": repo.visibility.as_str(), "to": wanted.as_str()});
    record_audit(state, principal, "model.visibility", repo, detail).await;
    repo.visibility = wanted;
    Ok(())
}

/// The last moment a repository deleted at `deleted_at` can be restored.
fn restorable_until(state: &AppState, deleted_at: &str) -> Option<String> {
    let seconds = state
        .config
        .limits
        .soft_delete_days
        .checked_mul(SECONDS_PER_DAY)?;
    plus_seconds(deleted_at, seconds)
}

/// A soft-deleted repository as the API shows it.
fn deleted_view(state: &AppState, repo: &Repo, deleted_at: &str) -> LifecycleResponse {
    LifecycleResponse {
        namespace: repo.namespace.clone(),
        name: repo.name.clone(),
        state: RepoState::SoftDeleted.as_str().to_owned(),
        deleted_at: Some(deleted_at.to_owned()),
        restorable_until: restorable_until(state, deleted_at),
    }
}

/// An active repository as the lifecycle API shows it.
fn active_view(repo: &Repo) -> LifecycleResponse {
    LifecycleResponse {
        namespace: repo.namespace.clone(),
        name: repo.name.clone(),
        state: RepoState::Active.as_str().to_owned(),
        deleted_at: None,
        restorable_until: None,
    }
}

/// `DELETE /api/v1/models/{ns}/{name}`: soft delete.
async fn delete_model(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match soft_delete(&state, &auth, (&namespace, &name)).await {
        Ok(view) => Json(view).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn soft_delete(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
) -> Result<LifecycleResponse, Response> {
    let repo = authorize(state, auth, namespace, name, Action::Delete)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    let now = timestamp::now_rfc3339();
    let moved = state
        .meta
        .transition_repo(
            repo.id,
            RepoState::Active,
            RepoState::SoftDeleted,
            Some(&now),
        )
        .await;
    match moved {
        Ok(true) => {}
        Ok(false) => return Err(not_found(state)),
        Err(err) => return Err(store_failed(state, "deleting a repository", &err)),
    }
    record_audit(
        state,
        &principal,
        "model.delete",
        &repo,
        json!({"deleted_at": now}),
    )
    .await;
    Ok(deleted_view(state, &repo, &now))
}

/// Whether `principal` administers `repo` or the instance.
fn may_manage_deleted(principal: &Principal, repo: &Repo) -> bool {
    principal.account.instance_admin || role_on(principal, repo) == Some(RepoRole::Admin)
}

/// The soft-deleted repository `namespace/name` when the caller may restore it now. Every other
/// case, including a repository that does not exist, is the same 404.
async fn restorable_repo(
    state: &AppState,
    principal: &Principal,
    (namespace, name): (&str, &str),
) -> Result<Repo, Response> {
    token_permits(principal, namespace, Action::Delete).map_err(|r| r.into_api(state))?;
    let found = state
        .meta
        .get_repo(namespace, name)
        .await
        .map_err(|err| store_failed(state, "repository lookup", &err))?;
    let repo = found
        .filter(|repo| repo.state == RepoState::SoftDeleted)
        .filter(|repo| may_manage_deleted(principal, repo))
        .ok_or_else(|| not_found(state))?;
    let in_time = repo
        .deleted_at
        .as_deref()
        .and_then(|at| restorable_until(state, at))
        .is_some_and(|until| timestamp::now_rfc3339() <= until);
    if in_time {
        Ok(repo)
    } else {
        Err(not_found(state))
    }
}

/// `POST /api/v1/models/{ns}/{name}/restore`.
async fn restore_model(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match restore(&state, &auth, (&namespace, &name)).await {
        Ok(view) => Json(view).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn restore(
    state: &AppState,
    auth: &Auth,
    target: (&str, &str),
) -> Result<LifecycleResponse, Response> {
    let principal = api_principal(state, auth)?;
    let repo = restorable_repo(state, &principal, target).await?;
    let moved = state
        .meta
        .transition_repo(repo.id, RepoState::SoftDeleted, RepoState::Active, None)
        .await;
    match moved {
        Ok(true) => {}
        Ok(false) => return Err(not_found(state)),
        Err(err) => return Err(store_failed(state, "restoring a repository", &err)),
    }
    record_audit(state, &principal, "model.restore", &repo, json!({})).await;
    Ok(active_view(&repo))
}

/// `GET /api/v1/deleted-models`.
async fn deleted_models(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
) -> Response {
    match list_deleted(&state, &auth).await {
        Ok(list) => Json(list).into_response(),
        Err(response) => response,
    }
}

pub(crate) async fn list_deleted(state: &AppState, auth: &Auth) -> Result<DeletedModels, Response> {
    let principal = api_principal(state, auth)?;
    let own = principal.account.handle.as_str();
    token_permits(&principal, own, Action::ViewCard).map_err(|r| r.into_api(state))?;
    let repos = state
        .meta
        .list_repos_in_state(RepoState::SoftDeleted, LIST_LIMIT)
        .await
        .map_err(|err| store_failed(state, "listing deleted repositories", &err))?;
    let models = repos
        .iter()
        .filter(|repo| may_manage_deleted(&principal, repo))
        .filter(|repo| token_permits(&principal, &repo.namespace, Action::ViewCard).is_ok())
        .filter_map(|repo| Some(deleted_view(state, repo, repo.deleted_at.as_deref()?)))
        .collect();
    Ok(DeletedModels { models })
}

/// `DELETE /api/v1/admin/models/{ns}/{name}`: remove a soft-deleted repository for good.
async fn purge_model(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match hard_delete(&state, &auth, (&namespace, &name)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(response) => response,
    }
}

async fn hard_delete(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
) -> Result<(), Response> {
    let principal = auth
        .0
        .clone()
        .filter(|p| p.account.instance_admin)
        .ok_or_else(|| not_found(state))?;
    token_permits(&principal, namespace, Action::Delete).map_err(|r| r.into_api(state))?;
    let repo = state
        .meta
        .get_repo(namespace, name)
        .await
        .map_err(|err| store_failed(state, "repository lookup", &err))?
        .filter(|repo| repo.state == RepoState::SoftDeleted)
        .ok_or_else(|| not_found(state))?;
    match state.meta.delete_repo_rows(repo.id).await {
        Ok(true) => {}
        Ok(false) => return Err(not_found(state)),
        Err(err) => return Err(store_failed(state, "removing a repository", &err)),
    }
    record_audit(state, &principal, "model.purge", &repo, json!({})).await;
    Ok(())
}
