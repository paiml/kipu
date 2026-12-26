// SPDX-License-Identifier: Apache-2.0
//! Tags and reference deletion over JSON: `POST .../refs` creates a tag, and
//! `DELETE .../refs/{kind}/{name}` removes a tag or a branch.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, post};
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::wire::{CreateRefRequest, RefInfo};
use kipu_core::{names, timestamp};
use kipu_meta::MetaError;
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::Auth;
use crate::models::api_principal;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, authorize, record_audit, store_failed};
use crate::signatures;
use crate::state::AppState;

const TAG_PREFIX: &str = "refs/tags/";
const BAD_TAG_DETAIL: &str = "A tag name must be refs/tags/ followed by a valid name.";
const NO_REVISION_DETAIL: &str = "No such revision.";
const NO_REF_DETAIL: &str = "No such reference.";
const TAG_TAKEN_DETAIL: &str = "A tag with that name already exists.";
const DEFAULT_BRANCH_DETAIL: &str = "The default branch cannot be deleted.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/models/{ns}/{name}/refs", post(create_tag))
        .route(
            "/api/v1/models/{ns}/{name}/refs/{kind}/{*ref_name}",
            delete(delete_ref),
        )
}

/// Whether `name` is a tag reference that passes the core name rules. A tag is typed in URLs and
/// commands, so it also has no whitespace, control or shell-significant characters.
fn is_valid_tag_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '+');
    name.starts_with(TAG_PREFIX)
        && name[TAG_PREFIX.len()..].chars().all(plain)
        && names::validate_ref_name(name).is_ok()
}

/// `POST /api/v1/models/{ns}/{name}/refs`.
async fn create_tag(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    ApiJson(request): ApiJson<CreateRefRequest>,
) -> Response {
    match make_tag(&state, &auth, (&namespace, &name), &request).await {
        Ok(info) => (StatusCode::CREATED, Json(info)).into_response(),
        Err(response) => response,
    }
}

async fn make_tag(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
    request: &CreateRefRequest,
) -> Result<RefInfo, Response> {
    let repo = authorize(state, auth, namespace, name, Action::ManageTags)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    if !is_valid_tag_name(&request.name) {
        return Err(api_problem(
            state,
            ProblemKind::InvalidRequest,
            BAD_TAG_DETAIL,
        ));
    }
    check_tag_policy(state, &repo, request).await?;
    let now = timestamp::now_rfc3339();
    let created = state
        .meta
        .create_tag(
            repo.id,
            &request.name,
            request.revision,
            principal.account.id,
            &now,
        )
        .await;
    match created {
        Ok(true) => {}
        Ok(false) => return Err(api_problem(state, ProblemKind::NameTaken, TAG_TAKEN_DETAIL)),
        Err(MetaError::NotFound) => {
            return Err(api_problem(
                state,
                ProblemKind::NotFound,
                NO_REVISION_DETAIL,
            ))
        }
        Err(err) => return Err(store_failed(state, "creating a tag", &err)),
    }
    let detail = json!({"name": request.name, "revision": request.revision.to_string()});
    record_audit(state, &principal, "tag.create", &repo, detail).await;
    Ok(RefInfo {
        name: request.name.clone(),
        revision: request.revision,
        updated_at: now,
    })
}

/// A tag is refused when the organization requires signed revisions and the revision is not
/// verified now. A revision that does not exist is reported as missing, as before.
async fn check_tag_policy(
    state: &AppState,
    repo: &kipu_meta::Repo,
    request: &CreateRefRequest,
) -> Result<(), Response> {
    let record = state
        .meta
        .get_revision(repo.id, request.revision)
        .await
        .map_err(|err| store_failed(state, "reading a revision", &err))?
        .ok_or_else(|| api_problem(state, ProblemKind::NotFound, NO_REVISION_DETAIL))?;
    let verified = signatures::is_verified(state, repo, request.revision, record.author)
        .await
        .map_err(|err| store_failed(state, "checking signatures", &err))?;
    signatures::require_for_ref(state, repo, &request.name, verified)
        .await
        .map_err(|reject| reject.into_api(state))
}

/// The action that deleting a reference of `kind` needs; `None` for an unknown kind.
fn action_for(kind: &str) -> Option<Action> {
    match kind {
        "tags" => Some(Action::ManageTags),
        "heads" => Some(Action::Push),
        _ => None,
    }
}

/// `DELETE /api/v1/models/{ns}/{name}/refs/{kind}/{*ref_name}`.
async fn delete_ref(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, kind, ref_name)): Path<(String, String, String, String)>,
) -> Response {
    let full = format!("refs/{kind}/{ref_name}");
    match remove_ref(&state, &auth, (&namespace, &name), &kind, &full).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(response) => response,
    }
}

async fn remove_ref(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
    kind: &str,
    full: &str,
) -> Result<(), Response> {
    let action =
        action_for(kind).ok_or_else(|| api_problem(state, ProblemKind::NotFound, NO_REF_DETAIL))?;
    let repo = authorize(state, auth, namespace, name, action)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    if full == format!("refs/heads/{}", repo.default_branch) {
        return Err(api_problem(
            state,
            ProblemKind::InvalidRequest,
            DEFAULT_BRANCH_DETAIL,
        ));
    }
    match state.meta.delete_ref(repo.id, full).await {
        Ok(true) => {}
        Ok(false) => return Err(api_problem(state, ProblemKind::NotFound, NO_REF_DETAIL)),
        Err(err) => return Err(store_failed(state, "deleting a reference", &err)),
    }
    record_audit(
        state,
        &principal,
        "ref.delete",
        &repo,
        json!({"name": full}),
    )
    .await;
    Ok(())
}
