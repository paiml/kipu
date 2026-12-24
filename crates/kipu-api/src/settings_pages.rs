// SPDX-License-Identifier: Apache-2.0
//! The settings tab of a model in the browser: visibility, deletion with a typed name, and the
//! list of the caller's deleted models with a restore button. The forms do what the JSON routes in
//! `lifecycle` do and call the same functions.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_core::access::Action;
use kipu_core::urls;
use kipu_core::wire::UpdateModelRequest;
use kipu_core::wire_jobs::JobRequest;
use kipu_meta::{JobKind, Repo};
use kipu_web::model_settings::{
    deleted_models_page, model_settings_page_with_move, DeletedRow, MoveForm, SettingsForm,
};

use crate::admin::require_admin;
use crate::auth::{Auth, Principal};
use crate::csrf;
use crate::http::{html_with_optional_cookie, respond_problem, see_other_with_cookies};
use crate::job_pages::BUSY_MESSAGE;
use crate::lifecycle::{apply_update, list_deleted, restore, soft_delete};
use crate::maintenance::{self, StartError};
use crate::model_pages::{may, query_value, with_header, RepoPage};
use crate::models::default_head;
use crate::problem::ProblemKind;
use crate::repo_auth::authorize;
use crate::settings::{browser_principal, no_store, store_failure, BrowserPost};
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/models/{ns}/{name}/settings", get(settings_page))
        .route(
            "/models/{ns}/{name}/settings/visibility",
            post(save_visibility),
        )
        .route("/models/{ns}/{name}/settings/delete", post(delete_model))
        .route("/models/{ns}/{name}/settings/restore", post(restore_model))
        .route(
            "/models/{ns}/{name}/settings/storage",
            post(move_model).layer(from_fn(no_store)),
        )
        .route("/settings/deleted", get(deleted_page))
}

/// What a settings page says beyond the forms.
#[derive(Default)]
struct Notes<'a> {
    notice: Option<&'a str>,
    error: Option<&'a str>,
    confirm_error: Option<&'a str>,
}

/// The not-found page, for a caller who may see the model but not change it.
pub(crate) fn missing(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response {
    respond_problem(
        state,
        uri.path(),
        headers,
        ProblemKind::NotFound,
        "The page you asked for does not exist, or you cannot see it.",
    )
}

/// `GET /models/{ns}/{name}/settings`.
async fn settings_page(page: RepoPage) -> Response {
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        ..
    } = page;
    if !may(&auth, &repo, Action::ManageSettings) {
        return missing(&state, &uri, &headers);
    }
    let notice = query_value(&uri, "saved").map(|_| "Visibility saved.");
    let notes = Notes {
        notice,
        ..Notes::default()
    };
    render_settings(&state, &auth, &headers, (&repo, StatusCode::OK), &notes).await
}

/// The signed-in caller of a page that was already found to be theirs to manage.
pub(crate) fn signed_in_or_problem<'a>(
    state: &AppState,
    auth: &'a Auth,
    headers: &HeaderMap,
) -> Result<&'a Principal, Response> {
    let kind = ProblemKind::Unauthenticated;
    auth.0
        .as_ref()
        .ok_or_else(|| respond_problem(state, "/", headers, kind, "Sign in."))
}

/// The settings page for `repo`, which the caller may change.
async fn render_settings(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    (repo, status): (&Repo, StatusCode),
    notes: &Notes<'_>,
) -> Response {
    let principal = match signed_in_or_problem(state, auth, headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let viewer = principal.viewer(&csrf);
    let head = default_head(state, repo).await;
    let form = SettingsForm {
        csrf: &csrf,
        visibility: repo.visibility.as_str(),
        storage: &repo.storage_backend,
        restore_days: state.config.limits.soft_delete_days,
        notice: notes.notice,
        error: notes.error,
        confirm_error: notes.confirm_error,
    };
    let targets = move_targets(state, principal, repo);
    let action = format!(
        "{}/settings/storage",
        urls::model_path(&repo.namespace, &repo.name)
    );
    let move_form = (!targets.is_empty()).then(|| MoveForm {
        action: &action,
        csrf: &csrf,
        current: &repo.storage_backend,
        targets: &targets,
    });
    let shown = (repo.default_branch.as_str(), false);
    let html = with_header(state, auth, repo, shown, head, |header| {
        model_settings_page_with_move(&viewer, header, &form, move_form.as_ref()).into_string()
    })
    .await;
    html_with_optional_cookie(status, html, set_cookie)
}

/// The backends the move panel offers for `repo`: every other configured backend, in name order.
/// Only instance administrators get a panel, so for anyone else the list is empty.
fn move_targets<'a>(state: &'a AppState, principal: &Principal, repo: &Repo) -> Vec<&'a str> {
    if !principal.account.instance_admin {
        return Vec::new();
    }
    let mut names: Vec<&str> = state
        .blobs
        .names()
        .filter(|name| *name != repo.storage_backend)
        .collect();
    names.sort_unstable();
    names
}

/// `POST /models/{ns}/{name}/settings/storage`: start moving the model to the backend the form
/// names, and go to the run. Anyone who is not an instance administrator gets the answer of the
/// job routes. A refused move shows this page again with the reason.
async fn move_model(
    Path((namespace, name)): Path<(String, String)>,
    post: BrowserPost,
) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let state = &post.state;
    let repo = match state.meta.get_repo(&namespace, &name).await {
        Ok(Some(repo)) => repo,
        Ok(None) => return missing(state, &post.uri, &post.headers),
        Err(err) => return store_failure(state, &post.uri, &post.headers, &err),
    };
    let request = JobRequest {
        kind: JobKind::Move.as_str().to_owned(),
        model: Some(format!("{}/{}", repo.namespace, repo.name)),
        to: post
            .fields
            .get("to")
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        ..JobRequest::default()
    };
    let (status, message) =
        match maintenance::start(state, &request, &post.principal.account.handle).await {
            Ok(info) => return see_other_with_cookies(&format!("/admin/jobs/{}", info.id), &[]),
            Err(StartError::Busy) => (StatusCode::CONFLICT, BUSY_MESSAGE),
            Err(StartError::Invalid(detail)) => (StatusCode::UNPROCESSABLE_ENTITY, detail),
            Err(StartError::Store(err)) => {
                return store_failure(state, &post.uri, &post.headers, &err)
            }
        };
    let auth = Auth(Some(post.principal.clone()));
    let notes = Notes {
        error: Some(message),
        ..Notes::default()
    };
    let target = (&repo, status);
    render_settings(state, &auth, &post.headers, target, &notes).await
}

/// `POST /models/{ns}/{name}/settings/visibility`.
async fn save_visibility(
    Path((namespace, name)): Path<(String, String)>,
    post: BrowserPost,
) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let request = UpdateModelRequest {
        visibility: post.fields.get("visibility").map(str::to_owned),
    };
    match apply_update(&post.state, &auth, (&namespace, &name), &request).await {
        Ok(_) => see_other_with_cookies(
            &format!("{}/settings?saved=1", urls::model_path(&namespace, &name)),
            &[],
        ),
        Err(response) => response,
    }
}

/// `POST /models/{ns}/{name}/settings/delete`: soft delete when the typed name matches.
async fn delete_model(
    Path((namespace, name)): Path<(String, String)>,
    post: BrowserPost,
) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let state = &post.state;
    let repo = match authorize(state, &auth, &namespace, &name, Action::Delete).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(state),
    };
    let typed = post.fields.get("confirm").unwrap_or_default().trim();
    if typed != format!("{}/{}", repo.namespace, repo.name) {
        let notes = Notes {
            confirm_error: Some("That is not the name of this model."),
            ..Notes::default()
        };
        let target = (&repo, StatusCode::UNPROCESSABLE_ENTITY);
        return render_settings(state, &auth, &post.headers, target, &notes).await;
    }
    match soft_delete(state, &auth, (&namespace, &name)).await {
        Ok(_) => see_other_with_cookies(
            &format!("/settings/deleted?deleted={namespace}/{name}"),
            &[],
        ),
        Err(response) => response,
    }
}

/// `POST /models/{ns}/{name}/settings/restore`.
async fn restore_model(
    Path((namespace, name)): Path<(String, String)>,
    post: BrowserPost,
) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    match restore(&post.state, &auth, (&namespace, &name)).await {
        Ok(_) => see_other_with_cookies(&urls::model_path(&namespace, &name), &[]),
        Err(response) => response,
    }
}

/// `GET /settings/deleted`: the models the caller can restore.
async fn deleted_page(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let list = match list_deleted(&state, &auth).await {
        Ok(list) => list,
        Err(response) => return response,
    };
    let rows: Vec<DeletedRow<'_>> = list
        .models
        .iter()
        .map(|model| DeletedRow {
            namespace: &model.namespace,
            name: &model.name,
            deleted_at: model.deleted_at.as_deref().unwrap_or_default(),
            restorable_until: model.restorable_until.as_deref().unwrap_or_default(),
        })
        .collect();
    let notice = query_value(&uri, "deleted").map(|name| format!("Deleted {name}."));
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let viewer = principal.viewer(&csrf);
    let html = deleted_models_page(&viewer, &rows, notice.as_deref()).into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}
