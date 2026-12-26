// SPDX-License-Identifier: Apache-2.0
//! The new-model form: `GET /models/new` and `POST /models/new`. Creation itself is shared with the
//! JSON API in `models`.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use kipu_core::urls;
use kipu_web::models::{new_model_page, NewModelForm};

use crate::auth::Auth;
use crate::config::DEFAULT_STORAGE;
use crate::csrf;
use crate::http::html_with_optional_cookie;
use crate::instance_access::default_visibility;
use crate::models::{create_repo_for, CreateFailure};
use crate::settings::{browser_principal, store_failure, BrowserPost};
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/models/new", get(new_form).post(new_submit))
}

/// `GET /models/new`.
async fn new_form(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let visibility = match default_visibility(state.meta.as_ref()).await {
        Ok(visibility) => visibility,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let viewer = principal.viewer(&csrf);
    let owners = owner_choices(&state, &principal).await;
    let owner_names: Vec<&str> = owners.iter().map(String::as_str).collect();
    let storages: Vec<&str> = state.blobs.names().collect();
    let form = NewModelForm {
        namespace: &principal.account.handle,
        owners: &owner_names,
        owner: &principal.account.handle,
        name: "",
        visibility: visibility.as_str(),
        storages: &storages,
        storage: DEFAULT_STORAGE,
        csrf: &csrf,
        name_error: None,
        form_error: None,
    };
    let html = new_model_page(&viewer, &form).into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}

/// `POST /models/new`: create the model and open its page, or show the form again with the reason.
async fn new_submit(post: BrowserPost) -> Response {
    let BrowserPost {
        state,
        principal,
        fields,
        headers,
        ..
    } = post;
    let name = fields.get("name").unwrap_or_default().trim().to_owned();
    let visibility = fields.get("visibility").unwrap_or("private").to_owned();
    let owner = match fields.get("owner").unwrap_or_default().trim() {
        "" => principal.account.handle.clone(),
        chosen => chosen.to_owned(),
    };
    let storage = fields.get("storage").map(str::to_owned);
    let created = create_repo_for(
        &state,
        &principal,
        &owner,
        &name,
        Some(&visibility),
        storage.as_deref(),
    )
    .await;
    match created {
        Ok(repo) => {
            let location = urls::model_path(&repo.namespace, &repo.name);
            crate::http::see_other_with_cookies(&location, &[])
        }
        Err(failure) => {
            let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
            let message = failure_message(&failure);
            let owners = owner_choices(&state, &principal).await;
            let owner_names: Vec<&str> = owners.iter().map(String::as_str).collect();
            let storages: Vec<&str> = state.blobs.names().collect();
            let form = NewModelForm {
                namespace: &principal.account.handle,
                owners: &owner_names,
                owner: &owner,
                name: &name,
                visibility: &visibility,
                storages: &storages,
                storage: storage.as_deref().unwrap_or(DEFAULT_STORAGE),
                csrf: &csrf,
                name_error: message.0,
                form_error: message.1,
            };
            let viewer = principal.viewer(&csrf);
            let html = new_model_page(&viewer, &form).into_string();
            html_with_optional_cookie(failure_status(&failure), html, set_cookie)
        }
    }
}

/// `(name field message, form message)` for a failed creation.
fn failure_message(failure: &CreateFailure) -> (Option<&str>, Option<&str>) {
    match failure {
        CreateFailure::Invalid {
            field: "storage",
            message,
        } => (None, Some(message)),
        CreateFailure::Invalid { message, .. } => (Some(message), None),
        CreateFailure::Taken => (Some("That owner already has a model with that name."), None),
        CreateFailure::Forbidden(refusal) => (None, Some(refusal.detail)),
        CreateFailure::Internal => (None, Some("The model could not be created. Try again.")),
    }
}

/// The status of a form that shows a failed creation again: a refused owner is a 403, and a
/// value that cannot be used is a 422.
fn failure_status(failure: &CreateFailure) -> StatusCode {
    match failure {
        CreateFailure::Forbidden(_) => StatusCode::FORBIDDEN,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

/// The namespaces the caller may create a model in, their own handle first and then each
/// organization whose role allows creating a repository under the organization's policy.
/// `create_repo_for` checks the chosen owner again, so this list only shapes the form.
async fn owner_choices(state: &AppState, principal: &crate::auth::Principal) -> Vec<String> {
    let mut owners = vec![principal.account.handle.clone()];
    for (handle, role) in &principal.grants.orgs {
        let allowed = match state.meta.get_org(handle).await {
            Ok(Some(org)) => kipu_core::org_access::role_allows(
                *role,
                kipu_core::org_access::OrgAction::CreateRepo,
                org.profile.allow_member_repo_create,
            ),
            _ => false,
        };
        if allowed {
            owners.push(handle.clone());
        }
    }
    owners
}
