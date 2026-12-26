// SPDX-License-Identifier: Apache-2.0
//! The maintenance pages of the administration: the Maintenance tab with the forms that start a
//! garbage collection or an integrity check and the list of runs, and the page of one run. Only
//! instance administrators using a browser session see them. The starting itself is done by
//! `maintenance::start`; these handlers only read the form and render what came back.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use kipu_core::wire_jobs::{JobInfo, JobRequest};
use kipu_web::jobs::{job_page, jobs_page, JobsView};

use crate::admin::{admin_principal, require_admin};
use crate::auth::{Auth, Principal};
use crate::csrf;
use crate::http::{html_with_optional_cookie, see_other_with_cookies};
use crate::maintenance::{self, StartError};
use crate::settings::{no_store, page_not_found, store_failure, BrowserPost};
use crate::state::AppState;
use crate::tokens::Fields;

/// Most runs listed on the Maintenance tab, newest first.
const LIST_LIMIT: u32 = 50;
const NOT_FOUND_DETAIL: &str = "No such maintenance run.";
pub(crate) const BUSY_MESSAGE: &str =
    "Another maintenance job is still running. Wait for it to end, then start this one.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/admin/jobs", get(jobs_tab).post(start_form))
        .route("/admin/jobs/{id}", get(run_page))
        .layer(from_fn(no_store))
}

/// `GET /admin/jobs`: the Maintenance tab.
async fn jobs_tab(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match admin_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    match state.meta.list_jobs(LIST_LIMIT).await {
        Ok(jobs) => {
            let runs: Vec<JobInfo> = jobs.iter().map(maintenance::info_of).collect();
            tab_response(&state, &principal, &headers, &runs, StatusCode::OK, None)
        }
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// `POST /admin/jobs`: start the run the form asks for and redirect to its page. A busy server
/// or a refused request shows the Maintenance tab again with the reason in a banner.
async fn start_form(post: BrowserPost) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let request = request_of(&post.fields);
    let (status, message) =
        match maintenance::start(&post.state, &request, &post.principal.account.handle).await {
            Ok(info) => return see_other_with_cookies(&run_path(info.id), &[]),
            Err(StartError::Busy) => (StatusCode::CONFLICT, BUSY_MESSAGE),
            Err(StartError::Invalid(message)) => (StatusCode::UNPROCESSABLE_ENTITY, message),
            Err(StartError::Store(err)) => {
                return store_failure(&post.state, &post.uri, &post.headers, &err)
            }
        };
    refused(&post, status, message).await
}

/// `GET /admin/jobs/{id}`: the whole report of one run, or the not-found page.
async fn run_page(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match admin_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let Ok(id) = id.parse::<u64>() else {
        return page_not_found(&state, &uri, &headers, NOT_FOUND_DETAIL);
    };
    match state.meta.get_job(id).await {
        Ok(Some(job)) => {
            let info = maintenance::info_of(&job);
            let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
            let html = job_page(&principal.viewer(&csrf), &info).into_string();
            html_with_optional_cookie(StatusCode::OK, html, set_cookie)
        }
        Ok(None) => page_not_found(&state, &uri, &headers, NOT_FOUND_DETAIL),
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// The form fields as a job request. Only the confirm button sends `confirm=1`, so a look never
/// removes anything. An empty storage choice means all of them.
fn request_of(fields: &Fields) -> JobRequest {
    JobRequest {
        kind: fields.get("kind").unwrap_or_default().to_owned(),
        confirm: fields.get("confirm") == Some("1"),
        storage: fields
            .get("storage")
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        quick: fields.get("quick").is_some(),
        model: non_empty(fields, "model"),
        to: non_empty(fields, "to"),
    }
}

/// The value of a form field, unless it is missing or empty.
fn non_empty(fields: &Fields, name: &str) -> Option<String> {
    fields
        .get(name)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// The page of a run that the browser is sent to after it started.
fn run_path(id: u64) -> String {
    format!("/admin/jobs/{id}")
}

/// The Maintenance tab again after a refused start, with the runs as they are now.
async fn refused(post: &BrowserPost, status: StatusCode, message: &str) -> Response {
    let (state, headers) = (&post.state, &post.headers);
    match state.meta.list_jobs(LIST_LIMIT).await {
        Ok(jobs) => {
            let runs: Vec<JobInfo> = jobs.iter().map(maintenance::info_of).collect();
            tab_response(
                state,
                &post.principal,
                headers,
                &runs,
                status,
                Some(message),
            )
        }
        Err(err) => store_failure(state, &post.uri, headers, &err),
    }
}

/// The Maintenance tab with `runs`, a banner when `error` is set, and the given status.
fn tab_response(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    runs: &[JobInfo],
    status: StatusCode,
    error: Option<&str>,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let storages = storage_names(state);
    let view = JobsView {
        jobs: runs,
        storages: &storages,
        grace_days: state.config.gc.grace_days,
        automatic: state.config.gc.automatic,
        csrf: &csrf,
        error,
    };
    let html = jobs_page(&principal.viewer(&csrf), &view).into_string();
    html_with_optional_cookie(status, html, set_cookie)
}

/// The names of the configured storage backends, in name order.
fn storage_names(state: &AppState) -> Vec<&str> {
    let mut names: Vec<&str> = state.blobs.names().collect();
    names.sort_unstable();
    names
}
