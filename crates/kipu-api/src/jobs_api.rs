// SPDX-License-Identifier: Apache-2.0
//! The JSON routes of the maintenance jobs: start a garbage collection or an integrity check, and
//! read the runs. Only instance administrators holding the `models:admin` scope may use them.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::wire_jobs::{JobList, JobRequest};

use crate::api_json::ApiJson;
use crate::auth::{require_scope, Auth, Credential, Principal};
use crate::maintenance::{self, StartError};
use crate::models::api_principal;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, store_failed};
use crate::state::AppState;

/// The scope that starts and reads the jobs.
const JOBS_SCOPE: &str = "models:admin";
/// Most runs listed, newest first.
const LIST_LIMIT: u32 = 50;
/// The answer for a caller who may not use the jobs. It is the same as for a missing route.
const NOT_FOUND_DETAIL: &str = "No such job, or you cannot see it.";
const LIMITED_DETAIL: &str =
    "This token is limited to some namespaces, and maintenance jobs work on the whole instance.";
const BUSY_DETAIL: &str =
    "Another maintenance job is still running. Wait for it to end, then start this one.";

/// Routes of the maintenance jobs.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/admin/jobs", get(list_runs).post(start_run))
        .route("/api/v1/admin/jobs/{id}", get(read_run))
}

/// The instance administrator behind a request, with the jobs scope. Anonymous callers get 401; an
/// ordinary account gets the not-found answer, as the purge route does; a token without the scope,
/// or one that is limited to some namespaces, gets 403.
fn job_principal(state: &AppState, auth: &Auth) -> Result<Principal, Response> {
    let principal = api_principal(state, auth)?;
    if !principal.account.instance_admin {
        return Err(api_problem(state, ProblemKind::NotFound, NOT_FOUND_DETAIL));
    }
    require_scope(&principal, JOBS_SCOPE, state)?;
    if matches!(&principal.credential, Credential::Token { namespaces, .. } if !namespaces.is_empty())
    {
        return Err(api_problem(state, ProblemKind::Forbidden, LIMITED_DETAIL));
    }
    Ok(principal)
}

/// `POST /api/v1/admin/jobs`: check the request, start the run and answer 202 with it.
async fn start_run(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    ApiJson(request): ApiJson<JobRequest>,
) -> Response {
    let principal = match job_principal(&state, &auth) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    match maintenance::start(&state, &request, &principal.account.handle).await {
        Ok(info) => (StatusCode::ACCEPTED, Json(info)).into_response(),
        Err(err) => start_failure(&state, err),
    }
}

/// The problem answer for a run that was not started.
fn start_failure(state: &AppState, err: StartError) -> Response {
    match err {
        StartError::Busy => api_problem(state, ProblemKind::JobRunning, BUSY_DETAIL),
        StartError::Invalid(detail) => api_problem(state, ProblemKind::InvalidRequest, detail),
        StartError::Store(err) => store_failed(state, "starting a maintenance job", &err),
    }
}

/// `GET /api/v1/admin/jobs`: the newest runs, newest first.
async fn list_runs(State(state): State<AppState>, Extension(auth): Extension<Auth>) -> Response {
    if let Err(response) = job_principal(&state, &auth) {
        return response;
    }
    match state.meta.list_jobs(LIST_LIMIT).await {
        Ok(jobs) => Json(JobList {
            jobs: jobs.iter().map(maintenance::info_of).collect(),
        })
        .into_response(),
        Err(err) => store_failed(&state, "listing maintenance jobs", &err),
    }
}

/// `GET /api/v1/admin/jobs/{id}`: one run, with its report once it has ended.
async fn read_run(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(id): Path<String>,
) -> Response {
    if let Err(response) = job_principal(&state, &auth) {
        return response;
    }
    let Ok(id) = id.parse::<u64>() else {
        return api_problem(&state, ProblemKind::NotFound, NOT_FOUND_DETAIL);
    };
    match state.meta.get_job(id).await {
        Ok(Some(job)) => Json(maintenance::info_of(&job)).into_response(),
        Ok(None) => api_problem(&state, ProblemKind::NotFound, NOT_FOUND_DETAIL),
        Err(err) => store_failed(&state, "reading a maintenance job", &err),
    }
}
