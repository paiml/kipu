// SPDX-License-Identifier: Apache-2.0
//! The job routes of the mock server. The runs are kept per mock server, so a test sees only the
//! jobs it started. A started run stays `running`, which makes a second start answer `busy`.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::wire_jobs::{JobInfo, JobList, JobRequest};

use crate::mock_orgs::{forbidden, invalid, missing, CALLER};
use crate::mock_server::{lock, problem, Shared, NOW};

/// Most runs a list answers with.
const LIST_LIMIT: usize = 50;

/// The runs of one mock server, oldest first.
type Book = Arc<Mutex<Vec<JobInfo>>>;

/// The job routes. Each call creates an empty set of runs, so each mock server starts with none.
pub(crate) fn routes() -> Router<Shared> {
    let book: Book = Arc::default();
    Router::new()
        .route("/api/v1/admin/jobs", get(list_jobs).post(start_job))
        .route("/api/v1/admin/jobs/{id}", get(job))
        .layer(Extension(book))
}

fn runs(book: &Book) -> MutexGuard<'_, Vec<JobInfo>> {
    book.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the caller may use the job routes: the mock account must be an instance administrator.
fn may_run_jobs(shared: &Shared) -> bool {
    lock(shared).admin
}

async fn start_job(
    State(shared): State<Shared>,
    Extension(book): Extension<Book>,
    Json(request): Json<JobRequest>,
) -> Response {
    if !may_run_jobs(&shared) {
        return forbidden();
    }
    if !matches!(request.kind.as_str(), "gc" | "fsck") {
        return invalid("the job kind is not allowed");
    }
    let mut runs = runs(&book);
    if runs.iter().any(|run| run.state == "running") {
        return problem(StatusCode::CONFLICT, "busy", "another job is running");
    }
    let info = JobInfo {
        id: runs.len() as u64 + 1,
        state: "running".to_owned(),
        request,
        started_by: CALLER.to_owned(),
        started_at: NOW.to_owned(),
        finished_at: None,
        report: None,
        progress: None,
    };
    runs.push(info.clone());
    (StatusCode::ACCEPTED, Json(info)).into_response()
}

async fn list_jobs(State(shared): State<Shared>, Extension(book): Extension<Book>) -> Response {
    if !may_run_jobs(&shared) {
        return forbidden();
    }
    let jobs = runs(&book).iter().rev().take(LIST_LIMIT).cloned().collect();
    Json(JobList { jobs }).into_response()
}

async fn job(
    State(shared): State<Shared>,
    Extension(book): Extension<Book>,
    Path(id): Path<u64>,
) -> Response {
    if !may_run_jobs(&shared) {
        return forbidden();
    }
    let found = runs(&book).iter().find(|run| run.id == id).cloned();
    match found {
        Some(run) => Json(run).into_response(),
        None => missing("no such job"),
    }
}
