// SPDX-License-Identifier: Apache-2.0
//! `GET /models/{ns}/{name}/upload`: the browser uploader page. Only someone who may push gets it; the
//! page carries the session's CSRF value for the script, which calls the same `/api/v1` upload
//! routes as the command-line client.

use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use kipu_core::access::Action;
use kipu_web::upload_page::upload_page;

use crate::auth::require_signed_in;
use crate::http::respond_problem;
use crate::model_pages::{render, with_header, RepoPage};
use crate::models::default_head;
use crate::repo_auth::check_repo;
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/models/{ns}/{name}/upload", get(page))
}

async fn page(page: RepoPage) -> Response {
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        ..
    } = page;
    let target = uri.path_and_query().map_or(uri.path(), |pq| pq.as_str());
    if let Err(redirect) = require_signed_in(&auth, target, &headers, &state) {
        return redirect;
    }
    if let Err(refusal) = check_repo(&auth, &repo, Action::Push) {
        return respond_problem(&state, uri.path(), &headers, refusal.kind, refusal.detail);
    }
    let head = default_head(&state, &repo).await;
    with_header(
        &state,
        &auth,
        &repo,
        (&repo.default_branch, false),
        head,
        |header| {
            render(&auth, &headers, StatusCode::OK, |viewer| {
                viewer
                    .map(|viewer| upload_page(viewer, header, &repo.default_branch).into_string())
                    .unwrap_or_default()
            })
        },
    )
    .await
}
