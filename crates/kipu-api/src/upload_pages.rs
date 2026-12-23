// SPDX-License-Identifier: Apache-2.0
//! `GET /models/{ns}/{name}/upload`: the browser uploader page. Only someone who may push gets it; the
//! page carries the session's CSRF value for the script, which calls the same `/api/v1` upload
//! routes as the command-line client.

use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use kipu_web::upload_page::upload_page;

use crate::model_pages::{render, with_header, RepoPage};
use crate::models::default_head;
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/models/{ns}/{name}/upload", get(page))
}

async fn page(page: RepoPage) -> Response {
    if let Err(response) = page.require_writer() {
        return response;
    }
    let RepoPage {
        state,
        auth,
        headers,
        repo,
        ..
    } = page;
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
