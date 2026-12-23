// SPDX-License-Identifier: Apache-2.0
//! `POST /api/v1/models/{ns}/{name}/card/preview`: a draft card as the model page would show it.
//!
//! The draft is composed the same way a save composes it, but nothing is stored or committed.
//! A draft that cannot be saved still gets a preview, with its problems listed and the HTML
//! built from the body as it was typed.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::card::parse_card;
use kipu_core::urls;
use kipu_core::wire_card::{CardDraft, CardPreview, DraftMode};
use kipu_meta::Repo;
use kipu_web::markdown::render_card_html;

use crate::api_json::ApiJson;
use crate::auth::{percent_encode, Auth};
use crate::card_draft::{compose, DraftError};
use crate::problem::ProblemKind;
use crate::repo_auth::{authorize, Refusal};
use crate::state::AppState;

const NOT_FOUND_DETAIL: &str = "That revision is not in this model.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route(
        "/api/v1/models/{ns}/{name}/card/preview",
        post(preview_route),
    )
}

async fn preview_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    ApiJson(draft): ApiJson<CardDraft>,
) -> Response {
    let repo = match authorize(&state, &auth, &namespace, &name, Action::Push).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(&state),
    };
    match preview(&state, &repo, &draft).await {
        Ok(preview) => Json(preview).into_response(),
        Err(err) => refusal_of(&err).into_api(&state),
    }
}

/// The preview of `draft` on `repo`. Problems with the draft come back in `errors`; only a
/// revision that is not in the repository or a store failure is an error.
pub(crate) async fn preview(
    state: &AppState,
    repo: &Repo,
    draft: &CardDraft,
) -> Result<CardPreview, DraftError> {
    let base = base_path(repo);
    match compose(state, repo, draft).await {
        Ok(text) => {
            let card = parse_card(&text);
            Ok(CardPreview {
                html: render_card_html(&card.body, &base),
                warnings: card.warnings,
                errors: Vec::new(),
            })
        }
        Err(DraftError::Problems(errors)) => Ok(CardPreview {
            html: render_card_html(&typed_body(draft), &base),
            warnings: Vec::new(),
            errors,
        }),
        Err(other) => Err(other),
    }
}

/// The Markdown body as the draft has it, for a preview that cannot be saved.
fn typed_body(draft: &CardDraft) -> String {
    match draft.mode {
        DraftMode::Form => draft.body.clone(),
        DraftMode::Source => parse_card(&draft.text).body,
    }
}

/// Where relative links in the preview resolve: the default branch, as the model page does.
fn base_path(repo: &Repo) -> String {
    let branch = percent_encode(&repo.default_branch);
    urls::resolve_path(&repo.namespace, &repo.name, &branch, "")
}

fn refusal_of(err: &DraftError) -> Refusal {
    match err {
        DraftError::NotFound => Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL),
        DraftError::Problems(_) | DraftError::Internal => Refusal::internal(),
    }
}
