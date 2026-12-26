// SPDX-License-Identifier: Apache-2.0
//! Signature routes over JSON: the keys a pusher may sign with, and the signatures of a revision.
//! A revision made in the browser has no signature until one of its authors signs it here.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::wire_keys::{AddSignaturesRequest, KeyList, SignatureList};
use kipu_meta::{KeyOwner, MetaError, Repo};
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::Auth;
use crate::history::{resolve_revision, HistoryError};
use crate::models::api_principal;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, authorize, record_audit, store_failed};
use crate::signatures::{self, key_info};
use crate::state::AppState;

const NO_REVISION_DETAIL: &str = "No such revision.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/models/{ns}/{name}/keys", get(usable_keys))
        .route(
            "/api/v1/models/{ns}/{name}/revisions/{revision}/signatures",
            get(list_signatures).post(add_signatures),
        )
}

/// `GET /api/v1/models/{ns}/{name}/keys`: the caller's keys and the keys of the owning
/// organization that are in use, for a client to find its key id by fingerprint.
async fn usable_keys(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match keys_for_push(&state, &auth, (&namespace, &name)).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(response) => response,
    }
}

async fn keys_for_push(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
) -> Result<KeyList, Response> {
    let repo = authorize(state, auth, namespace, name, Action::Push)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    let mut owners = vec![KeyOwner::Account(principal.account.id)];
    if let Some(org) = owning_org_or_fail(state, &repo).await? {
        owners.push(KeyOwner::Org(org));
    }
    let mut keys = Vec::new();
    for owner in owners {
        let found = state
            .meta
            .list_signing_keys(owner)
            .await
            .map_err(|err| store_failed(state, "listing signing keys", &err))?;
        keys.extend(
            found
                .iter()
                .filter(|key| key.revoked_at.is_none())
                .map(key_info),
        );
    }
    Ok(KeyList { keys })
}

/// The id of the organization that owns `repo`, when its namespace is an organization.
async fn owning_org_or_fail(
    state: &AppState,
    repo: &Repo,
) -> Result<Option<kipu_core::EntityId>, Response> {
    let org = signatures::owning_org(state, repo)
        .await
        .map_err(|err| store_failed(state, "reading an organization", &err))?;
    Ok(org.map(|org| org.id))
}

/// `GET /api/v1/models/{ns}/{name}/revisions/{revision}/signatures`.
async fn list_signatures(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, revision)): Path<(String, String, String)>,
) -> Response {
    let repo = match authorize(&state, &auth, &namespace, &name, Action::ViewHistory).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(&state),
    };
    match signature_list(&state, &repo, &revision).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(response) => response,
    }
}

/// `POST /api/v1/models/{ns}/{name}/revisions/{revision}/signatures`: sign a stored revision.
/// The same checks as a commit apply.
async fn add_signatures(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, revision)): Path<(String, String, String)>,
    ApiJson(body): ApiJson<AddSignaturesRequest>,
) -> Response {
    match sign_stored(&state, &auth, (&namespace, &name), &revision, &body).await {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(response) => response,
    }
}

async fn sign_stored(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
    spec: &str,
    body: &AddSignaturesRequest,
) -> Result<SignatureList, Response> {
    let repo = authorize(state, auth, namespace, name, Action::Push)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    let (digest, author) = stored_revision(state, &repo, spec).await?;
    let checked = signatures::check_new(state, &repo, author, digest, &body.signatures)
        .await
        .map_err(|reject| reject.into_api(state))?;
    if checked.signatures.is_empty() {
        return signature_list(state, &repo, spec).await;
    }
    let stored = state
        .meta
        .add_signatures(repo.id, digest, &checked.signatures)
        .await;
    match stored {
        Ok(()) => {}
        Err(MetaError::NotFound) => {
            return Err(api_problem(
                state,
                ProblemKind::NotFound,
                NO_REVISION_DETAIL,
            ))
        }
        Err(err) => return Err(store_failed(state, "adding signatures", &err)),
    }
    let detail = json!({"revision": digest.to_string(), "fingerprints": checked.fingerprints});
    record_audit(state, &principal, "revision.sign", &repo, detail).await;
    signature_list(state, &repo, spec).await
}

/// The revision that `spec` names in `repo`, with its author.
async fn stored_revision(
    state: &AppState,
    repo: &Repo,
    spec: &str,
) -> Result<(kipu_core::Digest, kipu_core::EntityId), Response> {
    let digest = resolve_revision(&*state.meta, repo, spec)
        .await
        .map_err(|err| match err {
            HistoryError::NotFound => api_problem(state, ProblemKind::NotFound, NO_REVISION_DETAIL),
            HistoryError::Internal => api_problem(
                state,
                ProblemKind::Internal,
                "The request could not be completed. Try again later.",
            ),
        })?;
    let record = state
        .meta
        .get_revision(repo.id, digest)
        .await
        .map_err(|err| store_failed(state, "reading a revision", &err))?
        .ok_or_else(|| api_problem(state, ProblemKind::NotFound, NO_REVISION_DETAIL))?;
    Ok((digest, record.author))
}

/// The signatures of the revision that `spec` names, each with its state.
async fn signature_list(
    state: &AppState,
    repo: &Repo,
    spec: &str,
) -> Result<SignatureList, Response> {
    let (digest, author) = stored_revision(state, repo, spec).await?;
    let mut found = signatures::read(state, repo, &[(digest, author)])
        .await
        .map_err(|err| store_failed(state, "reading signatures", &err))?;
    Ok(SignatureList {
        revision: digest,
        signatures: found.remove(&digest).unwrap_or_default(),
    })
}
