// SPDX-License-Identifier: Apache-2.0
//! Purging the bytes of one file for good: `POST /api/v1/models/{ns}/{name}/purge`.
//! Without `confirm` it only reports what would be affected. With it, the bytes are
//! deleted from the blob store, the blob is tombstoned, and the action is audited.

use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::timestamp;
use kipu_core::wire::{PurgeRequest, PurgeResponse};
use kipu_core::{Algorithm, Digest};
use kipu_meta::Repo;
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::{Auth, Principal};
use crate::blob_locks::BlobLock;
use crate::history::{self, HistoryError};
use crate::models::api_principal;
use crate::problem::ProblemKind;
use crate::repo_auth::{
    api_problem, authorize, owns_namespace, record_audit, store_failed, Refusal,
};
use crate::state::AppState;

/// Longest reason, in characters, after trimming.
const MAX_REASON: usize = 500;
/// How many revisions of each reference are searched for the size of a blob that is gone.
const SIZE_SEARCH_DEPTH: usize = 100;
const REASON_DETAIL: &str = "Give a reason of 1 to 500 characters.";
const SELECTOR_DETAIL: &str = "Give exactly one of path or blake3.";
const BLAKE3_DETAIL: &str = "blake3 must be 64 lowercase hex digits.";
const NO_REVISION_DETAIL: &str = "No such branch, tag or revision.";
const NO_FILE_DETAIL: &str = "No such file in that revision.";
const NO_BLOB_DETAIL: &str = "No such file content in this model.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/api/v1/models/{ns}/{name}/purge", post(purge))
}

/// How a request names the bytes to remove.
#[derive(Debug, PartialEq, Eq)]
enum Selector {
    /// A file path, in a revision when given and else on the default branch.
    Path {
        path: String,
        revision: Option<String>,
    },
    /// The BLAKE3 of the blob.
    Blake3(Digest),
}

/// The bytes a purge would remove.
#[derive(Debug, Clone, Copy)]
struct Target {
    digest: Digest,
    size: u64,
}

/// The one selector a request carries, or what is wrong with it.
fn selector_of(request: &PurgeRequest) -> Result<Selector, &'static str> {
    match (&request.path, &request.blake3) {
        (Some(path), None) => Ok(Selector::Path {
            path: path.clone(),
            revision: request.revision.clone(),
        }),
        (None, Some(hex)) => Digest::from_hex(Algorithm::Blake3, hex)
            .map(Selector::Blake3)
            .map_err(|_| BLAKE3_DETAIL),
        _ => Err(SELECTOR_DETAIL),
    }
}

/// The trimmed reason, which must be 1 to 500 characters.
fn reason_of(request: &PurgeRequest) -> Result<String, &'static str> {
    let reason = request.reason.trim();
    if (1..=MAX_REASON).contains(&reason.chars().count()) {
        Ok(reason.to_owned())
    } else {
        Err(REASON_DETAIL)
    }
}

/// `POST /api/v1/models/{ns}/{name}/purge`.
async fn purge(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    ApiJson(request): ApiJson<PurgeRequest>,
) -> Response {
    match run(&state, &auth, (&namespace, &name), &request).await {
        Ok(response) => Json(response).into_response(),
        Err(response) => response,
    }
}

async fn run(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
    request: &PurgeRequest,
) -> Result<PurgeResponse, Response> {
    let repo = authorize(state, auth, namespace, name, Action::Delete)
        .await
        .map_err(|refusal| refusal.into_api(state))?;
    let principal = api_principal(state, auth)?;
    let invalid = |detail| api_problem(state, ProblemKind::InvalidRequest, detail);
    let reason = reason_of(request).map_err(invalid)?;
    let selector = selector_of(request).map_err(invalid)?;
    let target = locate(state, &repo, selector).await?;
    let mut response = describe(state, &principal, target).await?;
    if request.confirm {
        remove(state, &principal, &repo, target, &reason).await?;
        response.purged = true;
    }
    Ok(response)
}

/// Find the digest and size of the bytes a selector names, in this repository.
async fn locate(state: &AppState, repo: &Repo, selector: Selector) -> Result<Target, Response> {
    match selector {
        Selector::Path { path, revision } => locate_path(state, repo, &path, revision).await,
        Selector::Blake3(digest) => locate_blob(state, repo, digest).await,
    }
}

async fn locate_path(
    state: &AppState,
    repo: &Repo,
    path: &str,
    revision: Option<String>,
) -> Result<Target, Response> {
    let meta = state.meta.as_ref();
    let spec = revision.unwrap_or_else(|| repo.default_branch.clone());
    let id = history::resolve_revision(meta, repo, &spec)
        .await
        .map_err(|err| history_failure(state, &err, NO_REVISION_DETAIL))?;
    let rows = meta
        .list_entries(repo.id, id)
        .await
        .map_err(|err| store_failed(state, "listing entries", &err))?;
    rows.into_iter()
        .find(|row| row.path == path)
        .map(|row| Target {
            digest: row.blake3,
            size: row.size,
        })
        .ok_or_else(|| api_problem(state, ProblemKind::NotFound, NO_FILE_DETAIL))
}

fn history_failure(state: &AppState, err: &HistoryError, not_found: &str) -> Response {
    match err {
        HistoryError::NotFound => api_problem(state, ProblemKind::NotFound, not_found),
        HistoryError::Internal => Refusal::internal().into_api(state),
    }
}

async fn locate_blob(state: &AppState, repo: &Repo, digest: Digest) -> Result<Target, Response> {
    let holders = state
        .meta
        .blob_repos(digest)
        .await
        .map_err(|err| store_failed(state, "listing blob holders", &err))?;
    if !holders
        .iter()
        .any(|(ns, n)| *ns == repo.namespace && *n == repo.name)
    {
        return Err(api_problem(state, ProblemKind::NotFound, NO_BLOB_DETAIL));
    }
    let size = blob_size(state, repo, digest).await;
    Ok(Target { digest, size })
}

/// The size of a blob this repository lists: from its blob row while the bytes exist, else from
/// the newest revisions of its references. Zero when no searched revision lists it.
async fn blob_size(state: &AppState, repo: &Repo, digest: Digest) -> u64 {
    if let Ok(Some(blob)) = state.meta.get_blob(digest).await {
        return blob.size;
    }
    let meta = state.meta.as_ref();
    let Ok(refs) = meta.list_refs(repo.id).await else {
        return 0;
    };
    for reference in refs {
        let walked = history::walk(meta, repo.id, reference.revision, SIZE_SEARCH_DEPTH).await;
        let found = walked.ok().and_then(|chain| {
            chain
                .iter()
                .flat_map(|(_, manifest)| manifest.entries.iter())
                .find(|entry| entry.blake3 == digest)
                .map(|entry| entry.size)
        });
        if let Some(size) = found {
            return size;
        }
    }
    0
}

/// The preview of a purge: the blob, its size and which repositories hold it. The caller sees
/// only the repositories in a namespace they own, unless they administer the instance.
async fn describe(
    state: &AppState,
    principal: &Principal,
    target: Target,
) -> Result<PurgeResponse, Response> {
    let holders = state
        .meta
        .blob_repos(target.digest)
        .await
        .map_err(|err| store_failed(state, "listing blob holders", &err))?;
    let sees =
        |namespace: &str| principal.account.instance_admin || owns_namespace(principal, namespace);
    let (shown, hidden): (Vec<_>, Vec<_>) = holders.into_iter().partition(|(ns, _)| sees(ns));
    Ok(PurgeResponse {
        blake3: target.digest,
        size: target.size,
        repositories: shown.iter().map(|(ns, n)| format!("{ns}/{n}")).collect(),
        hidden_repositories: u32::try_from(hidden.len()).unwrap_or(u32::MAX),
        purged: false,
    })
}

/// Take the lock of the blob on every backend that holds it. The backends are locked by name, so
/// two purges of the same blob cannot wait for each other. A copy to another backend can finish
/// while this waits, so the backends are read again until the locks cover all of them.
async fn lock_everywhere(
    state: &AppState,
    digest: Digest,
) -> Result<Vec<(String, BlobLock)>, Response> {
    let mut backends = holders_of(state, digest).await?;
    loop {
        let mut locked = Vec::with_capacity(backends.len());
        for name in &backends {
            let lock = state.blob_locks.lock(name, digest).await;
            locked.push((name.clone(), lock));
        }
        let now = holders_of(state, digest).await?;
        if now.iter().all(|name| backends.contains(name)) {
            return Ok(locked);
        }
        backends = now;
    }
}

/// The backends that hold the blob, ordered by name.
async fn holders_of(state: &AppState, digest: Digest) -> Result<Vec<String>, Response> {
    let mut backends = state
        .meta
        .blob_backends(digest)
        .await
        .map_err(|err| store_failed(state, "listing blob locations", &err))?;
    backends.sort_unstable();
    Ok(backends)
}

/// Delete the bytes from every locked backend. A backend that the configuration does not
/// name, or a delete that fails, stops the purge before anything is marked.
async fn delete_everywhere(
    state: &AppState,
    digest: Digest,
    locked: &[(String, BlobLock)],
) -> Result<(), Response> {
    for (name, _) in locked {
        let Some(store) = state.blobs.get(name) else {
            tracing::error!(backend = %name, "purge needs a backend that the configuration does not define");
            return Err(Refusal::internal().into_api(state));
        };
        store.delete(&digest).await.map_err(|err| {
            tracing::error!(error = %err, backend = %name, "deleting purged bytes failed");
            Refusal::internal().into_api(state)
        })?;
    }
    Ok(())
}

/// Delete the bytes, tombstone the blob and audit it. A blob that was purged before stays as it
/// is and is not audited again.
async fn remove(
    state: &AppState,
    principal: &Principal,
    repo: &Repo,
    target: Target,
    reason: &str,
) -> Result<(), Response> {
    let locked = lock_everywhere(state, target.digest).await?;
    delete_everywhere(state, target.digest, &locked).await?;
    let refuse = state.config.limits.refuse_purged_reupload;
    let now = timestamp::now_rfc3339();
    let removed = state
        .meta
        .purge_blob(target.digest, reason, &now, refuse)
        .await
        .map_err(|err| store_failed(state, "purging a blob", &err))?;
    if removed {
        let detail = json!({"blake3": target.digest.to_string(), "reason": reason});
        record_audit(state, principal, "blob.purge", repo, detail).await;
    }
    crate::model_index::refresh_for_blob(state, target.digest).await;
    Ok(())
}
