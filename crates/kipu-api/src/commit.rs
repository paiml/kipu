// SPDX-License-Identifier: Apache-2.0
//! `POST /api/v1/models/{ns}/{name}/commit`: publish a revision and move a branch to it.
//!
//! The client builds the manifest, so that it can be signed. The server recomputes the canonical
//! bytes and the revision id from the manifest object, so the stored bytes are always canonical.
//! A retry of a commit that already succeeded finds the branch at the same revision and gets the
//! same answer, which is what the idempotency key is for.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::manifest::{Manifest, Mode, Signature};
use kipu_core::wire::{CommitBody, CommitResult};
use kipu_core::{names, Digest};
use kipu_meta::{CommitRequest, EntryRow, MetaError, NewSignature, Repo};
use serde_json::Value;

use crate::api_json::ApiJson;
use crate::auth::{Auth, Principal};
use crate::models::api_principal;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, authorize, Refusal};
use crate::settings::audit;
use crate::signatures;
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/api/v1/models/{ns}/{name}/commit", post(commit))
}

/// A refusal with a message built at run time.
#[derive(Debug)]
pub(crate) struct Reject {
    pub(crate) kind: ProblemKind,
    pub(crate) detail: String,
}

impl Reject {
    pub(crate) fn new(kind: ProblemKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    pub(crate) fn into_api(self, state: &AppState) -> Response {
        api_problem(state, self.kind, self.detail)
    }
}

/// A commit that passed every check that needs no store.
struct Prepared {
    manifest: Manifest,
    bytes: Vec<u8>,
    revision: Digest,
    ref_name: String,
    expected_head: Option<Digest>,
    given: Vec<Signature>,
}

async fn commit(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    ApiJson(body): ApiJson<CommitBody>,
) -> Response {
    let repo = match authorize(&state, &auth, &namespace, &name, Action::Push).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(&state),
    };
    let principal = match api_principal(&state, &auth) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    match commit_as(&state, &repo, &principal, body).await {
        Ok(result) => (StatusCode::CREATED, Json(result)).into_response(),
        Err(reject) => reject.into_api(&state),
    }
}

/// Commit `body` to `repo` in the name of `principal`, who must already be allowed to push.
pub(crate) async fn commit_as(
    state: &AppState,
    repo: &Repo,
    principal: &Principal,
    body: CommitBody,
) -> Result<CommitResult, Reject> {
    refuse_changes_with_signatures(&body)?;
    let body = crate::commit_changes::resolve(state, repo, principal, body).await?;
    let prepared = prepare(principal, body)?;
    let checked = signatures::check_new(
        state,
        repo,
        principal.account.id,
        prepared.revision,
        &prepared.given,
    )
    .await?;
    let verified = checked.verified()
        || signatures::is_verified(state, repo, prepared.revision, principal.account.id)
            .await
            .map_err(|err| signatures::store_reject(&err))?;
    signatures::require_for_ref(state, repo, &prepared.ref_name, verified).await?;
    publish(state, repo, principal, &prepared, checked.signatures).await
}

/// A `changes` commit has no revision id before the server builds it, so the client cannot sign it.
fn refuse_changes_with_signatures(body: &CommitBody) -> Result<(), Reject> {
    if body.changes.is_empty() || body.signatures.is_empty() {
        return Ok(());
    }
    Err(Reject::new(
        ProblemKind::InvalidRequest,
        "A commit made from changes cannot carry signatures.",
    ))
}

/// Check the body against the caller and the rules of a manifest.
fn prepare(principal: &Principal, body: CommitBody) -> Result<Prepared, Reject> {
    check_ref_name(&body.ref_name)?;
    check_entries_sorted(&body.manifest)?;
    let manifest = Manifest::from_value(body.manifest)
        .map_err(|err| Reject::new(ProblemKind::ManifestNotCanonical, err.to_string()))?;
    check_manifest(principal, &manifest, body.expected_head)?;
    let bytes = manifest
        .to_canonical_bytes()
        .map_err(|err| Reject::new(ProblemKind::ManifestNotCanonical, err.to_string()))?;
    Ok(Prepared {
        revision: Digest::blake3_of(&bytes),
        manifest,
        bytes,
        ref_name: body.ref_name,
        expected_head: body.expected_head,
        given: body.signatures,
    })
}

/// Only branches are moved by a commit.
fn check_ref_name(name: &str) -> Result<(), Reject> {
    names::validate_ref_name(name)
        .map_err(|err| Reject::new(ProblemKind::InvalidRequest, err.to_string()))?;
    if name.starts_with("refs/heads/") {
        return Ok(());
    }
    Err(Reject::new(
        ProblemKind::InvalidRequest,
        "A commit can only move a branch.",
    ))
}

/// The canonical form lists entries by path in ascending byte order. The server computes the
/// canonical bytes itself, so this only catches a client that builds manifests wrongly.
fn check_entries_sorted(manifest: &Value) -> Result<(), Reject> {
    let paths: Vec<&str> = manifest
        .get("entries")
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|e| e.get("path").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    if paths.windows(2).all(|pair| pair[0] < pair[1]) {
        return Ok(());
    }
    Err(Reject::new(
        ProblemKind::ManifestNotCanonical,
        "Entries must be sorted by path, bytewise, without duplicates.",
    ))
}

/// Authorship and parentage: the author is the caller, and the first parent is the head the
/// caller expects, so a commit can only extend the history it saw.
fn check_manifest(
    principal: &Principal,
    manifest: &Manifest,
    expected_head: Option<Digest>,
) -> Result<(), Reject> {
    if manifest.author != principal.account.id {
        return Err(Reject::new(
            ProblemKind::Forbidden,
            "The manifest author must be the caller.",
        ));
    }
    if manifest.parents.len() > 1 {
        return Err(Reject::new(
            ProblemKind::ManifestNotCanonical,
            "Merge commits are not supported yet.",
        ));
    }
    if manifest.parents.first().copied() != expected_head {
        return Err(Reject::new(
            ProblemKind::ManifestNotCanonical,
            "The first parent must equal expected_head.",
        ));
    }
    Ok(())
}

/// Write the revision and move the branch.
async fn publish(
    state: &AppState,
    repo: &Repo,
    principal: &Principal,
    prepared: &Prepared,
    signatures: Vec<NewSignature>,
) -> Result<CommitResult, Reject> {
    let request = CommitRequest {
        repo_id: repo.id,
        ref_name: prepared.ref_name.clone(),
        expected_head: prepared.expected_head,
        revision_id: prepared.revision,
        manifest_bytes: prepared.bytes.clone(),
        author: principal.account.id,
        created_at: prepared.manifest.created_at.clone(),
        entries: entry_rows(&prepared.manifest),
        signatures,
    };
    match state.meta.commit_revision(request).await {
        Ok(previous) => {
            audit_push(state, repo, principal, prepared).await;
            crate::model_index::after_commit(state, repo, &prepared.ref_name).await;
            Ok(result_of(prepared, previous))
        }
        Err(MetaError::RefMoved { current }) => moved(prepared, current),
        Err(MetaError::Invalid(detail)) => {
            Err(Reject::new(ProblemKind::ManifestNotCanonical, detail))
        }
        Err(MetaError::NotFound) => Err(Reject::new(ProblemKind::NotFound, "No such model.")),
        Err(err) => {
            tracing::error!(error = %err, "committing a revision failed");
            let refusal = Refusal::internal();
            Err(Reject::new(refusal.kind, refusal.detail))
        }
    }
}

fn entry_rows(manifest: &Manifest) -> Vec<EntryRow> {
    manifest
        .entries
        .iter()
        .map(|entry| EntryRow {
            path: entry.path.clone(),
            blake3: entry.blake3,
            size: entry.size,
            mode: match entry.mode {
                Mode::File => "file",
                Mode::Exec => "exec",
            }
            .to_owned(),
        })
        .collect()
}

async fn audit_push(state: &AppState, repo: &Repo, principal: &Principal, prepared: &Prepared) {
    let detail = format!(
        "{{\"ref\":\"{}\",\"revision\":\"{}\"}}",
        prepared.ref_name, prepared.revision
    );
    let target = format!("{}/{}", repo.namespace, repo.name);
    if let Err(err) = audit(
        state,
        &principal.account.id.to_string(),
        "model.push",
        target,
        detail,
    )
    .await
    {
        tracing::error!(error = %err, "writing the model.push audit event failed");
    }
}

fn result_of(prepared: &Prepared, previous: Option<Digest>) -> CommitResult {
    CommitResult {
        revision: prepared.revision,
        ref_name: prepared.ref_name.clone(),
        previous,
    }
}

/// The branch is not where the client expected. When it already points at this very revision the
/// commit is a retry of one that succeeded, and it gets the same answer again.
fn moved(prepared: &Prepared, current: Option<Digest>) -> Result<CommitResult, Reject> {
    if current == Some(prepared.revision) {
        return Ok(result_of(
            prepared,
            prepared.manifest.parents.first().copied(),
        ));
    }
    let shown = current.map_or_else(|| "missing".to_owned(), |head| head.to_string());
    let expected = prepared
        .expected_head
        .map_or_else(|| "missing".to_owned(), |head| head.to_string());
    Err(Reject::new(
        ProblemKind::RefMoved,
        format!("{} is at {shown}, expected {expected}", prepared.ref_name),
    ))
}
