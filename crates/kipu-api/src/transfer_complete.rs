// SPDX-License-Identifier: Apache-2.0
//! Completing an upload: check that every part arrived, stream the parts once through the blob
//! store (which verifies BLAKE3) while computing SHA-256, record the blob and close the session.

use std::sync::{Arc, Mutex};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use futures::StreamExt;
use kipu_core::wire::{CompleteRequest, CompleteResponse, PART_SIZE};
use kipu_core::Digest;
use kipu_meta::{BlobRecord, Repo, Upload, UploadState};
use kipu_storage::{ByteStream, StorageError};
use sha2::{Digest as _, Sha256};

use crate::api_json::ApiJson;
use crate::auth::Auth;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, Refusal};
use crate::staging;
use crate::state::AppState;
use crate::transfer::caller_session;

/// `POST /api/v1/uploads/{id}/complete`.
pub(crate) async fn complete(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(id): Path<String>,
    ApiJson(request): ApiJson<CompleteRequest>,
) -> Response {
    let upload = match caller_session(&state, &auth, &id).await {
        Ok(upload) => upload,
        Err(response) => return response,
    };
    match finish(&state, &upload, &request).await {
        Ok(done) => (StatusCode::CREATED, Json(done)).into_response(),
        Err(response) => response,
    }
}

/// Shown when a move to another backend ended the upload.
const MOVED_DETAIL: &str = "The model moved to another storage backend. Upload the file again.";

async fn finish(
    state: &AppState,
    upload: &Upload,
    request: &CompleteRequest,
) -> Result<CompleteResponse, Response> {
    let spec = &upload.spec;
    if request.blake3 != spec.blake3 || request.sha256 != spec.sha256 {
        return Err(api_problem(
            state,
            ProblemKind::InvalidRequest,
            "The digests differ from the ones declared at preupload.",
        ));
    }
    let done = CompleteResponse {
        blake3: spec.blake3,
        size: spec.size,
    };
    if upload.state == UploadState::Completed {
        return Ok(done);
    }
    let dir = staging::session_dir(&state.data_dir, spec.id);
    ensure_all_parts(state, upload, &dir).await?;
    let repo = repo_of(state, upload).await?;
    store_blob(state, &repo, upload, &dir).await?;
    if close_session(state, upload, &dir).await? {
        Ok(done)
    } else {
        Err(api_problem(
            state,
            ProblemKind::UploadIncomplete,
            MOVED_DETAIL,
        ))
    }
}

/// The repository that the upload belongs to. Its backend decides where the bytes go.
async fn repo_of(state: &AppState, upload: &Upload) -> Result<Repo, Response> {
    let found = state
        .meta
        .get_repo_by_id(upload.spec.repo_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "repository lookup failed");
            Refusal::internal().into_api(state)
        })?;
    found.ok_or_else(|| Refusal::internal().into_api(state))
}

async fn ensure_all_parts(
    state: &AppState,
    upload: &Upload,
    dir: &std::path::Path,
) -> Result<(), Response> {
    let spec = &upload.spec;
    let have = staging::received_parts(dir, spec.size, PART_SIZE).await;
    if have.len() == staging::part_count(spec.size, PART_SIZE) as usize {
        return Ok(());
    }
    Err(api_problem(
        state,
        ProblemKind::UploadIncomplete,
        format!(
            "{} of {} parts are stored.",
            have.len(),
            staging::part_count(spec.size, PART_SIZE)
        ),
    ))
}

/// Put the staged parts in the blob store and record the blob. A blob that is already stored is
/// not written again.
async fn store_blob(
    state: &AppState,
    repo: &Repo,
    upload: &Upload,
    dir: &std::path::Path,
) -> Result<(), Response> {
    let spec = &upload.spec;
    let store = state
        .blobs_of(repo)
        .map_err(|refusal| refusal.into_api(state))?;
    let _lock = state
        .blob_locks
        .lock(&repo.storage_backend, spec.blake3)
        .await;
    if stored_on_backend(state, repo, spec.blake3).await? {
        return Ok(());
    }
    let hasher = Arc::new(Mutex::new(Sha256::new()));
    let stream = tee_sha256(
        staging::assembled(dir, staging::part_count(spec.size, PART_SIZE)),
        Arc::clone(&hasher),
    );
    let outcome = store.put(&spec.blake3, stream).await;
    if let Err(err) = outcome {
        return Err(put_failure(state, upload, dir, &err).await);
    }
    check_sha256(state, repo, upload, dir, &hasher).await?;
    record_blob(state, repo, upload).await
}

/// Whether the repository's backend already holds the blob. Another backend's copy does not count.
async fn stored_on_backend(
    state: &AppState,
    repo: &Repo,
    blake3: Digest,
) -> Result<bool, Response> {
    let found = state
        .meta
        .blob_on(blake3, &repo.storage_backend)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "blob location lookup failed");
            Refusal::internal().into_api(state)
        })?;
    Ok(found.is_some())
}

/// Pass `stream` through while feeding every chunk to `hasher`.
fn tee_sha256(stream: ByteStream, hasher: Arc<Mutex<Sha256>>) -> ByteStream {
    Box::pin(stream.inspect(move |chunk| {
        if let (Ok(bytes), Ok(mut guard)) = (chunk, hasher.lock()) {
            guard.update(bytes);
        }
    }))
}

async fn put_failure(
    state: &AppState,
    upload: &Upload,
    dir: &std::path::Path,
    err: &StorageError,
) -> Response {
    if let StorageError::DigestMismatch { .. } = err {
        abort_session(state, upload, dir).await;
        return api_problem(
            state,
            ProblemKind::DigestMismatch,
            "The uploaded bytes do not match the declared BLAKE3 digest.",
        );
    }
    tracing::error!(error = %err, "writing a blob failed");
    Refusal::internal().into_api(state)
}

/// Compare the SHA-256 computed during the write. On a mismatch the blob, which this session
/// just wrote, is removed again.
async fn check_sha256(
    state: &AppState,
    repo: &Repo,
    upload: &Upload,
    dir: &std::path::Path,
    hasher: &Arc<Mutex<Sha256>>,
) -> Result<(), Response> {
    let computed = hasher
        .lock()
        .map(|guard| guard.clone().finalize())
        .map_err(|_| Refusal::internal().into_api(state))?;
    if computed.as_slice() == upload.spec.sha256.as_bytes() {
        return Ok(());
    }
    remove_unrecorded(state, repo, upload.spec.blake3).await;
    abort_session(state, upload, dir).await;
    Err(api_problem(
        state,
        ProblemKind::DigestMismatch,
        "The uploaded bytes do not match the declared SHA-256 digest.",
    ))
}

/// Delete the bytes that this session just wrote on the repository's backend. The bytes stay
/// when a location row already says that backend holds them, and when the check itself fails.
async fn remove_unrecorded(state: &AppState, repo: &Repo, blake3: Digest) {
    match state.meta.blob_on(blake3, &repo.storage_backend).await {
        Ok(None) => delete_from_backend(state, repo, &blake3).await,
        Ok(Some(_)) => {}
        Err(err) => {
            tracing::error!(error = %err, "blob location lookup failed; keeping the bytes");
        }
    }
}

async fn delete_from_backend(state: &AppState, repo: &Repo, blake3: &Digest) {
    let Ok(store) = state.blobs_of(repo) else {
        return;
    };
    if let Err(err) = store.delete(blake3).await {
        tracing::error!(error = %err, "removing a blob with a bad SHA-256 failed");
    }
}

async fn record_blob(state: &AppState, repo: &Repo, upload: &Upload) -> Result<(), Response> {
    let spec = &upload.spec;
    state
        .meta
        .put_blob_record(BlobRecord {
            blake3: spec.blake3,
            sha256: Some(spec.sha256),
            size: spec.size,
            backend: repo.storage_backend.clone(),
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "recording a blob failed");
            Refusal::internal().into_api(state)
        })
}

/// End the session as completed. False when it was aborted in the meantime, which a move of the
/// model to another backend does; a second request that completed it first is no failure.
async fn close_session(
    state: &AppState,
    upload: &Upload,
    dir: &std::path::Path,
) -> Result<bool, Response> {
    let id = upload.spec.id;
    let failed = |err| {
        tracing::error!(error = %err, "closing an upload session failed");
        Refusal::internal().into_api(state)
    };
    let closed = state
        .meta
        .set_upload_state(id, UploadState::Completed)
        .await
        .map_err(failed)?;
    let completed = closed
        || state
            .meta
            .get_upload(id)
            .await
            .map_err(failed)?
            .is_some_and(|now| now.state == UploadState::Completed);
    staging::remove_session(dir).await;
    Ok(completed)
}

async fn abort_session(state: &AppState, upload: &Upload, dir: &std::path::Path) {
    let id = upload.spec.id;
    if let Err(err) = state.meta.set_upload_state(id, UploadState::Aborted).await {
        tracing::error!(error = %err, "aborting an upload session failed");
    }
    staging::remove_session(dir).await;
}
