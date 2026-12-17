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
use kipu_meta::{BlobRecord, Upload, UploadState};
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
    store_blob(state, upload, &dir).await?;
    close_session(state, upload, &dir).await;
    Ok(done)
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
    upload: &Upload,
    dir: &std::path::Path,
) -> Result<(), Response> {
    let spec = &upload.spec;
    let existing = state.meta.get_blob(spec.blake3).await.map_err(|err| {
        tracing::error!(error = %err, "blob lookup failed");
        Refusal::internal().into_api(state)
    })?;
    if existing.is_some() {
        return Ok(());
    }
    let hasher = Arc::new(Mutex::new(Sha256::new()));
    let stream = tee_sha256(
        staging::assembled(dir, staging::part_count(spec.size, PART_SIZE)),
        Arc::clone(&hasher),
    );
    let outcome = state.blobs.put(&spec.blake3, stream).await;
    if let Err(err) = outcome {
        return Err(put_failure(state, upload, dir, &err).await);
    }
    check_sha256(state, upload, dir, &hasher).await?;
    record_blob(state, upload).await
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
    if let Err(err) = state.blobs.delete(&upload.spec.blake3).await {
        tracing::error!(error = %err, "removing a blob with a bad SHA-256 failed");
    }
    abort_session(state, upload, dir).await;
    Err(api_problem(
        state,
        ProblemKind::DigestMismatch,
        "The uploaded bytes do not match the declared SHA-256 digest.",
    ))
}

async fn record_blob(state: &AppState, upload: &Upload) -> Result<(), Response> {
    let spec = &upload.spec;
    state
        .meta
        .put_blob_record(BlobRecord {
            blake3: spec.blake3,
            sha256: Some(spec.sha256),
            size: spec.size,
            backend: spec.backend.clone(),
        })
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "recording a blob failed");
            Refusal::internal().into_api(state)
        })
}

async fn close_session(state: &AppState, upload: &Upload, dir: &std::path::Path) {
    let id = upload.spec.id;
    if let Err(err) = state
        .meta
        .set_upload_state(id, UploadState::Completed)
        .await
    {
        tracing::error!(error = %err, "closing an upload session failed");
    }
    staging::remove_session(dir).await;
}

async fn abort_session(state: &AppState, upload: &Upload, dir: &std::path::Path) {
    let id = upload.spec.id;
    if let Err(err) = state.meta.set_upload_state(id, UploadState::Aborted).await {
        tracing::error!(error = %err, "aborting an upload session failed");
    }
    staging::remove_session(dir).await;
}
