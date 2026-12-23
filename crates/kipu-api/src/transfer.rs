// SPDX-License-Identifier: Apache-2.0
//! Upload negotiation and transfer: preupload, parts and complete.
//!
//! Each blob the server lacks gets its own upload session, so a part URL names the blob it
//! belongs to. Parts are staged on local disk (`staging`), and `complete` streams them once
//! through the blob store, which verifies BLAKE3, while the same pass computes SHA-256. The part
//! handler reads the raw body and stops at the exact length of the part, so no framework body
//! limit applies to it.

use std::collections::HashMap;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::wire::{
    FileDecl, MissingBlob, PreuploadRequest, PreuploadResponse, TransferMode, PART_SIZE,
};
use kipu_core::{path::validate_path, timestamp, Digest, EntityId, IdKind};
use kipu_meta::{NewUpload, Repo, Upload, UploadState};

use crate::api_json::ApiJson;
use crate::auth::{Auth, Principal};
use crate::models::api_principal;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, authorize, check_repo, Refusal};
use crate::session::plus_seconds;
use crate::staging::{self, PartError};
use crate::state::AppState;

/// How long an upload session stays resumable.
const SESSION_SECONDS: i64 = 24 * 60 * 60;
/// Most files in one preupload request.
const MAX_FILES: usize = 200_000;
pub(crate) const PURGED_UPLOAD_DETAIL: &str =
    "These bytes were removed and cannot be uploaded again.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/models/{ns}/{name}/preupload", post(preupload))
        .route("/api/v1/uploads/{id}", get(upload_status))
        .route("/api/v1/uploads/{id}/parts/{n}", put(put_part))
        .route(
            "/api/v1/uploads/{id}/complete",
            post(crate::transfer_complete::complete),
        )
}

/// A blob to upload, deduplicated by digest across the declared files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Blob {
    blake3: Digest,
    sha256: Digest,
    size: u64,
}

/// Check the declared files and return their distinct blobs in first-seen order.
fn distinct_blobs(files: &[FileDecl]) -> Result<Vec<Blob>, String> {
    if files.len() > MAX_FILES {
        return Err(format!("At most {MAX_FILES} files per request."));
    }
    check_paths(files)?;
    let mut by_digest: HashMap<Digest, Blob> = HashMap::new();
    let mut order = Vec::new();
    for file in files {
        let blob = Blob {
            blake3: file.blake3,
            sha256: file.sha256,
            size: file.size,
        };
        match by_digest.get(&file.blake3) {
            Some(seen) if seen != &blob => {
                return Err(format!("{} repeats a digest with other values.", file.path));
            }
            Some(_) => {}
            None => {
                by_digest.insert(file.blake3, blob);
                order.push(blob);
            }
        }
    }
    Ok(order)
}

/// Every path must be valid and appear once.
fn check_paths(files: &[FileDecl]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::with_capacity(files.len());
    for file in files {
        validate_path(&file.path).map_err(|err| format!("{}: {err}", file.path))?;
        if !seen.insert(file.path.as_str()) {
            return Err(format!("{} is listed twice.", file.path));
        }
    }
    Ok(())
}

/// `POST /api/v1/models/{ns}/{name}/preupload`.
async fn preupload(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    ApiJson(request): ApiJson<PreuploadRequest>,
) -> Response {
    let outcome = negotiate(&state, &auth, &namespace, &name, &request).await;
    match outcome {
        Ok(response) => Json(response).into_response(),
        Err(response) => response,
    }
}

async fn negotiate(
    state: &AppState,
    auth: &Auth,
    namespace: &str,
    name: &str,
    request: &PreuploadRequest,
) -> Result<PreuploadResponse, Response> {
    let repo = authorize(state, auth, namespace, name, Action::Push)
        .await
        .map_err(|r| r.into_api(state))?;
    let principal = api_principal(state, auth)?;
    let blobs = distinct_blobs(&request.files)
        .map_err(|detail| api_problem(state, ProblemKind::InvalidRequest, detail))?;
    refuse_purged(state, &blobs).await?;
    let now = timestamp::now_rfc3339();
    let expires_at = plus_seconds(&now, SESSION_SECONDS).unwrap_or_else(|| now.clone());
    let mut response = PreuploadResponse {
        expires_at: expires_at.clone(),
        present: Vec::new(),
        missing: Vec::new(),
    };
    for blob in blobs {
        if known_blob(state, &repo, &blob).await? {
            response.present.push(blob.blake3);
        } else {
            let upload = open_session(state, &repo, &principal, &blob, &now, &expires_at)
                .await
                .map_err(|r| r.into_api(state))?;
            response.missing.push(missing_view(state, &upload).await);
        }
    }
    Ok(response)
}

/// Refuse the whole request when a declared blob was purged and may not be uploaded again.
async fn refuse_purged(state: &AppState, blobs: &[Blob]) -> Result<(), Response> {
    for blob in blobs {
        let refused = purge_refuses(state, blob.blake3).await.map_err(|err| {
            tracing::error!(error = %err, "tombstone lookup failed");
            Refusal::internal().into_api(state)
        })?;
        if refused {
            return Err(api_problem(
                state,
                ProblemKind::Purged,
                PURGED_UPLOAD_DETAIL,
            ));
        }
    }
    Ok(())
}

/// Whether the blob was purged and its tombstone refuses a new upload of the same bytes.
pub(crate) async fn purge_refuses(
    state: &AppState,
    blake3: Digest,
) -> Result<bool, kipu_meta::MetaError> {
    let stone = state.meta.tombstone(blake3).await?;
    Ok(stone.is_some_and(|stone| stone.refuse_reupload))
}

/// Whether the blob is already stored on the repository's backend with the declared size. A copy
/// on another backend does not count: the bytes must be uploaded for this repository.
async fn known_blob(state: &AppState, repo: &Repo, blob: &Blob) -> Result<bool, Response> {
    let record = state.meta.get_blob(blob.blake3).await.map_err(|err| {
        tracing::error!(error = %err, "blob lookup failed");
        Refusal::internal().into_api(state)
    })?;
    if record.is_some_and(|found| found.size != blob.size) {
        return Err(api_problem(
            state,
            ProblemKind::InvalidRequest,
            format!("Blob {} is stored with a different size.", blob.blake3),
        ));
    }
    let here = state
        .meta
        .blob_on(blob.blake3, &repo.storage_backend)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "blob location lookup failed");
            Refusal::internal().into_api(state)
        })?;
    Ok(here.is_some())
}

/// The open session for this blob, or a new one.
async fn open_session(
    state: &AppState,
    repo: &Repo,
    principal: &Principal,
    blob: &Blob,
    now: &str,
    expires_at: &str,
) -> Result<Upload, Refusal> {
    let account = principal.account.id;
    let found = state
        .meta
        .find_open_upload(repo.id, account, blob.blake3, now)
        .await
        .map_err(internal("upload lookup"))?;
    if let Some(upload) = found {
        return Ok(upload);
    }
    let spec = NewUpload {
        id: EntityId::generate(IdKind::Upload),
        repo_id: repo.id,
        account_id: account,
        blake3: blob.blake3,
        sha256: blob.sha256,
        size: blob.size,
        backend: repo.storage_backend.clone(),
        expires_at: expires_at.to_owned(),
    };
    state
        .meta
        .create_upload(spec.clone())
        .await
        .map_err(internal("upload creation"))?;
    Ok(Upload {
        spec,
        state: UploadState::Open,
    })
}

fn internal(what: &'static str) -> impl Fn(kipu_meta::MetaError) -> Refusal {
    move |err| {
        tracing::error!(error = %err, "{what} failed");
        Refusal::internal()
    }
}

async fn missing_view(state: &AppState, upload: &Upload) -> MissingBlob {
    let spec = &upload.spec;
    let dir = staging::session_dir(&state.data_dir, spec.id);
    let parts = staging::part_count(spec.size, PART_SIZE);
    MissingBlob {
        upload_id: spec.id.to_string(),
        blake3: spec.blake3,
        size: spec.size,
        mode: if parts == 1 {
            TransferMode::Single
        } else {
            TransferMode::Multipart
        },
        part_size: PART_SIZE,
        parts,
        received: staging::received_parts(&dir, spec.size, PART_SIZE).await,
        part_url: format!("/api/v1/uploads/{}/parts/{{n}}", spec.id),
        complete_url: format!("/api/v1/uploads/{}/complete", spec.id),
        presigned: false,
    }
}

/// The open session `id` for the caller, or the refusal. A session of another account, an
/// expired one and an unknown id all read as not found.
pub(crate) async fn caller_session(
    state: &AppState,
    auth: &Auth,
    id: &str,
) -> Result<Upload, Response> {
    let principal = api_principal(state, auth)?;
    let not_found = || {
        api_problem(
            state,
            ProblemKind::NotFound,
            "No such upload, or it has expired.",
        )
    };
    let id = EntityId::parse_as(IdKind::Upload, id).map_err(|_| not_found())?;
    let upload = state
        .meta
        .get_upload(id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "upload lookup failed");
            Refusal::internal().into_api(state)
        })?
        .filter(|u| u.spec.account_id == principal.account.id)
        .filter(|u| u.spec.expires_at.as_str() > timestamp::now_rfc3339().as_str())
        .ok_or_else(not_found)?;
    let repo = upload_repo(state, &upload).await?;
    check_repo(auth, &repo, Action::Push).map_err(|r| r.into_api(state))?;
    Ok(upload)
}

/// The active repository an upload belongs to.
async fn upload_repo(state: &AppState, upload: &Upload) -> Result<Repo, Response> {
    let repo = state
        .meta
        .get_repo_by_id(upload.spec.repo_id)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "repository lookup failed");
            Refusal::internal().into_api(state)
        })?;
    repo.filter(|r| r.state == kipu_meta::RepoState::Active)
        .ok_or_else(|| api_problem(state, ProblemKind::NotFound, "No such upload."))
}

/// `GET /api/v1/uploads/{id}`: the parts received so far.
async fn upload_status(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(id): Path<String>,
) -> Response {
    match caller_session(&state, &auth, &id).await {
        Ok(upload) => Json(missing_view(&state, &upload).await).into_response(),
        Err(response) => response,
    }
}

/// `PUT /api/v1/uploads/{id}/parts/{n}`.
async fn put_part(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((id, number)): Path<(String, u32)>,
    body: Body,
) -> Response {
    let upload = match caller_session(&state, &auth, &id).await {
        Ok(upload) => upload,
        Err(response) => return response,
    };
    let spec = &upload.spec;
    let parts = staging::part_count(spec.size, PART_SIZE);
    if upload.state != UploadState::Open || number == 0 || number > parts {
        return api_problem(&state, ProblemKind::InvalidRequest, "No such part.");
    }
    let want = staging::expected_part_len(spec.size, PART_SIZE, number);
    let dir = staging::session_dir(&state.data_dir, spec.id);
    match staging::write_part(&dir, number, want, body).await {
        Ok(hex) => part_stored(&hex),
        Err(PartError::WrongLength { expected }) => api_problem(
            &state,
            ProblemKind::InvalidRequest,
            format!("Part {number} must be exactly {expected} bytes."),
        ),
        Err(PartError::Io(err)) => {
            tracing::error!(error = %err, "storing a part failed");
            Refusal::internal().into_api(&state)
        }
    }
}

fn part_stored(blake3_hex: &str) -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(value) = HeaderValue::from_str(&format!("\"{blake3_hex}\"")) {
        response.headers_mut().insert(header::ETAG, value);
    }
    response
}
