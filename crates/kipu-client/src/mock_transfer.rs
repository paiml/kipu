// SPDX-License-Identifier: Apache-2.0
//! Mock handlers for transfer: preupload, part upload, completion, commit and download.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::header::{ACCEPT_RANGES, CONTENT_RANGE, ETAG, RANGE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use kipu_core::manifest::Manifest;
use kipu_core::wire::{
    CommitBody, CommitResult, CompleteRequest, CompleteResponse, MissingBlob, PreuploadRequest,
    PreuploadResponse, TransferMode,
};
use kipu_core::{Algorithm, Digest};

use crate::mock_routes::resolve_revision;
use crate::mock_server::{lock, problem, MockState, Session, Shared};

pub(crate) async fn preupload(
    State(shared): State<Shared>,
    Path((_namespace, _name)): Path<(String, String)>,
    Json(request): Json<PreuploadRequest>,
) -> Json<PreuploadResponse> {
    let mut state = lock(&shared);
    let mut present = Vec::new();
    let mut missing: Vec<MissingBlob> = Vec::new();
    for declared in request.files {
        if state.blobs.contains_key(&declared.blake3) {
            present.push(declared.blake3);
        } else if !missing.iter().any(|blob| blob.blake3 == declared.blake3) {
            let blob = missing_blob(&mut state, declared.blake3, declared.size);
            missing.push(blob);
        }
    }
    Json(PreuploadResponse {
        expires_at: "2026-12-17T10:11:00Z".to_owned(),
        present,
        missing,
    })
}

/// The upload session of a blob, created on first use and kept, so that parts already stored
/// are reported as received.
fn missing_blob(state: &mut MockState, blake3: Digest, size: u64) -> MissingBlob {
    let part_size = state.part_size();
    let session = state
        .sessions
        .entry(blake3)
        .or_insert_with(|| Session::new(size, part_size));
    let parts = session.parts;
    let received = session.stored.keys().copied().collect();
    let id = upload_id(&blake3);
    MissingBlob {
        upload_id: id.clone(),
        blake3,
        size,
        mode: if parts == 1 {
            TransferMode::Single
        } else {
            TransferMode::Multipart
        },
        part_size,
        parts,
        received,
        part_url: format!("/api/v1/uploads/{id}/parts/{{n}}"),
        complete_url: format!("/api/v1/uploads/{id}/complete"),
        presigned: false,
    }
}

fn upload_id(blake3: &Digest) -> String {
    format!("up_{}", blake3.hex())
}

/// The blob an upload id names.
fn blob_of(id: &str) -> Option<Digest> {
    id.strip_prefix("up_")
        .and_then(|hex| Digest::from_hex(Algorithm::Blake3, hex).ok())
}

/// The answer a configured fault gives to this part, if one applies.
fn injected_refusal(state: &mut MockState, number: u32) -> Option<Response> {
    if state.faults.flaky_puts > 0 {
        state.faults.flaky_puts -= 1;
        return Some(problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage-unavailable",
            "try again",
        ));
    }
    (state.faults.reject_part == Some(number))
        .then(|| problem(StatusCode::BAD_REQUEST, "invalid-request", "part refused"))
}

pub(crate) async fn put_part(
    State(shared): State<Shared>,
    Path((id, number)): Path<(String, u32)>,
    body: Bytes,
) -> Response {
    let mut state = lock(&shared);
    if let Some(refusal) = injected_refusal(&mut state, number) {
        return refusal;
    }
    let etag_fault = state.faults.bad_etag;
    let Some(blake3) = blob_of(&id) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such upload");
    };
    let Some(session) = state.sessions.get_mut(&blake3) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such upload");
    };
    if number == 0 || number > session.parts {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such part");
    }
    if u64::try_from(body.len()).ok() != Some(session.expected_len(number)) {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "wrong part length",
        );
    }
    let etag = if etag_fault {
        "\"00\"".to_owned()
    } else {
        format!("\"{}\"", Digest::blake3_of(&body).hex())
    };
    session.stored.insert(number, body.to_vec());
    (StatusCode::NO_CONTENT, [(ETAG, etag)]).into_response()
}

pub(crate) async fn complete(
    State(shared): State<Shared>,
    Path(id): Path<String>,
    Json(request): Json<CompleteRequest>,
) -> Response {
    let mut state = lock(&shared);
    let Some(blake3) = blob_of(&id) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such upload");
    };
    let Some(session) = state.sessions.get(&blake3) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such upload");
    };
    if (1..=session.parts).any(|number| !session.stored.contains_key(&number)) {
        return problem(
            StatusCode::CONFLICT,
            "upload-incomplete",
            "parts are missing",
        );
    }
    let bytes: Vec<u8> = session.stored.values().flatten().copied().collect();
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let matches =
        Digest::blake3_of(&bytes) == request.blake3 && Digest::sha256_of(&bytes) == request.sha256;
    if state.faults.bad_digest || !matches {
        return problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "digest-mismatch",
            "bytes differ",
        );
    }
    state.sessions.remove(&blake3);
    state.blobs.insert(blake3, bytes);
    (StatusCode::CREATED, Json(CompleteResponse { blake3, size })).into_response()
}

pub(crate) async fn commit(
    State(shared): State<Shared>,
    Path((_namespace, _name)): Path<(String, String)>,
    Json(body): Json<CommitBody>,
) -> Response {
    let mut state = lock(&shared);
    let current = state.heads.get(&body.ref_name).copied();
    if let Some(moved_to) = state.faults.ref_moved_to {
        return ref_moved(&body, moved_to);
    }
    if current != body.expected_head {
        let head = current.map_or_else(|| "nothing".to_owned(), |digest| digest.to_string());
        return ref_moved_detail(&body.ref_name, &head, body.expected_head);
    }
    match accept_manifest(&state, body.manifest.clone()) {
        Ok(manifest) => record_commit(&mut state, &body.ref_name, current, manifest),
        Err(detail) => problem(
            StatusCode::UNPROCESSABLE_ENTITY,
            "manifest-not-canonical",
            &detail,
        ),
    }
}

fn ref_moved(body: &CommitBody, moved_to: Digest) -> Response {
    ref_moved_detail(&body.ref_name, &moved_to.to_string(), body.expected_head)
}

fn ref_moved_detail(reference: &str, current: &str, expected: Option<Digest>) -> Response {
    let expected = expected.map_or_else(|| "nothing".to_owned(), |digest| digest.to_string());
    problem(
        StatusCode::CONFLICT,
        "ref-moved",
        &format!("{reference} is at {current}, expected {expected}"),
    )
}

/// Parse and validate a manifest, and check that every blob it names is present at its size.
fn accept_manifest(state: &MockState, value: serde_json::Value) -> Result<Manifest, String> {
    let manifest = Manifest::from_value(value).map_err(|err| err.to_string())?;
    for entry in &manifest.entries {
        let present = state.blobs.get(&entry.blake3).map(Vec::len);
        if present != usize::try_from(entry.size).ok() {
            return Err(format!("blob {} is not stored at its size", entry.blake3));
        }
    }
    Ok(manifest)
}

fn record_commit(
    state: &mut MockState,
    reference: &str,
    previous: Option<Digest>,
    manifest: Manifest,
) -> Response {
    let revision = match manifest.revision_id() {
        Ok(revision) => revision,
        Err(err) => {
            return problem(
                StatusCode::UNPROCESSABLE_ENTITY,
                "manifest-not-canonical",
                &err.to_string(),
            )
        }
    };
    state.trees.insert(revision, manifest.entries.clone());
    state.commits.insert(
        revision,
        kipu_core::wire::CommitInfo {
            revision,
            message: manifest.message,
            author: manifest.author.to_string(),
            at: manifest.created_at,
            parents: manifest.parents,
        },
    );
    state.heads.insert(reference.to_owned(), revision);
    let result = CommitResult {
        revision,
        ref_name: reference.to_owned(),
        previous,
    };
    (StatusCode::CREATED, Json(result)).into_response()
}

pub(crate) async fn resolve(
    State(shared): State<Shared>,
    Path((_namespace, _name, revision, path)): Path<(String, String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let mut state = lock(&shared);
    let range_start = range_start(&headers);
    if headers.contains_key(RANGE) {
        state.ranges += 1;
    }
    let Some(digest) = resolve_revision(&state, &revision) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such revision");
    };
    let Some(entry) = state
        .trees
        .get(&digest)
        .and_then(|entries| entries.iter().find(|entry| entry.path == path))
    else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such file");
    };
    let blake3 = entry.blake3;
    let Some(stored) = state.blobs.get(&blake3) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "blob missing");
    };
    let mut bytes = stored.clone();
    if state.faults.corrupt_downloads {
        if let Some(first) = bytes.first_mut() {
            *first ^= 0xff;
        }
    }
    let start = range_start.unwrap_or(0);
    if start > bytes.len() {
        return problem(
            StatusCode::RANGE_NOT_SATISFIABLE,
            "invalid-request",
            "range past end",
        );
    }
    download(&bytes, start, blake3, digest, range_start.is_some())
}

/// The start offset of a `Range: bytes=N-` header.
fn range_start(headers: &HeaderMap) -> Option<usize> {
    headers
        .get(RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("bytes="))
        .and_then(|value| value.strip_suffix('-'))
        .and_then(|value| value.parse().ok())
}

fn download(
    bytes: &[u8],
    start: usize,
    blake3: Digest,
    revision: Digest,
    ranged: bool,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(ETAG, quoted(&blake3.hex()));
    headers.insert(
        HeaderName::from_static("x-revision"),
        HeaderValue::from_str(&revision.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("")),
    );
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if ranged {
        let total = bytes.len();
        let range = format!("bytes {start}-{}/{total}", total.saturating_sub(1));
        headers.insert(
            CONTENT_RANGE,
            HeaderValue::from_str(&range).unwrap_or_else(|_| HeaderValue::from_static("")),
        );
        (
            StatusCode::PARTIAL_CONTENT,
            headers,
            bytes[start..].to_vec(),
        )
            .into_response()
    } else {
        (StatusCode::OK, headers, bytes.to_vec()).into_response()
    }
}

fn quoted(hex: &str) -> HeaderValue {
    HeaderValue::from_str(&format!("\"{hex}\"")).unwrap_or_else(|_| HeaderValue::from_static(""))
}
