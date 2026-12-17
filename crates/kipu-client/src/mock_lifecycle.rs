// SPDX-License-Identifier: Apache-2.0
//! Mock handlers for tags, visibility, soft and hard deletion, restore and purging. The mock
//! account is `alice`; only her namespace may change a repository.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use kipu_core::manifest::Entry;
use kipu_core::wire::{
    CreateRefRequest, DeletedModels, LifecycleResponse, PurgeRequest, PurgeResponse, RefInfo,
    UpdateModelRequest,
};
use kipu_core::{Algorithm, Digest};

use crate::mock_routes::resolve_revision;
use crate::mock_server::{lock, problem, MockState, Shared, NOW};

/// The namespace the mock account owns.
const OWNER: &str = "alice";
/// The default branch of every mock repository.
const DEFAULT_REF: &str = "refs/heads/main";
/// Last restorable moment of a repository deleted at `NOW`.
const RESTORABLE_UNTIL: &str = "2027-01-15T10:11:00Z";
/// Visibility keywords the mock accepts.
const VISIBILITIES: [&str; 4] = ["public", "view_only", "internal", "private"];
/// Longest reason a purge accepts, in characters.
const MAX_REASON_CHARS: usize = 500;

type Key = (String, String);

fn key_of(namespace: String, name: String) -> Key {
    (namespace, name)
}

fn missing() -> Response {
    problem(StatusCode::NOT_FOUND, "not-found", "no such model")
}

fn forbidden() -> Response {
    problem(StatusCode::FORBIDDEN, "forbidden", "not your namespace")
}

/// The refusal for a write to a repository: 404 when it is missing, 403 when it is not the
/// mock account's.
fn guard(state: &MockState, key: &Key) -> Option<Response> {
    if !state.models.contains_key(key) {
        Some(missing())
    } else if key.0 != OWNER {
        Some(forbidden())
    } else {
        None
    }
}

fn soft_deleted(key: &Key) -> LifecycleResponse {
    LifecycleResponse {
        namespace: key.0.clone(),
        name: key.1.clone(),
        state: "soft_deleted".to_owned(),
        deleted_at: Some(NOW.to_owned()),
        restorable_until: Some(RESTORABLE_UNTIL.to_owned()),
    }
}

fn active(key: &Key) -> LifecycleResponse {
    LifecycleResponse {
        namespace: key.0.clone(),
        name: key.1.clone(),
        state: "active".to_owned(),
        deleted_at: None,
        restorable_until: None,
    }
}

/// `refs/tags/` followed by a name of 1 to 100 characters without `//`, `..` or edge slashes.
fn is_tag_name(name: &str) -> bool {
    let Some(short) = name.strip_prefix("refs/tags/") else {
        return false;
    };
    let allowed = short
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'));
    allowed
        && (1..=100).contains(&short.len())
        && !short.contains("//")
        && !short.contains("..")
        && !short.starts_with('/')
        && !short.ends_with('/')
}

/// `PATCH /api/v1/models/{ns}/{name}`: change the visibility keyword.
pub(crate) async fn patch_model(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
    Json(body): Json<UpdateModelRequest>,
) -> Response {
    let mut state = lock(&shared);
    let key = key_of(namespace, name);
    if let Some(refusal) = guard(&state, &key) {
        return refusal;
    }
    let Some(visibility) = body
        .visibility
        .filter(|value| VISIBILITIES.contains(&value.as_str()))
    else {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "unknown visibility",
        );
    };
    match state.models.get_mut(&key) {
        Some(model) => {
            model.visibility = visibility;
            Json(model.clone()).into_response()
        }
        None => missing(),
    }
}

/// `DELETE /api/v1/models/{ns}/{name}`: soft-delete the repository.
pub(crate) async fn delete_model(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    let mut state = lock(&shared);
    let key = key_of(namespace, name);
    if let Some(refusal) = guard(&state, &key) {
        return refusal;
    }
    match state.models.remove(&key) {
        Some(model) => {
            state.deleted.insert(key.clone(), model);
            Json(soft_deleted(&key)).into_response()
        }
        None => missing(),
    }
}

/// `POST /api/v1/models/{ns}/{name}/restore`: bring a soft-deleted repository back.
pub(crate) async fn restore_model(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    let mut state = lock(&shared);
    let key = key_of(namespace, name);
    if key.0 != OWNER {
        return missing();
    }
    match state.deleted.remove(&key) {
        Some(model) => {
            state.models.insert(key.clone(), model);
            Json(active(&key)).into_response()
        }
        None => missing(),
    }
}

/// `GET /api/v1/deleted-models`: the soft-deleted repositories the mock account owns.
pub(crate) async fn deleted_models(State(shared): State<Shared>) -> Json<DeletedModels> {
    let state = lock(&shared);
    let models = state
        .deleted
        .keys()
        .filter(|key| key.0 == OWNER)
        .map(soft_deleted)
        .collect();
    Json(DeletedModels { models })
}

/// `DELETE /api/v1/admin/models/{ns}/{name}`: remove a soft-deleted repository. Only for
/// instance administrators; everyone else, and an active repository, gets 404.
pub(crate) async fn hard_delete_model(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    let mut state = lock(&shared);
    if !state.admin {
        return missing();
    }
    match state.deleted.remove(&key_of(namespace, name)) {
        Some(_) => StatusCode::NO_CONTENT.into_response(),
        None => missing(),
    }
}

/// `POST /api/v1/models/{ns}/{name}/refs`: create a tag at a revision of the repository.
pub(crate) async fn create_ref(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
    Json(body): Json<CreateRefRequest>,
) -> Response {
    let mut state = lock(&shared);
    let key = key_of(namespace, name);
    if let Some(refusal) = guard(&state, &key) {
        return refusal;
    }
    if !is_tag_name(&body.name) {
        return problem(StatusCode::BAD_REQUEST, "invalid-request", "bad tag name");
    }
    if !state.trees.contains_key(&body.revision) {
        return problem(StatusCode::NOT_FOUND, "not-found", "No such revision.");
    }
    if state.heads.contains_key(&body.name) {
        return problem(
            StatusCode::CONFLICT,
            "name-taken",
            "the name is already used",
        );
    }
    state.heads.insert(body.name.clone(), body.revision);
    let info = RefInfo {
        name: body.name,
        revision: body.revision,
        updated_at: NOW.to_owned(),
    };
    (StatusCode::CREATED, Json(info)).into_response()
}

/// The full reference name of a kind segment and a short name, when the kind is known.
fn full_ref_name(kind: &str, short: &str) -> Option<String> {
    match kind {
        "tags" => Some(format!("refs/tags/{short}")),
        "heads" => Some(format!("refs/heads/{short}")),
        _ => None,
    }
}

/// `DELETE /api/v1/models/{ns}/{name}/refs/{kind}/{ref_name}`: remove a tag or a branch.
pub(crate) async fn delete_ref(
    State(shared): State<Shared>,
    Path((namespace, name, kind, ref_name)): Path<(String, String, String, String)>,
) -> Response {
    let mut state = lock(&shared);
    let key = key_of(namespace, name);
    if let Some(refusal) = guard(&state, &key) {
        return refusal;
    }
    let Some(full) = full_ref_name(&kind, &ref_name) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such reference");
    };
    if full == DEFAULT_REF {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "The default branch cannot be deleted.",
        );
    }
    match state.heads.remove(&full) {
        Some(_) => StatusCode::NO_CONTENT.into_response(),
        None => problem(StatusCode::NOT_FOUND, "not-found", "no such reference"),
    }
}

/// Why a purge request is malformed: not exactly one selector, a bad digest, or a reason outside
/// 1 to 500 characters.
fn purge_refusal(body: &PurgeRequest) -> Option<Response> {
    let selectors = usize::from(body.path.is_some()) + usize::from(body.blake3.is_some());
    let reason = body.reason.trim().chars().count();
    let bad_digest = body
        .blake3
        .as_deref()
        .is_some_and(|hex| Digest::from_hex(Algorithm::Blake3, hex).is_err());
    let malformed = selectors != 1 || bad_digest || !(1..=MAX_REASON_CHARS).contains(&reason);
    malformed.then(|| {
        problem(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "bad purge request",
        )
    })
}

/// The entry a purge names: a path in its revision, or a blob that some revision lists.
fn purge_entry(state: &MockState, body: &PurgeRequest) -> Option<Entry> {
    if let Some(path) = &body.path {
        let revision = match &body.revision {
            Some(revision) => resolve_revision(state, revision)?,
            None => *state.heads.get(DEFAULT_REF)?,
        };
        return state
            .trees
            .get(&revision)?
            .iter()
            .find(|entry| &entry.path == path)
            .cloned();
    }
    let digest = Digest::from_hex(Algorithm::Blake3, body.blake3.as_deref()?).ok()?;
    state
        .trees
        .values()
        .flatten()
        .find(|entry| entry.blake3 == digest)
        .cloned()
}

/// `POST /api/v1/models/{ns}/{name}/purge`: preview or remove the bytes of one file.
pub(crate) async fn purge(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
    Json(body): Json<PurgeRequest>,
) -> Response {
    let mut state = lock(&shared);
    let key = key_of(namespace, name);
    if let Some(refusal) = guard(&state, &key).or_else(|| purge_refusal(&body)) {
        return refusal;
    }
    let Some(entry) = purge_entry(&state, &body) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "No such file.");
    };
    if body.confirm {
        state.blobs.remove(&entry.blake3);
    }
    let answer = PurgeResponse {
        blake3: entry.blake3,
        size: entry.size,
        repositories: vec![format!("{}/{}", key.0, key.1)],
        hidden_repositories: 0,
        purged: body.confirm,
    };
    Json(answer).into_response()
}
