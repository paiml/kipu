// SPDX-License-Identifier: Apache-2.0
//! Mock handlers for identity, repositories, references, trees and history.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use kipu_core::wire::{
    CommitInfo, CommitsResponse, CreateModelRequest, ModelList, ModelSummary, RefInfo,
    RefsResponse, TreeEntry, TreeResponse, WhoAmI,
};
use kipu_core::Digest;

use crate::mock_server::{lock, problem, MockState, Shared, NOW};

const DEFAULT_LIMIT: usize = 50;

pub(crate) async fn whoami(State(shared): State<Shared>) -> Json<WhoAmI> {
    let id = lock(&shared).account.clone();
    Json(WhoAmI {
        id,
        handle: "alice".to_owned(),
        instance_admin: false,
    })
}

pub(crate) async fn create_model(
    State(shared): State<Shared>,
    Json(body): Json<CreateModelRequest>,
) -> Response {
    let mut state = lock(&shared);
    let key = (body.namespace.clone(), body.name.clone());
    if state.models.contains_key(&key) {
        return problem(
            StatusCode::CONFLICT,
            "name-taken",
            "the name is already used",
        );
    }
    let summary = ModelSummary {
        namespace: body.namespace,
        name: body.name,
        visibility: body.visibility.unwrap_or_else(|| "private".to_owned()),
        default_branch: "main".to_owned(),
        head: None,
        bytes: None,
        updated_at: None,
    };
    state.models.insert(key, summary.clone());
    (StatusCode::CREATED, Json(summary)).into_response()
}

pub(crate) async fn list_models(
    State(shared): State<Shared>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    if params
        .get("sort")
        .is_some_and(|sort| !matches!(sort.as_str(), "name" | "updated" | "size"))
    {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "unknown sort order",
        );
    }
    let limit = numeric(&params, "limit").unwrap_or(DEFAULT_LIMIT);
    let offset = numeric(&params, "cursor").unwrap_or(0);
    let state = lock(&shared);
    let all: Vec<ModelSummary> = state
        .models
        .values()
        .filter(|model| matches_search(model, &params))
        .cloned()
        .collect();
    let models = all.iter().skip(offset).take(limit).cloned().collect();
    let next_cursor = (offset + limit < all.len()).then(|| (offset + limit).to_string());
    Json(ModelList {
        models,
        next_cursor,
        total: Some(u64::try_from(all.len()).unwrap_or(u64::MAX)),
    })
    .into_response()
}

/// Whether a repository passes the filters of a listing. The mock keeps no tags, libraries or
/// licenses, so those filters match everything; `q` matches the part of `namespace/name` that
/// contains it, ignoring case, and `namespace` must be equal.
fn matches_search(model: &ModelSummary, params: &HashMap<String, String>) -> bool {
    let full_name = format!("{}/{}", model.namespace, model.name).to_lowercase();
    let text_ok = params
        .get("q")
        .is_none_or(|text| full_name.contains(&text.to_lowercase()));
    let namespace_ok = params
        .get("namespace")
        .is_none_or(|namespace| *namespace == model.namespace);
    text_ok && namespace_ok
}

fn numeric(params: &HashMap<String, String>, key: &str) -> Option<usize> {
    params.get(key).and_then(|value| value.parse().ok())
}

pub(crate) async fn get_model(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match lock(&shared).models.get(&(namespace, name)) {
        Some(summary) => Json(summary.clone()).into_response(),
        None => problem(StatusCode::NOT_FOUND, "not-found", "no such model"),
    }
}

pub(crate) async fn refs(
    State(shared): State<Shared>,
    Path((_namespace, _name)): Path<(String, String)>,
) -> Json<RefsResponse> {
    let state = lock(&shared);
    let refs = state
        .heads
        .iter()
        .map(|(name, revision)| RefInfo {
            name: name.clone(),
            revision: *revision,
            updated_at: NOW.to_owned(),
        })
        .collect();
    Json(RefsResponse { refs })
}

/// A full digest, or a branch name that is looked up under `refs/heads/`.
pub(crate) fn resolve_revision(state: &MockState, revision: &str) -> Option<Digest> {
    revision
        .parse()
        .ok()
        .or_else(|| state.heads.get(&format!("refs/heads/{revision}")).copied())
}

pub(crate) async fn tree(
    State(shared): State<Shared>,
    Path((_namespace, _name, revision)): Path<(String, String, String)>,
) -> Response {
    let state = lock(&shared);
    let Some(digest) = resolve_revision(&state, &revision) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such revision");
    };
    let Some(entries) = state.trees.get(&digest) else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such revision");
    };
    let entries = entries
        .iter()
        .map(|entry| TreeEntry {
            path: entry.path.clone(),
            size: entry.size,
            mode: entry.mode,
            blake3: entry.blake3,
            state: "present".to_owned(),
            last_commit: None,
        })
        .collect();
    Json(TreeResponse {
        revision: digest,
        entries,
        next_cursor: None,
    })
    .into_response()
}

pub(crate) async fn commits(
    State(shared): State<Shared>,
    Path((_namespace, _name)): Path<(String, String)>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    let state = lock(&shared);
    let reference = params
        .get("ref")
        .cloned()
        .unwrap_or_else(|| "main".to_owned());
    let branch = if reference.starts_with("refs/") {
        reference
    } else {
        format!("refs/heads/{reference}")
    };
    let start = match params.get("cursor") {
        Some(cursor) => cursor.parse().ok(),
        None => state.heads.get(&branch).copied(),
    };
    let Some(start) = start else {
        return problem(StatusCode::NOT_FOUND, "not-found", "no such reference");
    };
    let limit = numeric(&params, "limit").unwrap_or(DEFAULT_LIMIT);
    let (commits, next_cursor) = walk_history(&state, start, limit);
    Json(CommitsResponse {
        commits,
        next_cursor,
    })
    .into_response()
}

/// Up to `limit` commits along first parents from `start`, and the cursor for the rest.
fn walk_history(
    state: &MockState,
    start: Digest,
    limit: usize,
) -> (Vec<CommitInfo>, Option<String>) {
    let mut found = Vec::new();
    let mut next = Some(start);
    while let Some(current) = next.take() {
        if found.len() == limit {
            next = Some(current);
            break;
        }
        let Some(info) = state.commits.get(&current) else {
            break;
        };
        next = info.parents.first().copied();
        found.push(info.clone());
    }
    (found, next.map(|digest| digest.to_string()))
}
