// SPDX-License-Identifier: Apache-2.0
//! Reading a repository over the API: the tree of a revision, its history, and file downloads.

use std::collections::HashSet;
use std::ops::Range;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::wire::{CommitInfo, CommitsResponse, TreeEntry, TreeResponse};
use kipu_core::{manifest::Mode, Digest};
use kipu_meta::{EntryRow, Repo};
use kipu_storage::StorageError;
use serde::Deserialize;

use crate::auth::Auth;
use crate::history::{self, HistoryError};
use crate::http::respond_problem;
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, authorize, Refusal};
use crate::state::AppState;
use crate::view_only::{self, download_access, Access};

/// Default and largest page of a history listing.
const DEFAULT_COMMITS: usize = 30;
const MAX_COMMITS: usize = 100;
const NOT_FOUND: &str = "No such branch, tag or revision.";
const PURGED: &str = "The bytes were removed.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/models/{ns}/{name}/tree/{revision}", get(tree))
        .route("/api/v1/models/{ns}/{name}/commits", get(commits))
        .route(
            "/models/{ns}/{name}/resolve/{revision}/{*path}",
            get(resolve),
        )
}

/// The response for a history failure.
fn history_failure(state: &AppState, err: &HistoryError) -> Response {
    match err {
        HistoryError::NotFound => api_problem(state, ProblemKind::NotFound, NOT_FOUND),
        HistoryError::Internal => Refusal::internal().into_api(state),
    }
}

/// `GET /api/v1/models/{ns}/{name}/tree/{revision}`.
async fn tree(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, spec)): Path<(String, String, String)>,
) -> Response {
    let repo = match authorize(&state, &auth, &namespace, &name, Action::ViewTree).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(&state),
    };
    match tree_of(&state, &repo, &spec).await {
        Ok(listing) => Json(listing).into_response(),
        Err(err) => history_failure(&state, &err),
    }
}

async fn tree_of(state: &AppState, repo: &Repo, spec: &str) -> Result<TreeResponse, HistoryError> {
    let meta = state.meta.as_ref();
    let revision = history::resolve_revision(meta, repo, spec).await?;
    let rows = meta.list_entries(repo.id, revision).await?;
    let mut last = history::last_commits(meta, repo.id, revision).await?;
    let purged: HashSet<Digest> = meta
        .purged_digests(repo.id, revision)
        .await?
        .into_iter()
        .collect();
    let entries = rows
        .into_iter()
        .map(|row| tree_entry(row, &mut last, &purged))
        .collect();
    Ok(TreeResponse {
        revision,
        entries,
        next_cursor: None,
    })
}

fn tree_entry(
    row: EntryRow,
    last: &mut std::collections::HashMap<String, kipu_core::wire::LastCommit>,
    purged: &HashSet<Digest>,
) -> TreeEntry {
    let state = if purged.contains(&row.blake3) {
        "purged"
    } else {
        "present"
    };
    TreeEntry {
        last_commit: last.remove(&row.path),
        path: row.path,
        size: row.size,
        mode: if row.mode == "exec" {
            Mode::Exec
        } else {
            Mode::File
        },
        blake3: row.blake3,
        state: state.to_owned(),
    }
}

/// Query of the history listing.
#[derive(Debug, Deserialize)]
struct CommitsQuery {
    #[serde(rename = "ref")]
    reference: Option<String>,
    cursor: Option<String>,
    limit: Option<usize>,
}

/// `GET /api/v1/models/{ns}/{name}/commits`.
async fn commits(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
    Query(query): Query<CommitsQuery>,
) -> Response {
    let repo = match authorize(&state, &auth, &namespace, &name, Action::ViewHistory).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(&state),
    };
    let limit = query.limit.unwrap_or(DEFAULT_COMMITS).clamp(1, MAX_COMMITS);
    let start = query
        .cursor
        .clone()
        .or(query.reference.clone())
        .unwrap_or_else(|| repo.default_branch.clone());
    match history_page(&state, &repo, &start, limit).await {
        Ok(page) => Json(page).into_response(),
        Err(err) => history_failure(&state, &err),
    }
}

/// One page of history starting at `start`, a revision id or a branch or tag name.
pub(crate) async fn history_page(
    state: &AppState,
    repo: &Repo,
    start: &str,
    limit: usize,
) -> Result<CommitsResponse, HistoryError> {
    let meta = state.meta.as_ref();
    let from = history::resolve_revision(meta, repo, start).await?;
    let chain = history::walk(meta, repo.id, from, limit + 1).await?;
    let next_cursor = chain.get(limit).map(|(id, _)| id.to_string());
    let commits = chain
        .into_iter()
        .take(limit)
        .map(|(revision, manifest)| CommitInfo {
            revision,
            message: manifest.message,
            author: manifest.author.to_string(),
            at: manifest.created_at,
            parents: manifest.parents,
        })
        .collect();
    Ok(CommitsResponse {
        commits,
        next_cursor,
    })
}

/// `GET /models/{ns}/{name}/resolve/{revision}/{path}`: the bytes of one file, with `Range` support.
async fn resolve(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, spec, path)): Path<(String, String, String, String)>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let deny = |kind, detail: &str| respond_problem(&state, uri.path(), &headers, kind, detail);
    let access = match download_access(&state, &auth, (&namespace, &name)).await {
        Ok(access) => access,
        Err(refusal) => return deny(refusal.kind, refusal.detail),
    };
    let located = match locate(&state, access.repo(), &spec, &path).await {
        Ok(located) => located,
        Err(HistoryError::NotFound) => return deny(ProblemKind::NotFound, NOT_FOUND),
        Err(HistoryError::Internal) => {
            return deny(ProblemKind::Internal, "The file could not be read.");
        }
    };
    match admit(&state, &access, &located).await {
        Ok(()) => {
            let identity = Identity {
                etag: format!("\"{}\"", located.entry.blake3.hex()),
                extra: vec![(
                    header::HeaderName::from_static("x-revision"),
                    located.revision.to_string(),
                )],
            };
            match serve(&state, access.repo(), &located.entry, &headers, &identity).await {
                Ok(response) => response,
                Err(refusal) => refusal.into_api(&state),
            }
        }
        Err(refusal) => deny(refusal.kind, refusal.detail),
    }
}

/// Check that the file may be served: View-only rules first, then whether it was purged.
pub(crate) async fn admit(
    state: &AppState,
    access: &Access,
    located: &Located,
) -> Result<(), Refusal> {
    if let Access::ViewOnly(_, refusal) = access {
        if !view_only::may_read(state, access.repo(), &located.entry, &located.rows).await {
            return Err(*refusal);
        }
    }
    let purged = state
        .meta
        .purged_digests(access.repo().id, located.revision)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "reading purged digests failed");
            Refusal::internal()
        })?;
    if purged.contains(&located.entry.blake3) {
        return Err(Refusal::new(ProblemKind::Purged, PURGED));
    }
    Ok(())
}

/// A file found in a revision, with the other files of that revision.
pub(crate) struct Located {
    /// The revision that holds the file.
    pub(crate) revision: Digest,
    /// The file's entry.
    pub(crate) entry: EntryRow,
    /// Every entry of the revision.
    pub(crate) rows: Vec<EntryRow>,
}

/// The revision `spec` names and the entry for `path` in it.
async fn locate(
    state: &AppState,
    repo: &Repo,
    spec: &str,
    path: &str,
) -> Result<Located, HistoryError> {
    let revision = history::resolve_revision(state.meta.as_ref(), repo, spec).await?;
    entry_in(state, repo, revision, path).await
}

/// The entry for `path` in `revision`, which must be a revision of `repo`.
pub(crate) async fn entry_in(
    state: &AppState,
    repo: &Repo,
    revision: Digest,
    path: &str,
) -> Result<Located, HistoryError> {
    let rows = state.meta.list_entries(repo.id, revision).await?;
    let entry = rows
        .iter()
        .find(|row| row.path == path)
        .cloned()
        .ok_or(HistoryError::NotFound)?;
    Ok(Located {
        revision,
        entry,
        rows,
    })
}

/// The validators and extra headers that a served file carries.
pub(crate) struct Identity {
    /// The `ETag` value, quotes included.
    pub(crate) etag: String,
    /// Further headers sent with the file.
    pub(crate) extra: Vec<(header::HeaderName, String)>,
}

/// Stream the blob of `entry`, whole or a range of it. Failures are returned for the caller to
/// render in its own error format.
pub(crate) async fn serve(
    state: &AppState,
    repo: &Repo,
    entry: &EntryRow,
    headers: &HeaderMap,
    identity: &Identity,
) -> Result<Response, Refusal> {
    if etag_matches(headers, &identity.etag) {
        return Ok(with_identity(
            StatusCode::NOT_MODIFIED.into_response(),
            identity,
        ));
    }
    let Ok(range) = requested_range(headers, entry.size) else {
        return Ok(range_not_satisfiable(&identity.etag, entry.size));
    };
    let window = range.clone().unwrap_or(0..entry.size);
    let store = state.blobs_of(repo)?;
    let stream = store
        .get(&entry.blake3, range.clone())
        .await
        .map_err(|err| match err {
            StorageError::NotFound(_) => Refusal::new(ProblemKind::Purged, PURGED),
            err => {
                tracing::error!(error = %err, "reading a blob failed");
                Refusal::internal()
            }
        })?;
    let status = if range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let mut response = (status, Body::from_stream(stream)).into_response();
    download_headers(&mut response, entry, window, entry.size, range.is_some());
    Ok(with_identity(response, identity))
}

/// The answer to a `HEAD` of a file: the headers of the whole file and no body. The blob is not
/// opened, so the answer does not depend on the bytes being on disk.
pub(crate) fn head_response(
    entry: &EntryRow,
    headers: &HeaderMap,
    identity: &Identity,
) -> Response {
    if etag_matches(headers, &identity.etag) {
        return with_identity(StatusCode::NOT_MODIFIED.into_response(), identity);
    }
    let mut response = StatusCode::OK.into_response();
    download_headers(&mut response, entry, 0..entry.size, entry.size, false);
    with_identity(response, identity)
}

fn etag_matches(headers: &HeaderMap, etag: &str) -> bool {
    headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|candidate| candidate.trim() == etag))
}

fn with_identity(mut response: Response, identity: &Identity) -> Response {
    let map = response.headers_mut();
    insert(map, header::ETAG, &identity.etag);
    for (name, value) in &identity.extra {
        insert(map, name.clone(), value);
    }
    insert(map, header::ACCEPT_RANGES, "bytes");
    insert(map, header::CACHE_CONTROL, "private, no-cache");
    response
}

/// Content headers of a download. The bytes are user data of any kind, so they are always sent
/// as an attachment of unknown type.
fn download_headers(
    response: &mut Response,
    entry: &EntryRow,
    window: Range<u64>,
    size: u64,
    partial: bool,
) {
    let map = response.headers_mut();
    insert(map, header::CONTENT_TYPE, "application/octet-stream");
    insert(
        map,
        header::CONTENT_LENGTH,
        &(window.end - window.start).to_string(),
    );
    insert(map, header::CONTENT_DISPOSITION, &disposition(&entry.path));
    if partial {
        let last = window.end.saturating_sub(1);
        insert(
            map,
            header::CONTENT_RANGE,
            &format!("bytes {}-{last}/{size}", window.start),
        );
    }
}

fn insert(map: &mut HeaderMap, name: header::HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        map.insert(name, value);
    }
}

/// `attachment` with the file's own name, reduced to characters that are safe in a header.
fn disposition(path: &str) -> String {
    let base = path.rsplit('/').next().unwrap_or(path);
    let safe: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("attachment; filename=\"{safe}\"")
}

fn range_not_satisfiable(etag: &str, size: u64) -> Response {
    let mut response = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    insert(
        response.headers_mut(),
        header::CONTENT_RANGE,
        &format!("bytes */{size}"),
    );
    insert(response.headers_mut(), header::ETAG, etag);
    response
}

/// The single byte range the request asks for, `None` for the whole file. Several ranges are
/// served as the whole file; an unsatisfiable one is an error.
fn requested_range(headers: &HeaderMap, size: u64) -> Result<Option<Range<u64>>, ()> {
    let Some(text) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    let Some(spec) = text.strip_prefix("bytes=").filter(|s| !s.contains(',')) else {
        return Ok(None);
    };
    parse_range(spec.trim(), size).map(Some)
}

fn parse_range(spec: &str, size: u64) -> Result<Range<u64>, ()> {
    let (from, to) = spec.split_once('-').ok_or(())?;
    let range = match (from.parse::<u64>().ok(), to.parse::<u64>().ok()) {
        (Some(start), Some(end)) => start..end.saturating_add(1).min(size),
        (Some(start), None) if to.is_empty() => start..size,
        (None, Some(count)) if from.is_empty() => size.saturating_sub(count)..size,
        _ => return Err(()),
    };
    if range.start < range.end && range.start < size {
        Ok(range)
    } else {
        Err(())
    }
}
