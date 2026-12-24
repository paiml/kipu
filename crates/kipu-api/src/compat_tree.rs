// SPDX-License-Identifier: Apache-2.0
//! The tree routes of the Hugging Face compatibility layer: a folder of a revision a page at a
//! time, and the lookup of paths named in a request.

use std::collections::{HashMap, HashSet};

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use kipu_core::wire::LastCommit;
use kipu_core::Digest;
use kipu_meta::EntryRow;
use percent_encoding::percent_decode_str;
use serde::Deserialize;
use serde_json::Value;

use crate::auth::{percent_encode, Auth};
use crate::compat::{self, HfError};
use crate::compat_items::{page, shown_sha256s, to_json, Index};
use crate::history;
use crate::state::AppState;
use crate::view_only::download_access;

/// Largest number of items in one tree page; also the page size when no limit is given.
const MAX_PAGE: usize = 1000;
/// Largest number of paths that one paths-info request may name.
const MAX_PATHS: usize = 1000;
const BAD_LIMIT: &str = "The limit must be a number from 1 to 1000.";
const BAD_QUERY: &str = "Send each parameter once.";
const BAD_BODY: &str = "The body must be JSON or a form with paths.";
const TOO_MANY_PATHS: &str = "At most 1000 paths can be asked for at once.";

/// A model and a revision of it, as the request names them: namespace, name and `{rev}`.
type Model<'a> = (&'a str, &'a str, &'a str);

/// The routes of this module, below `/hf`.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/models/{ns}/{name}/tree/{rev}", get(tree_root))
        .route("/api/models/{ns}/{name}/tree/{rev}/{*path}", get(tree_at))
        .route("/api/models/{ns}/{name}/paths-info/{rev}", post(paths_info))
}

/// The query of a tree listing. Flags and numbers stay text, so that a bad value gets a sentence.
#[derive(Debug, Deserialize)]
struct TreeQuery {
    recursive: Option<String>,
    expand: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

impl TreeQuery {
    /// The parameters that a `Link` to the next page keeps, with `cursor` as its cursor.
    fn pairs(&self, cursor: &str) -> Vec<(&'static str, String)> {
        let mut pairs: Vec<(&'static str, String)> = [
            ("recursive", &self.recursive),
            ("expand", &self.expand),
            ("limit", &self.limit),
        ]
        .into_iter()
        .filter_map(|(key, value)| value.clone().map(|value| (key, value)))
        .collect();
        pairs.push(("cursor", cursor.to_owned()));
        pairs
    }
}

/// The body of a paths-info request, as JSON or as a form.
#[derive(Debug, Deserialize)]
struct PathsBody {
    paths: Vec<String>,
    #[serde(default)]
    expand: bool,
}

/// An answer for a request that is malformed.
fn bad_input(message: &'static str) -> HfError {
    HfError::new(StatusCode::BAD_REQUEST, "BadRequest", message)
}

/// Whether a flag parameter is set. Clients send `True` as well as `true`.
fn flag(value: Option<&str>) -> bool {
    value.is_some_and(|value| value.eq_ignore_ascii_case("true") || value == "1")
}

/// The page size that a `limit` parameter asks for, from 1 to [`MAX_PAGE`].
fn limit_of(text: Option<&str>) -> Result<usize, HfError> {
    let Some(text) = text else {
        return Ok(MAX_PAGE);
    };
    text.parse::<usize>()
        .ok()
        .filter(|limit| (1..=MAX_PAGE).contains(limit))
        .ok_or_else(|| bad_input(BAD_LIMIT))
}

/// The path that a request names, without leading or trailing slashes. A path with an empty or a
/// dot segment names nothing.
fn normalize(path: &str) -> Option<&str> {
    let trimmed = path.trim_matches('/');
    let plain = trimmed.is_empty()
        || trimmed
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
    plain.then_some(trimmed)
}

/// What a read of one revision needs: its entries, the SHA-256 of its files and, when asked, the
/// newest commit of each path.
struct Loaded {
    entries: Vec<EntryRow>,
    sha256s: HashMap<Digest, Digest>,
    commits: Option<HashMap<String, LastCommit>>,
}

/// Check that the caller may view the model's tree, and read the revision that `rev` names.
async fn load(
    state: &AppState,
    auth: &Auth,
    (ns, name, rev): Model<'_>,
    expand: bool,
) -> Result<Loaded, HfError> {
    let access = download_access(state, auth, (ns, name))
        .await
        .map_err(|refusal| compat::refusal_error(refusal, auth, ns))?;
    let repo = access.repo();
    let revision = compat::revision_of(state, repo, rev).await?;
    let meta = state.meta.as_ref();
    let entries = meta
        .list_entries(repo.id, revision)
        .await
        .map_err(|err| compat::store_error(&err))?;
    let sha256s = shown_sha256s(state, &access, revision).await?;
    let commits = if expand {
        let found = history::last_commits(meta, repo.id, revision)
            .await
            .map_err(|err| compat::history_error(&err))?;
        Some(found)
    } else {
        None
    };
    Ok(Loaded {
        entries,
        sha256s,
        commits,
    })
}

/// `GET /hf/api/models/{ns}/{name}/tree/{rev}`: the top of the tree.
async fn tree_root(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev)): Path<(String, String, String)>,
    query: Result<Query<TreeQuery>, QueryRejection>,
) -> Response {
    tree_answer(&state, &auth, (&ns, &name, &rev), "", query).await
}

/// `GET /hf/api/models/{ns}/{name}/tree/{rev}/{path}`: the items of one folder.
async fn tree_at(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev, folder)): Path<(String, String, String, String)>,
    query: Result<Query<TreeQuery>, QueryRejection>,
) -> Response {
    tree_answer(&state, &auth, (&ns, &name, &rev), &folder, query).await
}

/// The answer of a tree listing: the page as a JSON array and a `Link` to the next one.
async fn tree_answer(
    state: &AppState,
    auth: &Auth,
    model: Model<'_>,
    folder: &str,
    query: Result<Query<TreeQuery>, QueryRejection>,
) -> Response {
    let Ok(Query(query)) = query else {
        return bad_input(BAD_QUERY).into_response();
    };
    let (items, next) = match tree_page(state, auth, model, folder, &query).await {
        Ok(page) => page,
        Err(err) => return err.into_response(),
    };
    let mut response = Json(items).into_response();
    if let Some(cursor) = next {
        let path = link_path(model, folder);
        let link = compat::next_link(&state.config.server.base_url, &path, &query.pairs(&cursor));
        if let Ok(value) = HeaderValue::from_str(&link) {
            response.headers_mut().insert(header::LINK, value);
        }
    }
    response
}

/// The path below the origin of a tree request, for a `Link`: `/hf/api/models/{ns}/{name}/tree/`
/// `{rev}` with each part percent-encoded, then the folder's segments. The router strips `/hf`
/// from the request URI, so the path is built from the parts that were captured.
fn link_path(model: Model<'_>, folder: &str) -> String {
    let (ns, name, rev) = model;
    let mut path = format!(
        "/hf/api/models/{}/{}/tree/{}",
        percent_encode(ns),
        percent_encode(name),
        percent_encode(rev)
    );
    for segment in folder.split('/').filter(|segment| !segment.is_empty()) {
        path.push('/');
        path.push_str(&percent_encode(segment));
    }
    path
}

/// One page of the listing of `folder`, and the cursor of the next page.
async fn tree_page(
    state: &AppState,
    auth: &Auth,
    model: Model<'_>,
    folder: &str,
    query: &TreeQuery,
) -> Result<(Vec<Value>, Option<String>), HfError> {
    let limit = limit_of(query.limit.as_deref())?;
    let loaded = load(state, auth, model, flag(query.expand.as_deref())).await?;
    let folder = normalize(folder).ok_or_else(HfError::entry_missing)?;
    let index = Index::new(&loaded.entries, &loaded.sha256s, loaded.commits.as_ref());
    let items = index
        .listing(folder, flag(query.recursive.as_deref()))
        .ok_or_else(HfError::entry_missing)?;
    let (shown, next) = page(items, query.cursor.as_deref(), limit);
    Ok((shown.iter().map(to_json).collect(), next))
}

/// `POST /hf/api/models/{ns}/{name}/paths-info/{rev}`: the items at the paths the body names.
async fn paths_info(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match paths_answer(&state, &auth, (&ns, &name, &rev), &headers, &body).await {
        Ok(items) => Json(items).into_response(),
        Err(err) => err.into_response(),
    }
}

/// The items found for the paths of a request. Paths that name nothing are left out, and each
/// path is answered once.
async fn paths_answer(
    state: &AppState,
    auth: &Auth,
    model: Model<'_>,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Vec<Value>, HfError> {
    let request = read_paths(headers, body)?;
    if request.paths.len() > MAX_PATHS {
        return Err(bad_input(TOO_MANY_PATHS));
    }
    let loaded = load(state, auth, model, request.expand).await?;
    let index = Index::new(&loaded.entries, &loaded.sha256s, loaded.commits.as_ref());
    let mut seen = HashSet::new();
    let items = request
        .paths
        .iter()
        .filter_map(|path| normalize(path))
        .filter(|path| seen.insert(*path))
        .filter_map(|path| index.find(path))
        .map(|item| to_json(&item))
        .collect();
    Ok(items)
}

/// The paths and the `expand` flag of a request. A body typed as JSON is read as JSON, and any
/// other body as a form.
fn read_paths(headers: &HeaderMap, body: &[u8]) -> Result<PathsBody, HfError> {
    let typed_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("json"));
    if typed_json {
        return serde_json::from_slice(body).map_err(|_| bad_input(BAD_BODY));
    }
    Ok(form_fields(body))
}

/// The fields of a form body: `paths` repeated, and `expand`.
fn form_fields(body: &[u8]) -> PathsBody {
    let text = String::from_utf8_lossy(body);
    let mut request = PathsBody {
        paths: Vec::new(),
        expand: false,
    };
    for pair in text.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = decode(value);
        match decode(key).as_str() {
            "paths" => request.paths.push(value),
            "expand" => request.expand = flag(Some(&value)),
            _ => {}
        }
    }
    request
}

/// A form value with `+` as a space and percent escapes decoded.
fn decode(text: &str) -> String {
    percent_decode_str(&text.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}
