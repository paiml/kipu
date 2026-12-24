// SPDX-License-Identifier: Apache-2.0
//! Model information, revision information, references and commit history of the Hugging Face compatibility layer. Who may read what is decided by the rules the rest of the
//! service uses; this module only shapes the answers in the form the clients read.

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::card::CardMeta;
use kipu_core::manifest::Manifest;
use kipu_core::{timestamp, Digest, Visibility};
use kipu_meta::{EntryRow, MetaError, RefRecord, Repo};
use serde::Serialize;
use serde_json::{json, Value};

use crate::auth::{percent_encode, Auth};
use crate::card_data;
use crate::compat::{self, commit_id, hf_date, next_link, store_error, HfError};
use crate::compat_items::{pointer_size, shown_sha256s};
use crate::history;
use crate::models::default_head;
use crate::repo_auth::authorize;
use crate::state::AppState;
use crate::view_only::{download_access, Access};

/// Commits per page when `limit` is not given, and the largest page.
const DEFAULT_COMMITS: usize = 50;
const MAX_COMMITS: usize = 100;
/// Prefix of a branch name in a full reference name.
const BRANCH_PREFIX: &str = "refs/heads/";
/// Prefix of a tag name in a full reference name.
const TAG_PREFIX: &str = "refs/tags/";
const BAD_INPUT: &str = "The page and the limit must be whole numbers, and the limit at most 100.";

/// The routes of this module, nested under `/hf` by the compatibility layer.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/models/{ns}/{name}", get(model_info))
        .route("/api/models/{ns}/{name}/revision/{rev}", get(revision_info))
        .route("/api/models/{ns}/{name}/refs", get(refs))
        .route("/api/models/{ns}/{name}/commits/{rev}", get(commits))
}

/// Model information as the clients read it. Fields that a model without revisions does not have
/// are left out, as the clients expect.
#[derive(Debug, Serialize)]
struct ModelInfo {
    #[serde(rename = "_id")]
    object_id: String,
    id: String,
    #[serde(rename = "modelId")]
    model_id: String,
    author: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<String>,
    #[serde(rename = "lastModified", skip_serializing_if = "Option::is_none")]
    last_modified: Option<String>,
    #[serde(rename = "createdAt", skip_serializing_if = "Option::is_none")]
    created_at: Option<String>,
    private: bool,
    gated: Value,
    disabled: bool,
    downloads: u64,
    likes: u64,
    tags: Vec<String>,
    pipeline_tag: Option<String>,
    library_name: Option<String>,
    #[serde(rename = "cardData", skip_serializing_if = "Option::is_none")]
    card_data: Option<Value>,
    siblings: Vec<Sibling>,
    #[serde(rename = "usedStorage", skip_serializing_if = "Option::is_none")]
    used_storage: Option<u64>,
}

/// One file of a revision.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct Sibling {
    rfilename: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(rename = "blobId", skip_serializing_if = "Option::is_none")]
    blob_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lfs: Option<Lfs>,
}

/// The large-file record of a file: its SHA-256, size and the size of its pointer text.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct Lfs {
    sha256: String,
    size: u64,
    #[serde(rename = "pointerSize")]
    pointer_size: usize,
}

/// Turn the outcome of a route into its answer.
pub(crate) fn answer<T: IntoResponse>(outcome: Result<T, HfError>) -> Response {
    match outcome {
        Ok(value) => value.into_response(),
        Err(err) => err.into_response(),
    }
}

/// The repository for a read of its information: the download rules, with a View-only model that
/// the caller may not download still served and marked gated.
async fn open(state: &AppState, auth: &Auth, ns: &str, name: &str) -> Result<Access, HfError> {
    download_access(state, auth, (ns, name))
        .await
        .map_err(|refusal| compat::refusal_error(refusal, auth, ns))
}

/// The repository for a read of its history, references or commits.
async fn open_history(
    state: &AppState,
    auth: &Auth,
    ns: &str,
    name: &str,
) -> Result<Repo, HfError> {
    authorize(state, auth, ns, name, Action::ViewHistory)
        .await
        .map_err(|refusal| compat::refusal_error(refusal, auth, ns))
}

/// `GET /api/models/{ns}/{name}`: the information of the default branch's head.
async fn model_info(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let outcome = async {
        let access = open(&state, &auth, &ns, &name).await?;
        let head = default_head(&state, access.repo()).await;
        model_answer(&state, &access, head, is_true(&query, "blobs")).await
    };
    answer(outcome.await.map(Json))
}

/// `GET /api/models/{ns}/{name}/revision/{rev}`: the information of one revision.
async fn revision_info(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev)): Path<(String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let outcome = async {
        let access = open(&state, &auth, &ns, &name).await?;
        let revision = compat::revision_of(&state, access.repo(), &rev).await?;
        model_answer(&state, &access, Some(revision), is_true(&query, "blobs")).await
    };
    answer(outcome.await.map(Json))
}

/// Whether the query carries `key` set to `true`, in any letter case, as Python clients send it.
fn is_true(query: &HashMap<String, String>, key: &str) -> bool {
    query
        .get(key)
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

/// The information of `revision` of the repository, or of a model without one.
async fn model_answer(
    state: &AppState,
    access: &Access,
    revision: Option<Digest>,
    blobs: bool,
) -> Result<ModelInfo, HfError> {
    let repo = access.repo();
    let mut info = ModelInfo::new(repo, gated_of(access));
    let Some(revision) = revision else {
        return Ok(info);
    };
    let meta = state.meta.as_ref();
    let manifest = history::load_manifest(meta, repo.id, revision)
        .await
        .map_err(|err| compat::history_error(&err))?;
    info.sha = Some(commit_id(&revision));
    info.last_modified = Some(hf_date(&manifest.created_at));
    let entries = meta
        .list_entries(repo.id, revision)
        .await
        .map_err(|err| store_error(&err))?;
    let card = card_data::card_meta(state, repo, &entries).await;
    info.card_data = Some(card_json(&card));
    info.tags = card.tags;
    info.pipeline_tag = card.pipeline_tag;
    info.library_name = card.library_name;
    let sha256s = if blobs {
        shown_sha256s(state, access, revision).await?
    } else {
        HashMap::new()
    };
    info.siblings = siblings_of(&entries, &sha256s, blobs);
    if blobs {
        info.used_storage = Some(entries.iter().map(|e| e.size).sum());
    }
    Ok(info)
}

impl ModelInfo {
    /// The information of `repo` with no revision: the fixed fields only.
    fn new(repo: &Repo, gated: Value) -> Self {
        let id = format!("{}/{}", repo.namespace, repo.name);
        Self {
            object_id: repo.id.to_string(),
            model_id: id.clone(),
            id,
            author: repo.namespace.clone(),
            sha: None,
            last_modified: None,
            created_at: timestamp::made_at(&repo.id).map(|at| hf_date(&at)),
            private: repo.visibility != Visibility::Public,
            gated,
            disabled: false,
            downloads: 0,
            likes: 0,
            tags: Vec::new(),
            pipeline_tag: None,
            library_name: None,
            card_data: None,
            siblings: Vec::new(),
            used_storage: None,
        }
    }
}

/// `gated` of a model: `"manual"` for a View-only model the caller may not download, else `false`.
fn gated_of(access: &Access) -> Value {
    match access {
        Access::Full(_) => json!(false),
        Access::ViewOnly(..) => json!("manual"),
    }
}

/// The card metadata as the clients read `cardData`.
fn card_json(meta: &CardMeta) -> Value {
    json!({
        "license": meta.license,
        "language": meta.language,
        "library_name": meta.library_name,
        "pipeline_tag": meta.pipeline_tag,
        "tags": meta.tags,
        "base_model": meta.base_model,
        "datasets": meta.datasets,
        "metrics": meta.metrics,
    })
}

/// The files of a revision. With `blobs`, each file carries its size, its blob id and, when a
/// SHA-256 is recorded, its large-file record.
fn siblings_of(
    entries: &[EntryRow],
    sha256s: &HashMap<Digest, Digest>,
    blobs: bool,
) -> Vec<Sibling> {
    entries
        .iter()
        .map(|entry| {
            let mut sibling = Sibling {
                rfilename: entry.path.clone(),
                size: None,
                blob_id: None,
                lfs: None,
            };
            if blobs {
                sibling.size = Some(entry.size);
                sibling.blob_id = Some(entry.blake3.hex());
                sibling.lfs = sha256s.get(&entry.blake3).map(|sha| Lfs {
                    sha256: sha.hex(),
                    size: entry.size,
                    pointer_size: pointer_size(&sha.hex(), entry.size),
                });
            }
            sibling
        })
        .collect()
}

/// `GET /api/models/{ns}/{name}/refs`: branches and tags with the commit each points at.
async fn refs(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name)): Path<(String, String)>,
) -> Response {
    let outcome = async {
        let repo = open_history(&state, &auth, &ns, &name).await?;
        let records = state
            .meta
            .list_refs(repo.id)
            .await
            .map_err(|err| store_error(&err))?;
        Ok::<_, HfError>(refs_json(&records))
    };
    answer(outcome.await.map(Json))
}

/// The references as the clients read them, branches and tags apart.
fn refs_json(records: &[RefRecord]) -> Value {
    let with = |prefix: &str| -> Vec<Value> {
        records
            .iter()
            .filter(|record| record.name.starts_with(prefix))
            .map(|record| ref_json(record, prefix))
            .collect()
    };
    json!({
        "branches": with(BRANCH_PREFIX),
        "tags": with(TAG_PREFIX),
        "converts": [],
    })
}

/// One reference: its short name, full name and target commit.
fn ref_json(record: &RefRecord, prefix: &str) -> Value {
    json!({
        "name": record.name.strip_prefix(prefix).unwrap_or(&record.name),
        "ref": record.name,
        "targetCommit": commit_id(&record.revision),
    })
}

/// `GET /api/models/{ns}/{name}/commits/{rev}`: one page of the history from `rev`, newest first.
async fn commits(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev)): Path<(String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let outcome = commits_page(&state, &auth, (&ns, &name), &rev, &query).await;
    answer(outcome)
}

/// The commits page of [`commits`]: the items, the total and the `Link` to the next page.
async fn commits_page(
    state: &AppState,
    auth: &Auth,
    (ns, name): (&str, &str),
    rev: &str,
    query: &HashMap<String, String>,
) -> Result<Response, HfError> {
    let repo = open_history(state, auth, ns, name).await?;
    let (page, limit) = paging(query)?;
    let revision = compat::revision_of(state, &repo, rev).await?;
    let chain = history::walk(state.meta.as_ref(), repo.id, revision, usize::MAX)
        .await
        .map_err(|err| compat::history_error(&err))?;
    let total = chain.len();
    let shown = chain.iter().skip(page.saturating_mul(limit)).take(limit);
    let mut authors = HashMap::new();
    let mut items = Vec::new();
    for (id, manifest) in shown {
        let user = match authors.get(&manifest.author) {
            Some(known) => String::clone(known),
            None => author_handle(state, manifest)
                .await
                .map_err(|err| store_error(&err))?,
        };
        items.push(commit_json(id, manifest, &user));
        authors.insert(manifest.author, user);
    }
    let mut response = Json(items).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::HeaderName::from_static("x-total-count"),
        HeaderValue::from_str(&total.to_string()).unwrap_or(HeaderValue::from_static("0")),
    );
    if page.saturating_add(1).saturating_mul(limit) < total {
        let path = format!("/hf/api/models/{ns}/{name}/commits/{}", percent_encode(rev));
        let pairs = [("p", (page + 1).to_string()), ("limit", limit.to_string())];
        let link = next_link(&state.config.server.base_url, &path, &pairs);
        if let Ok(value) = HeaderValue::from_str(&link) {
            headers.insert(header::LINK, value);
        }
    }
    Ok(response)
}

/// The page and the page size of a commits request. The size is between 1 and 100.
fn paging(query: &HashMap<String, String>) -> Result<(usize, usize), HfError> {
    let page = number(query, "p", 0)?;
    let limit = number(query, "limit", DEFAULT_COMMITS)?;
    if (1..=MAX_COMMITS).contains(&limit) {
        Ok((page, limit))
    } else {
        Err(bad_input())
    }
}

/// A whole number from the query, `default` when absent.
fn number(query: &HashMap<String, String>, key: &str, default: usize) -> Result<usize, HfError> {
    match query.get(key) {
        None => Ok(default),
        Some(text) => text.parse().map_err(|_| bad_input()),
    }
}

/// The answer for a page or size that is not a whole number in range.
fn bad_input() -> HfError {
    HfError::new(StatusCode::BAD_REQUEST, "BadRequest", BAD_INPUT)
}

/// One commit as the history listing shows it: the handle of its author, or the id when the
/// account is gone, the first line of the message as the title, and the date.
fn commit_json(revision: &Digest, manifest: &Manifest, user: &str) -> Value {
    json!({
        "id": commit_id(revision),
        "title": manifest.message.lines().next().unwrap_or(""),
        "message": manifest.message,
        "authors": [{ "user": user }],
        "date": hf_date(&manifest.created_at),
    })
}

/// The handle of the account that wrote a revision.
async fn author_handle(state: &AppState, manifest: &Manifest) -> Result<String, MetaError> {
    let account = state.meta.get_account(manifest.author).await?;
    Ok(account.map_or_else(|| manifest.author.to_string(), |a| a.handle))
}
