// SPDX-License-Identifier: Apache-2.0
//! The model list of the compatibility layer, `GET /hf/api/models`. It shows the models the caller
//! may see, filtered, sorted and a page at a time, in the form the clients read. The store and the
//! visibility rules are those of the JSON list in `models`; the next page is named in a `Link`
//! header that keeps every parameter of the request.

use std::iter;

use axum::extract::{RawQuery, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, Router};
use axum::{Extension, Json};
use kipu_core::wire::{ModelList, ModelSummary};
use percent_encoding::percent_decode_str;
use serde::Serialize;

use crate::auth::Auth;
use crate::compat::{self, HfError};
use crate::models::{list_page, plan_of, ListQuery};
use crate::state::AppState;

/// Models in a page when the request does not say how many.
const DEFAULT_LIMIT: u32 = 30;
/// Largest page the clients may ask for; a larger `limit` is cut to this.
const MAX_LIMIT: u32 = 100;
/// The path of this list, below the base URL.
const LIST_PATH: &str = "/hf/api/models";
/// The sort names the clients send. The store orders by the last update, so all of these order by
/// it; without a `sort` the list is ordered by the last update too.
const SORT_NAMES: [&str; 5] = [
    "lastModified",
    "trendingScore",
    "downloads",
    "likes",
    "createdAt",
];

/// Tags that one request may ask for.
const MAX_TAGS: usize = 20;

const TOO_MANY_TAGS: &str = "Filter by at most 20 tags.";
const ONE_VALUE: &str = "Send the search text, author, sort, limit, cursor and task once.";
const BAD_SORT: &str =
    "Choose lastModified, trendingScore, downloads, likes or createdAt for sort.";
const BAD_LIMIT: &str = "The limit must be a whole number.";
const BAD_CURSOR: &str = "The cursor does not belong to this list. Start again without it.";

/// The error for a parameter that is sent more than once.
const ONE_VALUE_ERROR: HfError = HfError::new(StatusCode::BAD_REQUEST, "BadRequest", ONE_VALUE);

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/api/models", get(list))
}

/// One model of the list, as the clients read it. A list carries no tags, downloads or likes, so
/// those fields hold the empty values.
#[derive(Debug, Serialize)]
struct ListEntry {
    id: String,
    #[serde(rename = "modelId")]
    model_id: String,
    author: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<String>,
    #[serde(rename = "lastModified", skip_serializing_if = "Option::is_none")]
    last_modified: Option<String>,
    private: bool,
    gated: bool,
    disabled: bool,
    downloads: u64,
    likes: u64,
    tags: Vec<String>,
}

/// `GET /hf/api/models`: one page of the models the caller may see.
async fn list(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    RawQuery(raw): RawQuery,
) -> Response {
    let pairs = pairs_of(raw.as_deref());
    match page_of(&state, &auth, &pairs).await {
        Ok(page) => answer(&state, &pairs, page).unwrap_or_else(IntoResponse::into_response),
        Err(err) => err.into_response(),
    }
}

/// The page that the parameters ask for. A parameter that cannot be read is refused before the
/// store is asked anything.
async fn page_of(
    state: &AppState,
    auth: &Auth,
    pairs: &[(String, String)],
) -> Result<ModelList, HfError> {
    let query = query_of(pairs)?;
    let plan = plan_of(&query).map_err(|_| bad_request(BAD_CURSOR))?;
    list_page(state, auth, &plan)
        .await
        .map_err(|err| compat::store_error(&err))
}

/// The JSON answer with the entries of `page`, and the `Link` header when a next page exists.
fn answer(
    state: &AppState,
    pairs: &[(String, String)],
    page: ModelList,
) -> Result<Response, HfError> {
    let entries: Vec<ListEntry> = page.models.iter().map(entry_of).collect();
    let mut response = Json(entries).into_response();
    if let Some(cursor) = page.next_cursor {
        let query = with_cursor(pairs, &cursor);
        let link = compat::next_link(&state.config.server.base_url, LIST_PATH, &query);
        let value = HeaderValue::from_str(&link).map_err(|_| HfError::internal())?;
        response.headers_mut().insert(header::LINK, value);
    }
    Ok(response)
}

/// The store query for the parameters of the request. The sort is always the store's last update
/// order, so the store query never carries a name, size or direction.
fn query_of(pairs: &[(String, String)]) -> Result<ListQuery, HfError> {
    check_sort(pairs)?;
    Ok(ListQuery {
        q: only(values(pairs, "search"))?,
        category: None,
        library: None,
        license: None,
        namespace: only(values(pairs, "author"))?,
        sort: Some("updated".to_owned()),
        limit: Some(limit_of(pairs)?),
        cursor: only(values(pairs, "cursor"))?,
        tags: tags_of(pairs)?,
    })
}

/// Refuse a `sort` that is not one of the names the clients send.
fn check_sort(pairs: &[(String, String)]) -> Result<(), HfError> {
    match only(values(pairs, "sort"))? {
        Some(sort) if !SORT_NAMES.contains(&sort.as_str()) => Err(bad_request(BAD_SORT)),
        _ => Ok(()),
    }
}

/// Every value of `filter`, one or more to a parameter, and the task of `pipeline_tag`. A model must
/// have all of them.
fn tags_of(pairs: &[(String, String)]) -> Result<Vec<String>, HfError> {
    let tags: Vec<String> = values(pairs, "filter")
        .iter()
        .flat_map(|value| value.split(','))
        .map(|tag| tag.trim().to_ascii_lowercase())
        .filter(|tag| !tag.is_empty())
        .chain(only(values(pairs, "pipeline_tag"))?.map(|task| task.to_ascii_lowercase()))
        .collect();
    if tags.len() > MAX_TAGS {
        return Err(bad_request(TOO_MANY_TAGS));
    }
    Ok(tags)
}

/// The parameter's value when it is sent at most once; more than one value is refused.
fn only(found: Vec<String>) -> Result<Option<String>, HfError> {
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.into_iter().next()),
        _ => Err(ONE_VALUE_ERROR),
    }
}

/// The page size: the default when absent, otherwise a whole number cut to 1 through 100.
fn limit_of(pairs: &[(String, String)]) -> Result<u32, HfError> {
    let Some(text) = only(values(pairs, "limit"))? else {
        return Ok(DEFAULT_LIMIT);
    };
    text.parse::<u32>()
        .map(|limit| limit.clamp(1, MAX_LIMIT))
        .map_err(|_| bad_request(BAD_LIMIT))
}

/// The non-empty, trimmed values of `key`, in the order sent.
fn values(pairs: &[(String, String)], key: &str) -> Vec<String> {
    pairs
        .iter()
        .filter(|(name, _)| name == key)
        .map(|(_, value)| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The query as `(key, value)` pairs in the order sent, decoded. A `+` is a space, as in forms.
fn pairs_of(raw: Option<&str>) -> Vec<(String, String)> {
    raw.unwrap_or_default()
        .split('&')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let (key, value) = segment.split_once('=').unwrap_or((segment, ""));
            (decode(key), decode(value))
        })
        .collect()
}

/// One query component, decoded.
fn decode(text: &str) -> String {
    let spaced = text.replace('+', " ");
    percent_decode_str(&spaced).decode_utf8_lossy().into_owned()
}

/// The pairs of the request with `cursor` set to `cursor`, every other parameter kept.
fn with_cursor<'a>(pairs: &'a [(String, String)], cursor: &str) -> Vec<(&'a str, String)> {
    pairs
        .iter()
        .filter(|(key, _)| key != "cursor")
        .map(|(key, value)| (key.as_str(), value.clone()))
        .chain(iter::once(("cursor", cursor.to_owned())))
        .collect()
}

/// The entry of one model in the list.
fn entry_of(model: &ModelSummary) -> ListEntry {
    let id = format!("{}/{}", model.namespace, model.name);
    ListEntry {
        model_id: id.clone(),
        id,
        author: model.namespace.clone(),
        sha: model.head.as_ref().map(compat::commit_id),
        last_modified: model.updated_at.as_deref().map(compat::hf_date),
        private: model.visibility != "public",
        gated: false,
        disabled: false,
        downloads: 0,
        likes: 0,
        tags: Vec::new(),
    }
}

/// A refusal of a parameter that is not acceptable.
const fn bad_request(message: &'static str) -> HfError {
    HfError::new(StatusCode::BAD_REQUEST, "BadRequest", message)
}
