// SPDX-License-Identifier: Apache-2.0
//! Shared parts of the read-only Hugging Face compatibility layer under `/hf`: the error answer
//! in the shape those clients read, revision lookup for `{rev}` in a request, the 40-digit commit
//! id, dates and paging links, and the answer to every request that is not a read route.

use axum::extract::Request;
use axum::http::{header, HeaderName, HeaderValue, Method, StatusCode, Uri};
use axum::middleware::{from_fn, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::Router;
use kipu_core::{Digest, EntityId, IdKind};
use kipu_meta::{MetaError, Repo};
use serde_json::json;

use crate::auth::{percent_encode, Auth, Credential};
use crate::compat_files;
use crate::compat_info;
use crate::compat_list;
use crate::compat_tree;
use crate::compat_whoami;
use crate::history::{self, HistoryError};
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::state::AppState;

/// Digits of a commit id, the start of a revision's BLAKE3 digest.
const COMMIT_DIGITS: usize = 40;
/// Digits of a full BLAKE3 digest in hexadecimal.
const DIGEST_DIGITS: usize = 64;

const X_ERROR_CODE: HeaderName = HeaderName::from_static("x-error-code");
const X_ERROR_MESSAGE: HeaderName = HeaderName::from_static("x-error-message");
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

const REPO_MISSING: &str =
    "Repository not found. If it is private, sign in or send a valid API token.";
const REVISION_MISSING: &str = "Revision not found.";
const ENTRY_MISSING: &str = "Entry not found.";
const PURGED: &str = "The bytes were removed.";
const INTERNAL: &str = "The request could not be completed. Try again later.";
const READ_ONLY: &str = "This address is read-only. Use kipu push.";
const UNKNOWN_PATH: &str = "This address does not exist.";
const BAD_TOKEN: &str = "Invalid credentials in Authorization header";
const SIGN_IN_REQUIRED: &str = "Sign in, or send a valid API token with the request.";
const SETUP_REQUIRED: &str =
    "This instance has not been set up yet. Unlock it with the one-time token first.";

/// An error answer of the compatibility layer: `{"error": sentence}` as JSON, with the error code
/// and the same sentence in `X-Error-Code` and `X-Error-Message`, and a request id header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HfError {
    status: StatusCode,
    code: &'static str,
    message: &'static str,
}

impl HfError {
    /// An error with `status`, the client's error `code` and a fixed `message`.
    pub(crate) const fn new(status: StatusCode, code: &'static str, message: &'static str) -> Self {
        Self {
            status,
            code,
            message,
        }
    }

    /// The model is missing or hidden. Anonymous callers get 401, which clients take as a reason
    /// to ask for a sign-in; signed-in callers get 404.
    pub(crate) const fn repo_missing(anonymous: bool) -> Self {
        let status = if anonymous {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::NOT_FOUND
        };
        Self::new(status, "RepoNotFound", REPO_MISSING)
    }

    /// The revision named in the request does not exist in the model.
    pub(crate) const fn revision_missing() -> Self {
        Self::new(StatusCode::NOT_FOUND, "RevisionNotFound", REVISION_MISSING)
    }

    /// The path names no file in the revision, or its bytes were removed.
    pub(crate) const fn entry_missing() -> Self {
        Self::new(StatusCode::NOT_FOUND, "EntryNotFound", ENTRY_MISSING)
    }

    /// The file is a purged one.
    pub(crate) const fn purged() -> Self {
        Self::new(StatusCode::NOT_FOUND, "EntryNotFound", PURGED)
    }

    /// An unexpected failure in the server.
    pub(crate) const fn internal() -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "InternalError", INTERNAL)
    }

    /// A write to the compatibility layer, which is read-only.
    pub(crate) const fn read_only() -> Self {
        Self::new(StatusCode::METHOD_NOT_ALLOWED, "ReadOnly", READ_ONLY)
    }

    /// A path below `/hf` that has no route.
    pub(crate) const fn unknown_path() -> Self {
        Self::new(StatusCode::NOT_FOUND, "NotFound", UNKNOWN_PATH)
    }

    /// A bearer token that is malformed, unknown, expired or not usable.
    pub(crate) const fn bad_token() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "InvalidToken", BAD_TOKEN)
    }

    /// The instance lets nobody browse without signing in.
    pub(crate) const fn sign_in_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "Unauthenticated",
            SIGN_IN_REQUIRED,
        )
    }

    /// The instance has not finished first-run setup.
    pub(crate) const fn setup_required() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SetupRequired",
            SETUP_REQUIRED,
        )
    }
}

impl IntoResponse for HfError {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.message }).to_string();
        let mut response = (
            self.status,
            [(header::CONTENT_TYPE, "application/json")],
            body,
        )
            .into_response();
        let map = response.headers_mut();
        map.insert(X_ERROR_CODE, HeaderValue::from_static(self.code));
        map.insert(X_ERROR_MESSAGE, HeaderValue::from_static(self.message));
        let request_id = EntityId::generate(IdKind::Request).to_string();
        if let Ok(value) = HeaderValue::from_str(&request_id) {
            map.insert(X_REQUEST_ID, value);
        }
        response
    }
}

/// Whether `path` is the compatibility layer or below it.
#[must_use]
pub(crate) fn is_hf_path(path: &str) -> bool {
    path == "/hf" || path.starts_with("/hf/")
}

/// The answer for a refusal of a model request, as the compatibility layer shows it. A token
/// limited to other namespaces sees the model as missing.
pub(crate) fn refusal_error(refusal: Refusal, auth: &Auth, namespace: &str) -> HfError {
    let anonymous = auth.0.is_none();
    match refusal.kind {
        ProblemKind::NotFound | ProblemKind::Unauthenticated => HfError::repo_missing(anonymous),
        ProblemKind::ViewOnly => HfError::new(StatusCode::FORBIDDEN, "GatedRepo", refusal.detail),
        ProblemKind::Purged => HfError::purged(),
        ProblemKind::Forbidden if outside_token_namespaces(auth, namespace) => {
            HfError::repo_missing(anonymous)
        }
        ProblemKind::Forbidden => HfError::new(StatusCode::FORBIDDEN, "Forbidden", refusal.detail),
        _ => HfError::internal(),
    }
}

/// Whether the caller holds a token that is limited to namespaces other than `namespace`.
fn outside_token_namespaces(auth: &Auth, namespace: &str) -> bool {
    matches!(
        auth.0.as_ref().map(|principal| &principal.credential),
        Some(Credential::Token { namespaces, .. })
            if !namespaces.is_empty() && !namespaces.iter().any(|n| n == namespace)
    )
}

/// The error for a failed store call, after logging it.
pub(crate) fn store_error(err: &MetaError) -> HfError {
    tracing::error!(error = %err, "reading the store failed");
    HfError::internal()
}

/// The error for a failed history read.
pub(crate) fn history_error(err: &HistoryError) -> HfError {
    match err {
        HistoryError::NotFound => HfError::revision_missing(),
        HistoryError::Internal => HfError::internal(),
    }
}

/// The revision of `repo` that the `{rev}` of a request names. The forms are tried in this order:
/// 40 hexadecimal digits (a commit id, never a branch of that name, so that a pinned commit
/// cannot be replaced), 64 digits or
/// `blake3:` followed by 64 digits, and otherwise a branch or tag name. `main` falls back to the
/// default branch when no branch or tag is named `main`.
pub(crate) async fn revision_of(
    state: &AppState,
    repo: &Repo,
    rev: &str,
) -> Result<Digest, HfError> {
    let meta = state.meta.as_ref();
    if is_hex(rev, COMMIT_DIGITS) {
        return meta
            .revision_by_prefix(repo.id, rev)
            .await
            .map_err(|err| store_error(&err))?
            .ok_or_else(HfError::revision_missing);
    }
    let spec = if is_hex(rev, DIGEST_DIGITS) {
        format!("blake3:{rev}")
    } else {
        rev.to_owned()
    };
    match history::resolve_revision(meta, repo, &spec).await {
        Err(HistoryError::NotFound) if rev == "main" && repo.default_branch != "main" => {
            history::resolve_revision(meta, repo, &repo.default_branch)
                .await
                .map_err(|err| history_error(&err))
        }
        other => other.map_err(|err| history_error(&err)),
    }
}

/// Whether `text` is exactly `len` lowercase hexadecimal digits.
fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The 40-digit commit id of a revision: the start of its BLAKE3 digest.
#[must_use]
pub(crate) fn commit_id(revision: &Digest) -> String {
    revision.hex().chars().take(COMMIT_DIGITS).collect()
}

/// A stored timestamp in the form the clients accept, `YYYY-MM-DDTHH:MM:SS.000Z`.
#[must_use]
pub(crate) fn hf_date(stored: &str) -> String {
    match stored.strip_suffix('Z') {
        Some(base) => format!("{base}.000Z"),
        None => stored.to_owned(),
    }
}

/// The `Link` value of the next page: `path` with every query parameter in `query`, encoded.
#[must_use]
pub(crate) fn next_link(base_url: &str, path: &str, query: &[(&str, String)]) -> String {
    let pairs: Vec<String> = query
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect();
    format!(
        "<{}{path}?{}>; rel=\"next\"",
        base_url.trim_end_matches('/'),
        pairs.join("&")
    )
}

/// The routes of the compatibility layer, nested under `/hf`. Every route of it is merged into the
/// inner router, so that its fallback answers each unknown path below `/hf`.
pub(crate) fn routes() -> Router<AppState> {
    let inner = Router::new()
        .merge(compat_files::routes())
        .merge(compat_list::routes())
        .merge(compat_info::routes())
        .merge(compat_tree::routes())
        .merge(compat_whoami::routes())
        .fallback(unmatched)
        .layer(from_fn(reads_only));
    Router::new().nest("/hf", inner)
}

/// A request below `/hf` with no route: a repository that cannot exist gets `RepoNotFound`, and
/// anything else gets a plain not-found answer. The path is the one below `/hf`.
async fn unmatched(uri: Uri) -> Response {
    let path = uri.path();
    let namespace_less = path
        .strip_prefix("/api/models/")
        .is_some_and(|rest| !rest.is_empty() && !rest.contains('/'));
    let other_kind = path.starts_with("/datasets/") || path.starts_with("/spaces/");
    if namespace_less || other_kind {
        return HfError::new(StatusCode::NOT_FOUND, "RepoNotFound", REPO_MISSING).into_response();
    }
    HfError::unknown_path().into_response()
}

/// Only reads get to a route. A `POST` that names the paths it asks about is a read too. Anything
/// else is refused here, so that no route answers it.
async fn reads_only(request: Request, next: Next) -> Response {
    let asks_paths = is_paths_info(request.uri().path());
    let reads = match *request.method() {
        Method::GET | Method::HEAD => !asks_paths,
        Method::POST => asks_paths,
        _ => false,
    };
    if reads {
        next.run(request).await
    } else {
        HfError::read_only().into_response()
    }
}

/// Whether `path`, below `/hf`, is `/api/models/{ns}/{name}/paths-info/{rev}`.
fn is_paths_info(path: &str) -> bool {
    let mut parts = path.strip_prefix("/api/models/").unwrap_or("").split('/');
    parts.nth(2) == Some("paths-info") && parts.next().is_some() && parts.next().is_none()
}
