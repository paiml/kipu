// SPDX-License-Identifier: Apache-2.0
//! The file route of the compatibility layer: `GET` and `HEAD` of one file at a revision, with the
//! headers that the clients read for the file's identity and size. `HEAD` never opens the blob.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderName};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Router};
use kipu_core::Digest;
use kipu_meta::Repo;

use crate::auth::Auth;
use crate::browse::{self, Identity, Located};
use crate::compat::{self, HfError};
use crate::history::HistoryError;
use crate::state::AppState;
use crate::view_only::{download_access, Access};

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route(
        "/{ns}/{name}/resolve/{rev}/{*path}",
        get(resolve_get).head(resolve_head),
    )
}

/// A file that the caller may read, with the headers it is served with.
struct Found {
    access: Access,
    located: Located,
    identity: Identity,
}

/// `GET /hf/{ns}/{name}/resolve/{rev}/{path}`: the bytes of the file, with `Range` support.
async fn resolve_get(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev, path)): Path<(String, String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let found = match find(&state, &auth, (&ns, &name), &rev, &path).await {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let served = browse::serve(
        &state,
        found.access.repo(),
        &found.located.entry,
        &headers,
        &found.identity,
    )
    .await;
    match served {
        Ok(response) => response,
        Err(refusal) => compat::refusal_error(refusal, &auth, &ns).into_response(),
    }
}

/// `HEAD` of the same file: the headers and the size, and no body. Only the metadata is read.
async fn resolve_head(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((ns, name, rev, path)): Path<(String, String, String, String)>,
    headers: HeaderMap,
) -> Response {
    match find(&state, &auth, (&ns, &name), &rev, &path).await {
        Ok(found) => browse::head_response(&found.located.entry, &headers, &found.identity),
        Err(err) => err.into_response(),
    }
}

/// Check that the caller may read the file and find it in the revision that `rev` names.
async fn find(
    state: &AppState,
    auth: &Auth,
    (ns, name): (&str, &str),
    rev: &str,
    path: &str,
) -> Result<Found, HfError> {
    let access = download_access(state, auth, (ns, name))
        .await
        .map_err(|refusal| compat::refusal_error(refusal, auth, ns))?;
    let repo = access.repo();
    let revision = compat::revision_of(state, repo, rev).await?;
    let located = browse::entry_in(state, repo, revision, path)
        .await
        .map_err(|err| entry_error(&err))?;
    browse::admit(state, &access, &located)
        .await
        .map_err(|refusal| compat::refusal_error(refusal, auth, ns))?;
    let identity = identity_of(state, repo, revision, &located).await?;
    Ok(Found {
        access,
        located,
        identity,
    })
}

/// The error for a file that the revision does not hold.
fn entry_error(err: &HistoryError) -> HfError {
    match err {
        HistoryError::NotFound => HfError::entry_missing(),
        HistoryError::Internal => HfError::internal(),
    }
}

/// The validators of a file: `ETag` and `X-Linked-Etag` are its SHA-256 when one is recorded and
/// its BLAKE3 digest otherwise, and the commit and the size come with them.
async fn identity_of(
    state: &AppState,
    repo: &Repo,
    revision: Digest,
    located: &Located,
) -> Result<Identity, HfError> {
    let digests = state
        .meta
        .revision_sha256s(repo.id, revision)
        .await
        .map_err(|err| compat::store_error(&err))?;
    let strong = digests
        .get(&located.entry.blake3)
        .copied()
        .unwrap_or(located.entry.blake3);
    let etag = format!("\"{}\"", strong.hex());
    Ok(Identity {
        etag: etag.clone(),
        extra: vec![
            (
                HeaderName::from_static("x-repo-commit"),
                compat::commit_id(&revision),
            ),
            (HeaderName::from_static("x-linked-etag"), etag),
            (
                HeaderName::from_static("x-linked-size"),
                located.entry.size.to_string(),
            ),
        ],
    })
}
