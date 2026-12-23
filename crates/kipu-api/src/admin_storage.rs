// SPDX-License-Identifier: Apache-2.0
//! The storage page of the administration: each configured backend with its probe result,
//! location and totals, plus any backend that only the database knows about. The probes run in
//! parallel and each one has a time limit, so one slow backend cannot hold up the page.

use std::future::Future;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::Extension;
use futures::future::join_all;
use kipu_meta::BackendTotals;
use kipu_storage::StorageError;
use kipu_web::admin_storage::{storage_page, BackendRow, BackendState};

use crate::admin::admin_principal;
use crate::auth::Auth;
use crate::config::StorageKind;
use crate::csrf;
use crate::http::html_with_optional_cookie;
use crate::s3_settings::S3Settings;
use crate::settings::store_failure;
use crate::state::AppState;

/// Longest wait for one backend's probe.
const PROBE_LIMIT: Duration = Duration::from_secs(5);
/// The fixed reasons shown for an unavailable backend. The full error is only logged.
const TIMED_OUT: &str = "Did not answer within 5 seconds.";
const UNREADABLE: &str = "The storage directory cannot be read.";
const REFUSED: &str = "The backend did not accept the request.";
const UNKNOWN: &str = "The backend could not be checked.";

/// A backend as the page lists it. The rows borrow from these values.
struct Listed {
    name: String,
    kind: &'static str,
    location: String,
    state: BackendState<'static>,
    files: u64,
    bytes: u64,
    models: u64,
}

/// `GET /admin/storage`: the configured backends with their state and totals.
pub(crate) async fn storage(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match admin_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let totals = match state.meta.backend_totals().await {
        Ok(totals) => totals,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let probes = probe_all(&state, PROBE_LIMIT).await;
    let listed = listed_backends(&state, probes, &totals);
    let rows: Vec<BackendRow<'_>> = listed.iter().map(row_of).collect();
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let html = storage_page(&principal.viewer(&csrf), &rows).into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}

/// Probe every configured backend at the same time, each one within `limit`.
async fn probe_all(state: &AppState, limit: Duration) -> Vec<(String, BackendState<'static>)> {
    join_all(state.blobs.iter().map(|(name, store)| async move {
        let outcome = probe_one(name, store.probe(), limit).await;
        (name.to_owned(), outcome)
    }))
    .await
}

/// The state of one backend from its probe, which gives up after `limit`. The page gets a fixed
/// sentence for a failure; the error itself is logged with the backend name.
async fn probe_one(
    name: &str,
    probe: impl Future<Output = kipu_storage::Result<()>>,
    limit: Duration,
) -> BackendState<'static> {
    match tokio::time::timeout(limit, probe).await {
        Ok(Ok(())) => BackendState::Available,
        Ok(Err(err)) => {
            tracing::warn!(storage = name, error = %err, "storage backend probe failed");
            BackendState::Unavailable(reason_of(&err))
        }
        Err(_) => {
            tracing::warn!(storage = name, "storage backend probe timed out");
            BackendState::Unavailable(TIMED_OUT)
        }
    }
}

/// The fixed sentence for a probe error, chosen by its kind.
fn reason_of(err: &StorageError) -> &'static str {
    match err {
        StorageError::Io(_) => UNREADABLE,
        StorageError::Backend(_) => REFUSED,
        _ => UNKNOWN,
    }
}

/// Every configured backend with its probe and totals, then each backend that only the database
/// knows about, marked as not configured.
fn listed_backends(
    state: &AppState,
    probes: Vec<(String, BackendState<'static>)>,
    totals: &[BackendTotals],
) -> Vec<Listed> {
    let mut listed: Vec<Listed> = probes
        .into_iter()
        .map(|(name, backend_state)| {
            let (kind, location) = describe(state, &name);
            let found = totals.iter().find(|t| t.backend == name);
            Listed {
                kind,
                location,
                state: backend_state,
                files: found.map_or(0, |t| t.blobs),
                bytes: found.map_or(0, |t| t.bytes),
                models: found.map_or(0, |t| t.repos),
                name,
            }
        })
        .collect();
    listed.extend(
        totals
            .iter()
            .filter(|t| state.blobs.get(&t.backend).is_none())
            .map(|t| Listed {
                name: t.backend.clone(),
                kind: "",
                location: String::new(),
                state: BackendState::NotConfigured,
                files: t.blobs,
                bytes: t.bytes,
                models: t.repos,
            }),
    );
    listed
}

/// The kind and the location of a configured backend. Credentials are never part of a location.
fn describe(state: &AppState, name: &str) -> (&'static str, String) {
    match state.config.storage.get(name) {
        Some(StorageKind::Local { root }) => ("local", root.display().to_string()),
        Some(StorageKind::S3(settings)) => ("s3", s3_location(settings)),
        None => ("", String::new()),
    }
}

/// `endpoint/bucket`, with the key prefix after it when there is one.
fn s3_location(settings: &S3Settings) -> String {
    let base = format!(
        "{}/{}",
        settings.endpoint.trim_end_matches('/'),
        settings.bucket
    );
    if settings.prefix.is_empty() {
        base
    } else {
        format!("{base}/{}", settings.prefix)
    }
}

/// The row the page renders for one listed backend.
fn row_of(backend: &Listed) -> BackendRow<'_> {
    BackendRow {
        name: &backend.name,
        kind: backend.kind,
        location: &backend.location,
        state: backend.state,
        files: backend.files,
        bytes: backend.bytes,
        models: backend.models,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::future::pending;

    use axum::http::{header, StatusCode};
    use kipu_core::Visibility;
    use kipu_meta::NewRepo;
    use tempfile::TempDir;

    use super::*;
    use crate::auth_tests::{account_id, add_grace, get_with, make_token, WithHeader};
    use crate::settings_tests::session_for;
    use crate::tests::{
        complete_setup, fixture, fixture_with_config, send, text_of, Fixture, HTML, PASSWORD,
    };
    use crate::transfer_tests::FAR_FUTURE;

    const LIMIT: Duration = Duration::from_secs(5);

    /// A fixture with `ada` as administrator and a second local backend called `archive`. The
    /// returned directory is that backend and must outlive the test.
    async fn two_backends() -> (Fixture, TempDir) {
        let archive = TempDir::new().unwrap();
        let root = archive.path().to_path_buf();
        let fx = fixture_with_config(move |config| {
            config
                .storage
                .insert("archive".to_owned(), StorageKind::Local { root });
        })
        .await;
        complete_setup(&fx, "ada", PASSWORD).await;
        (fx, archive)
    }

    /// The status and body of the storage page for a browser session.
    async fn page_of(fx: &Fixture, cookie: &str) -> (StatusCode, String) {
        let response = send(
            &fx.app,
            get_with("/admin/storage", Some(cookie), Some(HTML)),
        )
        .await;
        let status = response.status();
        (status, text_of(response).await)
    }

    #[tokio::test]
    async fn a_probe_that_never_answers_is_unavailable_after_the_limit() {
        let state = probe_one(
            "slow",
            pending::<kipu_storage::Result<()>>(),
            Duration::from_millis(10),
        )
        .await;
        assert_eq!(state, BackendState::Unavailable(TIMED_OUT));
    }

    #[tokio::test]
    async fn a_failed_probe_shows_a_fixed_sentence_and_never_the_error() {
        let io = std::io::Error::other("/var/lib/secret-location");
        let state = probe_one("a", async { Err(StorageError::Io(io)) }, LIMIT).await;
        assert_eq!(state, BackendState::Unavailable(UNREADABLE));
        let url = "https://s3.example/models?X-Amz-Signature=abc";
        let backend = StorageError::Backend(format!("refused {url}"));
        let state = probe_one("b", async { Err(backend) }, LIMIT).await;
        assert_eq!(state, BackendState::Unavailable(REFUSED));
        assert!(!format!("{state:?}").contains("Signature"));
    }

    #[tokio::test]
    async fn a_healthy_probe_is_available() {
        let state = probe_one("ok", async { Ok(()) }, LIMIT).await;
        assert_eq!(state, BackendState::Available);
    }

    #[tokio::test]
    async fn the_administrator_sees_each_configured_backend_as_available() {
        let (fx, _archive) = two_backends().await;
        let cookie = session_for(&fx, "ada", PASSWORD).await;
        let (status, body) = page_of(&fx, &cookie).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<span>Available</span>"), "{body}");
        assert_eq!(body.matches("<span>Available</span>").count(), 2, "{body}");
        assert!(
            body.contains("default") && body.contains("archive"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn a_backend_only_the_database_knows_is_not_configured() {
        let (fx, _archive) = two_backends().await;
        let new = NewRepo {
            namespace: "ada".to_owned(),
            name: "old".to_owned(),
            visibility: Visibility::Private,
            storage_backend: "gone".to_owned(),
        };
        fx.state.meta.create_repo(new).await.unwrap();
        let cookie = session_for(&fx, "ada", PASSWORD).await;
        let (_, body) = page_of(&fx, &cookie).await;
        assert!(body.contains("Not configured"), "{body}");
        assert!(body.contains("gone"), "{body}");
    }

    #[tokio::test]
    async fn a_backend_whose_directory_is_gone_is_unavailable() {
        let (fx, archive) = two_backends().await;
        fs::remove_dir_all(archive.path()).unwrap();
        let cookie = session_for(&fx, "ada", PASSWORD).await;
        let (status, body) = page_of(&fx, &cookie).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains(UNREADABLE), "{body}");
    }

    #[tokio::test]
    async fn a_member_is_refused_and_an_anonymous_visitor_is_sent_to_sign_in() {
        let (fx, _archive) = two_backends().await;
        add_grace(&fx).await;
        let member = session_for(&fx, "grace", PASSWORD).await;
        let refused = send(
            &fx.app,
            get_with("/admin/storage", Some(&member), Some(HTML)),
        )
        .await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN);
        let anonymous = send(&fx.app, get_with("/admin/storage", None, Some(HTML))).await;
        assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn an_api_token_does_not_open_the_storage_page() {
        let (fx, _archive) = two_backends().await;
        let id = account_id(&fx, "ada").await;
        let token = make_token(&fx, &id.to_string(), &["models:write"], FAR_FUTURE).await;
        let bearer = format!("Bearer {token}");
        let request =
            get_with("/admin/storage", None, Some(HTML)).map_header(header::AUTHORIZATION, &bearer);
        let response = send(&fx.app, request).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn the_page_is_not_cached() {
        let fx = fixture().await;
        complete_setup(&fx, "ada", PASSWORD).await;
        let cookie = session_for(&fx, "ada", PASSWORD).await;
        let response = send(
            &fx.app,
            get_with("/admin/storage", Some(&cookie), Some(HTML)),
        )
        .await;
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
}
