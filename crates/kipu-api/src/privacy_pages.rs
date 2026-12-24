// SPDX-License-Identifier: Apache-2.0
//! The "Your data" pages of a signed-in browser: `GET /settings/privacy`, the JSON download, and
//! the erase form. Every answer is `Cache-Control: no-store`. The erase form asks for the current
//! password and for the handle typed again, and counts wrong passwords in the throttle that the
//! password form uses.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_core::timestamp;
use kipu_meta::{EraseBlocker, EraseOutcome, MetaError};
use kipu_web::account::FormNotice;
use kipu_web::privacy::{erased_page, privacy_page, Blocker, EraseForm};

use crate::auth::{Auth, Principal};
use crate::csrf;
use crate::http::html_with_optional_cookie;
use crate::personal_data::{erase, export_response};
use crate::session;
use crate::settings::{
    browser_principal, check_current, no_store, page_not_found, password_attempt, store_failure,
    BrowserPost,
};
use crate::state::AppState;
use crate::tokens::Fields;

/// Shown when the typed handle is not the account's handle.
const HANDLE_MISMATCH: &str = "Type your handle exactly as it is shown on your profile.";
/// Shown as a banner when a blocker appeared between the page and the form.
const BLOCKED_NOTICE: &str =
    "Your account cannot be erased yet. Settle the items listed on this page first.";
/// Shown when the account no longer exists.
const GONE_DETAIL: &str = "This account no longer exists.";
/// The field name of the password error.
const PASSWORD_FIELD: &str = "current_password";
/// The field name of the handle error.
const HANDLE_FIELD: &str = "confirm_handle";
/// Field name for banner messages that match no field.
const BANNER: &str = "erase";
/// Shown when an account without a password asks to erase itself with an old session.
const SIGN_IN_AGAIN: &str = "Sign in again first, then delete the account.";
/// How old a session may be, in seconds, and still erase an account that has no password.
const RECENT_SIGN_IN_SECONDS: i64 = 15 * 60;

/// The personal data routes.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/privacy", get(own_page))
        .route("/settings/privacy/export", get(export_download))
        .route("/settings/privacy/erase", post(erase_submit))
        .layer(from_fn(no_store))
}

/// `GET /settings/privacy`: what is stored, the download, and the erase form when nothing blocks it.
async fn own_page(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let blockers = match state.meta.erase_blockers(principal.account.id).await {
        Ok(blockers) => blockers,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let shown = Shown {
        blockers: &blockers,
        ..Shown::default()
    };
    own_response(&principal, &headers, StatusCode::OK, &shown)
}

/// `GET /settings/privacy/export`: the JSON download of the signed-in account.
async fn export_download(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let id = principal.account.id;
    match export_response(&state, id, &id.to_string()).await {
        Ok(Some(response)) => response,
        Ok(None) => page_not_found(&state, &uri, &headers, GONE_DETAIL),
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// `POST /settings/privacy/erase`: checks the password and the typed handle, then erases the
/// account. Wrong values answer 422 with the page. A blocker answers 409 with the blockers.
async fn erase_submit(post: BrowserPost) -> Response {
    let (key, now) = match password_attempt(&post) {
        Ok(attempt) => attempt,
        Err(response) => return response,
    };
    let (state, principal, fields) = (post.state, post.principal, post.fields);
    let (uri, headers) = (post.uri, post.headers);
    let blockers = match state.meta.erase_blockers(principal.account.id).await {
        Ok(blockers) => blockers,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    if !blockers.is_empty() {
        return blocked_response(&principal, &headers, &blockers);
    }
    let errors = match form_errors(&state, &principal, &headers, &fields, (key.as_str(), now)).await
    {
        Ok(errors) => errors,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    if !errors.is_empty() {
        let shown = Shown {
            blockers: &[],
            errors: &errors,
            typed: fields.get(HANDLE_FIELD).unwrap_or_default(),
        };
        return own_response(
            &principal,
            &headers,
            StatusCode::UNPROCESSABLE_ENTITY,
            &shown,
        );
    }
    let actor = principal.account.id.to_string();
    match erase(&state, principal.account.id, &actor).await {
        Ok(EraseOutcome::Erased(_)) => erased_response(&state),
        Ok(EraseOutcome::Blocked(blockers)) => blocked_response(&principal, &headers, &blockers),
        Ok(EraseOutcome::NotFound) => page_not_found(&state, &uri, &headers, GONE_DETAIL),
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// The field errors of the erase form. An account with a password must give the current one; an
/// account without a password must have signed in within the last 15 minutes. Either way the typed
/// handle must be the account's handle, compared ignoring case.
async fn form_errors(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    fields: &Fields,
    (key, now): (&str, u64),
) -> Result<Vec<(&'static str, &'static str)>, MetaError> {
    let mut errors = if principal.account.password_hash.is_empty() {
        recent_sign_in_errors(state, headers).await?
    } else {
        let password = fields.get(PASSWORD_FIELD).unwrap_or_default();
        check_current(state, principal, key, now, password)
            .await
            .iter()
            .map(|error| (error.field, error.message))
            .collect()
    };
    let typed = fields.get(HANDLE_FIELD).unwrap_or_default();
    if !typed.trim().eq_ignore_ascii_case(&principal.account.handle) {
        errors.push((HANDLE_FIELD, HANDLE_MISMATCH));
    }
    Ok(errors)
}

/// The error for an account without a password unless the session of this request was made in
/// the last 15 minutes. A request without a live session gets the same error.
async fn recent_sign_in_errors(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Vec<(&'static str, &'static str)>, MetaError> {
    let now = timestamp::now_rfc3339();
    let Some(value) = session::from_headers(headers) else {
        return Ok(vec![(BANNER, SIGN_IN_AGAIN)]);
    };
    let live = state
        .meta
        .get_live_session(&session::hash_cookie_value(&value), &now)
        .await?;
    let recent = live.is_some_and(|stored| is_recent(&stored.created_at, &now));
    Ok(if recent {
        Vec::new()
    } else {
        vec![(BANNER, SIGN_IN_AGAIN)]
    })
}

/// Whether a session made at `created_at` is at most 15 minutes old at `now`. Both are canonical
/// UTC timestamps. A session made after `now`, or one whose time cannot be read, is not recent.
#[must_use]
pub(crate) fn is_recent(created_at: &str, now: &str) -> bool {
    created_at <= now
        && session::plus_seconds(created_at, RECENT_SIGN_IN_SECONDS)
            .is_some_and(|limit| limit.as_str() >= now)
}

/// What the page shows beyond its frame.
#[derive(Default)]
pub(crate) struct Shown<'a> {
    pub(crate) blockers: &'a [EraseBlocker],
    pub(crate) errors: &'a [(&'a str, &'a str)],
    /// The handle that was typed into a refused form.
    pub(crate) typed: &'a str,
}

impl Shown<'_> {
    /// The erasure part of the page. `views` are the blockers as the page takes them.
    pub(crate) fn form<'v>(&'v self, views: &'v [Blocker<'v>]) -> EraseForm<'v> {
        EraseForm {
            blockers: views,
            typed: self.typed,
            notice: FormNotice {
                success: None,
                errors: self.errors,
            },
            no_password: false,
        }
    }
}

/// The 409 with everything that has to be settled first.
fn blocked_response(
    principal: &Principal,
    headers: &HeaderMap,
    blockers: &[EraseBlocker],
) -> Response {
    let shown = Shown {
        blockers,
        errors: &[(BANNER, BLOCKED_NOTICE)],
        typed: "",
    };
    own_response(principal, headers, StatusCode::CONFLICT, &shown)
}

/// The page for `principal` with the given status, blockers and form errors. The CSRF value is
/// minted when the request has none, and its cookie is set on the response.
fn own_response(
    principal: &Principal,
    headers: &HeaderMap,
    status: StatusCode,
    shown: &Shown<'_>,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let viewer = principal.viewer(&csrf);
    let views = blocker_views(shown.blockers);
    let mut form = shown.form(&views);
    form.no_password = principal.account.password_hash.is_empty();
    let html = privacy_page(&viewer, &form).into_string();
    html_with_optional_cookie(status, html, set_cookie)
}

/// The confirmation page after an erasure. The session cookie is cleared.
fn erased_response(state: &AppState) -> Response {
    let secure = session::secure_for(&state.config.server.base_url);
    html_with_optional_cookie(
        StatusCode::OK,
        erased_page().into_string(),
        Some(session::clear_cookie(secure)),
    )
}

/// The blockers as the page shows them, borrowing the lists of the store's values.
pub(crate) fn blocker_views(blockers: &[EraseBlocker]) -> Vec<Blocker<'_>> {
    blockers
        .iter()
        .map(|blocker| match blocker {
            EraseBlocker::OwnsModels(models) => Blocker::OwnsModels(models.as_slice()),
            EraseBlocker::LastOwner(orgs) => Blocker::LastOwner(orgs.as_slice()),
            EraseBlocker::LastAdmin => Blocker::LastAdmin,
        })
        .collect()
}
