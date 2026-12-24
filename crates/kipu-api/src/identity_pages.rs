// SPDX-License-Identifier: Apache-2.0
//! The settings page of the external sign-in: what is linked to the account, and the forms that
//! link and unlink it. The routes exist only when `[oidc]` is configured.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_meta::{Identity, Unlinked};
use kipu_web::account::FormNotice;
use kipu_web::identity::{continue_page, identity_page, IdentityView, LinkedIdentity};
use serde::Deserialize;

use crate::auth::{Auth, Principal};
use crate::csrf;
use crate::http::{html_response, html_with_optional_cookie};
use crate::oidc_accounts;
use crate::oidc_flow::{Flow, Purpose};
use crate::oidc_pages::{
    now, session_hash, start_flow, store_problem, with_cookie_lines, ExternalSignIn,
};
use crate::settings::{browser_principal, check_current, password_attempt, BrowserPost};
use crate::state::AppState;
const IDENTITY_PATH: &str = "/settings/identity";
/// Field name of the form-level banner on the identity page.
const IDENTITY_FIELD: &str = "identity";
const PASSWORD_FIELD: &str = "current_password";
const LINKED: &str = "Your sign-in is linked to this account.";
const UNLINKED: &str = "The sign-in is unlinked from this account.";
const LINK_REFUSED: &str =
    "That sign-in is already linked to an account, or this account already has a sign-in with the service.";
const NOT_LINKED: &str = "This account has no sign-in with the service.";
const NO_PASSWORD_UNLINK: &str =
    "Your account has no password, so this sign-in cannot be unlinked.";
const WRONG_PASSWORD: &str = "The current password is not right.";
const NO_ERRORS: &[(&str, &str)] = &[];

/// Query of `GET /settings/identity`: which notice a redirect asks to show.
#[derive(Deserialize)]
struct NoticeQuery {
    notice: Option<String>,
}

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/identity", get(identity_get))
        .route("/settings/identity/link", post(link_submit))
        .route("/settings/identity/unlink", post(unlink_submit))
}

/// `GET /settings/identity`: the linked sign-in, with the link or unlink form.
async fn identity_get(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<NoticeQuery>,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let notice = match query.notice.as_deref() {
        Some("linked") => FormNotice {
            success: Some(LINKED),
            errors: NO_ERRORS,
        },
        Some("refused") => FormNotice {
            success: None,
            errors: &[(IDENTITY_FIELD, LINK_REFUSED)],
        },
        _ => FormNotice {
            success: None,
            errors: NO_ERRORS,
        },
    };
    identity_html(
        &state,
        &runtime,
        &principal,
        &headers,
        StatusCode::OK,
        &notice,
    )
    .await
}

/// The settings page of the external sign-in, with `notice`, at `status`.
async fn identity_html(
    state: &AppState,
    runtime: &ExternalSignIn,
    principal: &Principal,
    headers: &HeaderMap,
    status: StatusCode,
    notice: &FormNotice<'_>,
) -> Response {
    let identities = match state.meta.list_identities(principal.account.id).await {
        Ok(identities) => identities,
        Err(err) => return store_problem(state, IDENTITY_PATH, headers, &err),
    };
    let linked = identities
        .iter()
        .find(|identity| identity.issuer == runtime.oidc.issuer)
        .map(linked_view);
    let view = IdentityView {
        service: &runtime.oidc.name,
        linked,
        has_password: !principal.account.password_hash.is_empty(),
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let viewer = principal.viewer(&csrf);
    let html = identity_page(&viewer, &view, notice).into_string();
    html_with_optional_cookie(status, html, set_cookie)
}

/// The identity as the settings page shows it.
fn linked_view(identity: &Identity) -> LinkedIdentity<'_> {
    LinkedIdentity {
        label: &identity.label,
        linked_at: &identity.linked_at,
        last_used_at: identity.last_used_at.as_deref(),
    }
}

/// `POST /settings/identity/link`: check the current password when there is one, then answer with
/// a page that sets the flow cookie and links to the service.
async fn link_submit(
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    post: BrowserPost,
) -> Response {
    match password_proves(&post).await {
        Ok(true) => {}
        Ok(false) => return wrong_password(&post, &runtime).await,
        Err(response) => return response,
    }
    let purpose = Purpose::Link {
        session: session_hash(&post.headers).unwrap_or_default(),
    };
    match start_flow(
        &runtime,
        Flow::start(IDENTITY_PATH.to_owned(), purpose, now()),
    )
    .await
    {
        Ok((url, cookie)) => continue_response(&post, &runtime, &url, &cookie),
        Err(answer) => answer,
    }
}

/// The page that follows a link form. It holds the one link to the service, and sets the flow
/// cookie together with the CSRF cookie when the page needs one.
fn continue_response(
    post: &BrowserPost,
    runtime: &ExternalSignIn,
    url: &str,
    cookie: &str,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(&post.headers);
    let viewer = post.principal.viewer(&csrf);
    let html = continue_page(&viewer, &runtime.oidc.name, url).into_string();
    let mut lines = vec![cookie.to_owned()];
    lines.extend(set_cookie);
    with_cookie_lines(html_response(StatusCode::OK, html), &lines)
}

/// `POST /settings/identity/unlink`: refused for an account without a password, and checks the
/// current password before the identity is removed.
async fn unlink_submit(
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    post: BrowserPost,
) -> Response {
    if post.principal.account.password_hash.is_empty() {
        let notice = FormNotice {
            success: None,
            errors: &[(IDENTITY_FIELD, NO_PASSWORD_UNLINK)],
        };
        return identity_html(
            &post.state,
            &runtime,
            &post.principal,
            &post.headers,
            StatusCode::UNPROCESSABLE_ENTITY,
            &notice,
        )
        .await;
    }
    match password_proves(&post).await {
        Ok(true) => {}
        Ok(false) => return wrong_password(&post, &runtime).await,
        Err(response) => return response,
    }
    let account = &post.principal.account;
    let outcome = oidc_accounts::unlink(&post.state, account, &runtime.oidc.issuer).await;
    let (status, success, error) = match outcome {
        Ok(Unlinked::Removed) => (StatusCode::OK, Some(UNLINKED), None),
        Ok(Unlinked::NotLinked) => (StatusCode::UNPROCESSABLE_ENTITY, None, Some(NOT_LINKED)),
        Ok(Unlinked::OnlySignIn) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some(NO_PASSWORD_UNLINK),
        ),
        Err(err) => return store_problem(&post.state, IDENTITY_PATH, &post.headers, &err),
    };
    let banner = error.map(|message| [(IDENTITY_FIELD, message)]);
    let notice = FormNotice {
        success,
        errors: banner.as_ref().map_or(NO_ERRORS, |list| &list[..]),
    };
    identity_html(
        &post.state,
        &runtime,
        &post.principal,
        &post.headers,
        status,
        &notice,
    )
    .await
}

/// Whether the current password in the form is right. An account without a password has none to
/// check, and the answer is `true`.
async fn password_proves(post: &BrowserPost) -> Result<bool, Response> {
    if post.principal.account.password_hash.is_empty() {
        return Ok(true);
    }
    let (key, now) = password_attempt(post)?;
    let current = post.fields.get(PASSWORD_FIELD).unwrap_or_default();
    Ok(
        check_current(&post.state, &post.principal, &key, now, current)
            .await
            .is_empty(),
    )
}

/// The settings page again, at 422, with the wrong current password named at its field.
async fn wrong_password(post: &BrowserPost, runtime: &ExternalSignIn) -> Response {
    let errors = [(PASSWORD_FIELD, WRONG_PASSWORD)];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    identity_html(
        &post.state,
        runtime,
        &post.principal,
        &post.headers,
        StatusCode::UNPROCESSABLE_ENTITY,
        &notice,
    )
    .await
}
