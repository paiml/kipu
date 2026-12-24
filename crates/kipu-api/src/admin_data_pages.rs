// SPDX-License-Identifier: Apache-2.0
//! The administrator's personal data pages for one other account: what is stored about it, its
//! JSON export and its erasure. They are reached from the users page. The administrator's own
//! account is sent to the self-service page instead, and an unknown handle is a 404.

use axum::extract::{FromRequestParts, Path};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use kipu_meta::{Account, AccountState, EraseOutcome};
use kipu_web::privacy::account_data_page;

use crate::admin::{admin_principal, require_admin};
use crate::auth::Principal;
use crate::csrf;
use crate::http::{html_with_optional_cookie, see_other_with_cookies};
use crate::org_page_parts::PageRequest;
use crate::personal_data;
use crate::privacy_pages::{blocker_views, Shown};
use crate::settings::{page_not_found, store_failure, BrowserPost};
use crate::state::AppState;

/// Where an administrator is sent for their own account.
const SELF_PAGE: &str = "/settings/privacy";
/// The users page after an erasure.
const ERASED_LIST: &str = "/admin/users?erased=1";
const NO_SUCH_USER: &str = "There is no such user.";
const CONFIRM_FIELD: &str = "confirm_handle";
const CONFIRM_MESSAGE: &str = "Type the handle of this account to confirm the erasure.";
const BLOCKED_FIELD: &str = "erase";
const BLOCKED_MESSAGE: &str = "Settle the items listed above before this account can be erased.";

/// An administrator's request about another account, whose handle is in the path.
pub(crate) struct Viewed {
    page: PageRequest,
    principal: Principal,
    target: Account,
}

impl FromRequestParts<AppState> for Viewed {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let Path(handle) = Path::<String>::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let Ok(page) = PageRequest::from_request_parts(parts, state).await;
        let principal = admin_principal(&page.state, &page.auth, &page.uri, &page.headers)?;
        let at = (&page.uri, &page.headers);
        let target = subject(&page.state, &principal, at, &handle).await?;
        Ok(Self {
            page,
            principal,
            target,
        })
    }
}

/// `GET /admin/users/{handle}/data`: what is stored about the account, with its download and its
/// erasure. The erasure is a form only when nothing blocks it.
pub(crate) async fn data_page(viewed: Viewed) -> Response {
    let Viewed {
        page,
        principal,
        target,
    } = viewed;
    match page.state.meta.erase_blockers(target.id).await {
        Ok(blockers) => {
            let shown = Shown {
                blockers: &blockers,
                ..Shown::default()
            };
            data_response(&principal, &page.headers, StatusCode::OK, &target, &shown)
        }
        Err(err) => store_failure(&page.state, &page.uri, &page.headers, &err),
    }
}

/// `GET /admin/users/{handle}/data/export`: the account's data as a JSON attachment. The
/// download is audited with the administrator as the actor.
pub(crate) async fn export_data(viewed: Viewed) -> Response {
    let page = &viewed.page;
    let actor = viewed.principal.account.id.to_string();
    match personal_data::export_response(&page.state, viewed.target.id, &actor).await {
        Ok(Some(response)) => response,
        Ok(None) => page_not_found(&page.state, &page.uri, &page.headers, NO_SUCH_USER),
        Err(err) => store_failure(&page.state, &page.uri, &page.headers, &err),
    }
}

/// `POST /admin/users/{handle}/data/erase`: erase the account after the typed handle matches.
/// A wrong handle answers 422 with the page; a blocker answers 409 with the page; success goes to
/// the users list with a notice. The audit event names the administrator as the actor.
pub(crate) async fn erase_data(Path(handle): Path<String>, post: BrowserPost) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let at = (&post.uri, &post.headers);
    let target = match subject(&post.state, &post.principal, at, &handle).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let typed = post.fields.get(CONFIRM_FIELD).unwrap_or_default();
    if !typed.trim().eq_ignore_ascii_case(&target.handle) {
        return refused_erasure(&post, &target, typed).await;
    }
    let actor = post.principal.account.id.to_string();
    match personal_data::erase(&post.state, target.id, &actor).await {
        Ok(EraseOutcome::Erased(_)) => see_other_with_cookies(ERASED_LIST, &[]),
        Ok(EraseOutcome::Blocked(blockers)) => {
            let shown = Shown {
                blockers: &blockers,
                errors: &[(BLOCKED_FIELD, BLOCKED_MESSAGE)],
                typed: "",
            };
            let conflict = StatusCode::CONFLICT;
            data_response(&post.principal, &post.headers, conflict, &target, &shown)
        }
        Ok(EraseOutcome::NotFound) => {
            page_not_found(&post.state, &post.uri, &post.headers, NO_SUCH_USER)
        }
        Err(err) => store_failure(&post.state, &post.uri, &post.headers, &err),
    }
}

/// The account a data route is about. An unknown handle and an erased account are a 404, and the
/// administrator's own account is sent to the self-service page.
async fn subject(
    state: &AppState,
    principal: &Principal,
    (uri, headers): (&Uri, &HeaderMap),
    handle: &str,
) -> Result<Account, Response> {
    let found = match state.meta.get_account_by_handle(handle).await {
        Ok(found) => found,
        Err(kipu_meta::MetaError::Invalid(_)) => None,
        Err(err) => return Err(store_failure(state, uri, headers, &err)),
    };
    match found {
        None => Err(page_not_found(state, uri, headers, NO_SUCH_USER)),
        Some(account) if account.state == AccountState::Erased => {
            Err(page_not_found(state, uri, headers, NO_SUCH_USER))
        }
        Some(account) if account.id == principal.account.id => {
            Err(see_other_with_cookies(SELF_PAGE, &[]))
        }
        Some(account) => Ok(account),
    }
}

/// The page again after a form was refused for its values: 422 with the handle field marked.
async fn refused_erasure(post: &BrowserPost, target: &Account, typed: &str) -> Response {
    match post.state.meta.erase_blockers(target.id).await {
        Ok(blockers) => {
            let shown = Shown {
                blockers: &blockers,
                errors: &[(CONFIRM_FIELD, CONFIRM_MESSAGE)],
                typed,
            };
            let unprocessable = StatusCode::UNPROCESSABLE_ENTITY;
            data_response(
                &post.principal,
                &post.headers,
                unprocessable,
                target,
                &shown,
            )
        }
        Err(err) => store_failure(&post.state, &post.uri, &post.headers, &err),
    }
}

/// The data page of `target` with `status`.
fn data_response(
    principal: &Principal,
    headers: &HeaderMap,
    status: StatusCode,
    target: &Account,
    shown: &Shown<'_>,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let views = blocker_views(shown.blockers);
    let viewer = principal.viewer(&csrf);
    let html = account_data_page(&viewer, &target.handle, &shown.form(&views)).into_string();
    html_with_optional_cookie(status, html, set_cookie)
}
