// SPDX-License-Identifier: Apache-2.0
//! `POST /admin/users/{handle}/admin`: granting and removing the instance administrator role.
//! Nobody changes their own role, and the last administrator keeps it.

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use kipu_meta::{Account, AccountState, AdminChange, MetaError};
use kipu_web::account::FormNotice;
use kipu_web::admin::NewUserValues;
use serde_json::json;

use crate::admin::{record, require_admin, users_response, USER_LIMIT};
use crate::auth::Principal;
use crate::http::see_other_with_cookies;
use crate::settings::{store_failure, BrowserPost};
use crate::state::AppState;

const OWN_ROLE: &str = "You cannot change your own role. Ask another administrator.";
pub(crate) const LAST_ADMIN: &str = "An instance needs at least one administrator.";
pub(crate) const NO_SUCH_USER: &str = "There is no such user.";

/// `POST /admin/users/{handle}/admin`: grant (`admin=1`) or take away (`admin=0`) the
/// administrator role. Nobody changes their own role, and the last administrator keeps it.
pub(crate) async fn change_role(Path(handle): Path<String>, post: BrowserPost) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let Some(grant) = role_value(&post) else {
        return bad_role_value(&post).await;
    };
    let BrowserPost {
        state,
        principal,
        uri,
        headers,
        ..
    } = post;
    let target = match role_target(&state, &principal, (&uri, &headers), &handle, OWN_ROLE).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    match state.meta.set_instance_admin(target.id, grant).await {
        Ok(change) => match role_refusal(change) {
            Some((status, message)) => {
                role_refused(&state, &principal, &headers, status, message).await
            }
            None => finish_role(&state, &principal, &target, grant, change).await,
        },
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// What the form asked for: `Some(true)` to grant, `Some(false)` to remove, `None` otherwise.
fn role_value(post: &BrowserPost) -> Option<bool> {
    match post.fields.get("admin") {
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    }
}

/// The refusal a store answer stands for, or `None` when the change went through.
fn role_refusal(change: AdminChange) -> Option<(StatusCode, &'static str)> {
    match change {
        AdminChange::LastAdmin => Some((StatusCode::CONFLICT, LAST_ADMIN)),
        AdminChange::NotFound => Some((StatusCode::NOT_FOUND, NO_SUCH_USER)),
        AdminChange::Changed | AdminChange::Unchanged => None,
    }
}

/// The account a change is about, or the page that says why it cannot be. `own` is what somebody
/// is told who names their own account.
pub(crate) async fn role_target(
    state: &AppState,
    principal: &Principal,
    (uri, headers): (&Uri, &HeaderMap),
    handle: &str,
    own: &'static str,
) -> Result<Account, Response> {
    let found = match state.meta.get_account_by_handle(handle).await {
        Ok(found) => found,
        Err(MetaError::Invalid(_)) => None,
        Err(err) => {
            return Err(store_failure(state, uri, headers, &err));
        }
    };
    match found.filter(|account| account.state != AccountState::Erased) {
        None => Err(role_refused(
            state,
            principal,
            headers,
            StatusCode::NOT_FOUND,
            NO_SUCH_USER,
        )
        .await),
        Some(target) if target.id == principal.account.id => {
            Err(role_refused(state, principal, headers, StatusCode::FORBIDDEN, own).await)
        }
        Some(target) => Ok(target),
    }
}

/// Record a change and go back to the list.
async fn finish_role(
    state: &AppState,
    principal: &Principal,
    target: &Account,
    grant: bool,
    change: AdminChange,
) -> Response {
    if change == AdminChange::Changed {
        let action = if grant {
            "user.grant_admin"
        } else {
            "user.revoke_admin"
        };
        let detail = json!({"handle": target.handle}).to_string();
        record(state, principal, action, target.id, detail).await;
    }
    see_other_with_cookies(&format!("/admin/users?changed={}", target.handle), &[])
}

/// A role change that does not say grant or remove: refused, not read as a removal.
async fn bad_role_value(post: &BrowserPost) -> Response {
    role_refused(
        &post.state,
        &post.principal,
        &post.headers,
        StatusCode::UNPROCESSABLE_ENTITY,
        "Choose whether to grant or remove the administrator role.",
    )
    .await
}

/// The users page with a refusal that names no form field.
pub(crate) async fn role_refused(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    status: StatusCode,
    message: &'static str,
) -> Response {
    let accounts = state
        .meta
        .list_accounts(USER_LIMIT)
        .await
        .unwrap_or_default();
    let errors = [("role", message)];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    users_response(
        principal,
        headers,
        (status, &accounts),
        &NewUserValues::default(),
        &notice,
    )
}
