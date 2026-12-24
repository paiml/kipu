// SPDX-License-Identifier: Apache-2.0
//! `POST /admin/users/{handle}/access`: suspending an account and letting it in again. A
//! suspension ends every session of the account and deletes every API token of it.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use kipu_core::timestamp;
use kipu_meta::{Account, MetaError, Suspension};
use serde_json::json;

use crate::admin::{record, require_admin};
use crate::admin_roles::{role_refused, role_target, LAST_ADMIN, NO_SUCH_USER};
use crate::http::see_other_with_cookies;
use crate::settings::{store_failure, BrowserPost};

const OWN_ACCESS: &str = "You cannot suspend yourself. Ask another administrator.";
const BAD_VALUE: &str = "Choose whether to suspend the account or let it in again.";

/// Suspend (`access=0`) an account or let it in again (`access=1`). Nobody suspends themselves,
/// and the last administrator cannot be suspended.
pub(crate) async fn change_access(Path(handle): Path<String>, post: BrowserPost) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let (state, principal, headers) = (&post.state, &post.principal, &post.headers);
    let refused = |status, message| role_refused(state, principal, headers, status, message);
    let allow = match post.fields.get("access") {
        Some("1") => true,
        Some("0") => false,
        _ => return refused(StatusCode::UNPROCESSABLE_ENTITY, BAD_VALUE).await,
    };
    let place = (&post.uri, headers);
    let target = match role_target(state, principal, place, &handle, OWN_ACCESS).await {
        Ok(target) => target,
        Err(response) => return response,
    };
    let outcome = if allow {
        let_in(&post, &target).await
    } else {
        suspend(&post, &target).await
    };
    match outcome {
        Ok(Suspension::LastAdmin) => refused(StatusCode::CONFLICT, LAST_ADMIN).await,
        Ok(Suspension::NotFound) => refused(StatusCode::NOT_FOUND, NO_SUCH_USER).await,
        Ok(Suspension::Suspended | Suspension::Unchanged) => {
            see_other_with_cookies(&format!("/admin/users?access={}", target.handle), &[])
        }
        Err(err) => store_failure(state, &post.uri, headers, &err),
    }
}

async fn suspend(post: &BrowserPost, target: &Account) -> Result<Suspension, MetaError> {
    let now = timestamp::now_rfc3339();
    let outcome = post.state.meta.suspend_account(target.id, &now).await?;
    if outcome == Suspension::Suspended {
        note(post, "user.suspend", target).await;
    }
    Ok(outcome)
}

async fn let_in(post: &BrowserPost, target: &Account) -> Result<Suspension, MetaError> {
    let now = timestamp::now_rfc3339();
    if post
        .state
        .meta
        .restore_account(target.id, None, &now)
        .await?
    {
        note(post, "user.unsuspend", target).await;
    }
    Ok(Suspension::Unchanged)
}

/// Write the audit event of a change.
async fn note(post: &BrowserPost, action: &str, target: &Account) {
    let detail = json!({"handle": target.handle}).to_string();
    record(&post.state, &post.principal, action, target.id, detail).await;
}
