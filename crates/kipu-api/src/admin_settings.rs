// SPDX-License-Identifier: Apache-2.0
//! `POST /admin/settings`: whether visitors may browse without signing in, and the visibility of
//! new models. The form is on the overview page.

use axum::response::Response;
use kipu_core::Visibility;
use serde_json::json;

use crate::admin::require_admin;
use crate::auth::Principal;
use crate::http::{respond_problem, see_other_with_cookies};
use crate::instance_access::InstanceAccess;
use crate::models::CREATABLE;
use crate::problem::ProblemKind;
use crate::settings::{audit, store_failure, BrowserPost};
use crate::state::AppState;

const CHANGED_ACTION: &str = "instance.access";
const SAVED_PATH: &str = "/admin?saved=1";
const VISIBILITY_DETAIL: &str = "Choose public, view_only, internal or private.";

/// `POST /admin/settings`. An unticked box is not sent, so a form without `anonymous_access`
/// turns anonymous browsing off. The visibility is always sent, and a form without it is refused.
pub(crate) async fn save(post: BrowserPost) -> Response {
    let post = match require_admin(post) {
        Ok(post) => post,
        Err(response) => return response,
    };
    let Some(default_visibility) = post.fields.get("default_visibility").and_then(creatable) else {
        return respond_problem(
            &post.state,
            post.uri.path(),
            &post.headers,
            ProblemKind::InvalidRequest,
            VISIBILITY_DETAIL,
        );
    };
    let wanted = InstanceAccess {
        anonymous: post.fields.get("anonymous_access").is_some(),
        default_visibility,
    };
    match change(&post.state, &post.principal, wanted).await {
        Ok(()) => see_other_with_cookies(SAVED_PATH, &[]),
        Err(err) => store_failure(&post.state, &post.uri, &post.headers, &err),
    }
}

/// The level that `text` names, when a model can be created with it.
fn creatable(text: &str) -> Option<Visibility> {
    text.parse().ok().filter(|level| CREATABLE.contains(level))
}

/// Store the settings and record them, unless nothing changes.
async fn change(
    state: &AppState,
    principal: &Principal,
    wanted: InstanceAccess,
) -> Result<(), kipu_meta::MetaError> {
    let meta = state.meta.as_ref();
    if InstanceAccess::load(meta).await? == wanted {
        return Ok(());
    }
    wanted.store(meta).await?;
    let detail = json!({
        "anonymous_access": wanted.anonymous,
        "default_visibility": wanted.default_visibility.as_str(),
    });
    let actor = principal.account.id.to_string();
    let target = "instance".to_owned();
    if let Err(err) = audit(state, &actor, CHANGED_ACTION, target, detail.to_string()).await {
        tracing::error!(error = %err, action = CHANGED_ACTION, "audit write failed");
    }
    Ok(())
}
