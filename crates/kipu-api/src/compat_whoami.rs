// SPDX-License-Identifier: Apache-2.0
//! `whoami-v2` of the Hugging Face compatibility layer: who the credential of the request belongs
//! to, which the clients ask before they use a token.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::{timestamp, Digest, OrgRole};
use serde_json::{json, Value};

use crate::auth::{Auth, Credential, Principal};
use crate::compat::{hf_date, store_error, HfError};
use crate::compat_info::answer;
use crate::state::AppState;

const SIGN_IN: &str = "Sign in, or send a valid API token with the request.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new().route("/api/whoami-v2", get(whoami))
}

/// `GET /api/whoami-v2`: the signed-in account, its organizations and the token that was used.
async fn whoami(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    headers: HeaderMap,
) -> Response {
    let Some(principal) = auth.0.as_ref() else {
        return HfError::new(StatusCode::UNAUTHORIZED, "Unauthorized", SIGN_IN).into_response();
    };
    answer(whoami_of(&state, principal, &headers).await.map(Json))
}

/// The `whoami-v2` answer of a signed-in caller. The email is the caller's own, so it is shown.
async fn whoami_of(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
) -> Result<Value, HfError> {
    let account = &principal.account;
    let mut body = json!({
        "type": "user",
        "id": account.id.to_string(),
        "name": account.handle,
        "fullname": account.display_name,
        "email": account.email,
        "isPro": false,
        "orgs": orgs_json(state, principal).await?,
    });
    if let Credential::Token { scopes, .. } = &principal.credential {
        body["auth"] = json!({
            "type": "access_token",
            "accessToken": token_json(state, headers, scopes).await?,
        });
    }
    Ok(body)
}

/// The organizations of the caller, with the role it has in each.
async fn orgs_json(state: &AppState, principal: &Principal) -> Result<Vec<Value>, HfError> {
    let mut orgs = Vec::new();
    for (handle, role) in &principal.grants.orgs {
        let Some(org) = state
            .meta
            .get_org(handle)
            .await
            .map_err(|e| store_error(&e))?
        else {
            continue;
        };
        orgs.push(json!({
            "type": "org",
            "id": org.id.to_string(),
            "name": org.handle,
            "fullname": org.profile.display_name,
            "roleInOrg": org_role_name(*role),
        }));
    }
    Ok(orgs)
}

/// The client's name for an organization role.
fn org_role_name(role: OrgRole) -> &'static str {
    match role {
        OrgRole::Owner => "admin",
        OrgRole::Maintainer => "write",
        OrgRole::Member => "read",
    }
}

/// The token the request was sent with: its name, its role and when it was created.
async fn token_json(
    state: &AppState,
    headers: &HeaderMap,
    scopes: &[String],
) -> Result<Value, HfError> {
    let token = bearer_of(headers).ok_or_else(HfError::bad_token)?;
    let hash = Digest::sha256_of(token.as_bytes()).hex();
    let stored = state
        .meta
        .get_live_token(&hash, &timestamp::now_rfc3339())
        .await
        .map_err(|err| store_error(&err))?
        .ok_or_else(HfError::bad_token)?;
    let writes = scopes
        .iter()
        .any(|s| s == "models:write" || s == "models:admin");
    Ok(json!({
        "displayName": stored.name,
        "role": if writes { "write" } else { "read" },
        "createdAt": hf_date(&stored.created_at),
    }))
}

/// The token of a `Bearer` authorization header, if there is one.
fn bearer_of(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|token| !token.is_empty())
}
