// SPDX-License-Identifier: Apache-2.0
//! Signing keys over JSON, for an account and for an organization. A key is registered by its
//! public half only, so a private key is refused and never stored. Revoking a key keeps its row
//! and stops it from counting as a signer. The JSON routes and the key pages call the same
//! functions, so a refusal reads the same in both places.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Extension, Json, Router};
use kipu_core::org_access::OrgAction;
use kipu_core::signing::PublicKey;
use kipu_core::wire_keys::{AddKeyRequest, KeyInfo, KeyList};
use kipu_core::{timestamp, CoreError, EntityId, IdKind};
use kipu_meta::{KeyOwner, MetaError, SigningKey};
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::{Auth, Credential, Principal};
use crate::orgs::{self, org_audit, org_for, OrgFailure, ADMIN_SCOPE, READ_SCOPE};
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::signatures::key_info;
use crate::state::AppState;
use crate::validate::{is_plain_text, FieldError};

/// Scope that registers and revokes an account's own keys.
pub(crate) const MANAGE_SCOPE: &str = "tokens:manage";
const MAX_NAME_CHARS: usize = 100;
/// Most keys that one account or organization has in use.
pub(crate) const MAX_KEYS_IN_USE: usize = 50;
const TOO_MANY_DETAIL: &str = "There are already 50 signing keys in use. Revoke one first.";
const NAME_MESSAGE: &str = "Use 1 to 100 characters, on one line.";
const KEY_MESSAGE: &str = "this is not an Ed25519 public key";
const KEY_TAKEN_DETAIL: &str = "That key is already registered.";
const NOT_FOUND_DETAIL: &str = "No such key, or it is already revoked.";
const LIMITED_DETAIL: &str =
    "This API token is limited to namespaces, so it cannot change signing keys.";

/// `GET /api/v1/keys`: the caller's own keys, newest first, revoked ones included.
pub(crate) async fn list_keys(state: &AppState, auth: &Auth) -> Result<KeyList, OrgFailure> {
    let principal = signed_in(auth)?;
    list_for(state, KeyOwner::Account(principal.account.id)).await
}

/// `POST /api/v1/keys`: register a public key for the caller's account.
pub(crate) async fn add_key(
    state: &AppState,
    auth: &Auth,
    request: &AddKeyRequest,
) -> Result<KeyInfo, OrgFailure> {
    let principal = account_manager(auth)?;
    register(
        state,
        principal,
        KeyOwner::Account(principal.account.id),
        request,
    )
    .await
}

/// `DELETE /api/v1/keys/{id}`: revoke one of the caller's keys. Another account's key is not found.
pub(crate) async fn revoke_key(state: &AppState, auth: &Auth, id: &str) -> Result<(), OrgFailure> {
    let principal = account_manager(auth)?;
    revoke_for(
        state,
        principal,
        KeyOwner::Account(principal.account.id),
        id,
    )
    .await
}

/// `GET /api/v1/orgs/{org}/keys`: the organization's keys, for members.
pub(crate) async fn list_org_keys(
    state: &AppState,
    auth: &Auth,
    handle: &str,
) -> Result<KeyList, OrgFailure> {
    let caller = org_for(state, auth, handle, READ_SCOPE).await?;
    caller.require(OrgAction::ViewInside)?;
    list_for(state, KeyOwner::Org(caller.org.id)).await
}

/// `POST /api/v1/orgs/{org}/keys`: register a key for the organization. Owners only.
pub(crate) async fn add_org_key(
    state: &AppState,
    auth: &Auth,
    handle: &str,
    request: &AddKeyRequest,
) -> Result<KeyInfo, OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::EditProfile)?.clone();
    unlimited(&principal)?;
    register(state, &principal, KeyOwner::Org(caller.org.id), request).await
}

/// `DELETE /api/v1/orgs/{org}/keys/{id}`: revoke a key of the organization. Owners only.
pub(crate) async fn revoke_org_key(
    state: &AppState,
    auth: &Auth,
    handle: &str,
    id: &str,
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::EditProfile)?.clone();
    unlimited(&principal)?;
    revoke_for(state, &principal, KeyOwner::Org(caller.org.id), id).await
}

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/keys", get(list_route).post(add_route))
        .route("/api/v1/keys/{id}", delete(revoke_route))
        .route(
            "/api/v1/orgs/{org}/keys",
            get(org_list_route).post(org_add_route),
        )
        .route("/api/v1/orgs/{org}/keys/{id}", delete(org_revoke_route))
}

async fn list_route(State(state): State<AppState>, Extension(auth): Extension<Auth>) -> Response {
    match list_keys(&state, &auth).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn add_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    ApiJson(request): ApiJson<AddKeyRequest>,
) -> Response {
    created_or_problem(&state, add_key(&state, &auth, &request).await)
}

async fn revoke_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(id): Path<String>,
) -> Response {
    no_content_or_problem(&state, revoke_key(&state, &auth, &id).await)
}

async fn org_list_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    match list_org_keys(&state, &auth, &org).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn org_add_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
    ApiJson(request): ApiJson<AddKeyRequest>,
) -> Response {
    created_or_problem(&state, add_org_key(&state, &auth, &org, &request).await)
}

async fn org_revoke_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, id)): Path<(String, String)>,
) -> Response {
    no_content_or_problem(&state, revoke_org_key(&state, &auth, &org, &id).await)
}

/// A 201 with the new key, or the problem response for the failure.
fn created_or_problem(state: &AppState, result: Result<KeyInfo, OrgFailure>) -> Response {
    match result {
        Ok(key) => (StatusCode::CREATED, Json(key)).into_response(),
        Err(failure) => failure.into_api(state),
    }
}

/// An empty 204, or the problem response for the failure.
fn no_content_or_problem(state: &AppState, result: Result<(), OrgFailure>) -> Response {
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(state),
    }
}

/// The signed-in caller, or the 401 for an anonymous one.
fn signed_in(auth: &Auth) -> Result<&Principal, Refusal> {
    auth.0
        .as_ref()
        .ok_or_else(|| Refusal::new(ProblemKind::Unauthenticated, orgs::UNAUTHENTICATED_DETAIL))
}

/// The caller who may register or revoke an account key: a session, or a token with
/// `tokens:manage` that is not limited to namespaces.
fn account_manager(auth: &Auth) -> Result<&Principal, Refusal> {
    let principal = signed_in(auth)?;
    orgs::scope_or_refuse(principal, MANAGE_SCOPE)?;
    unlimited(principal)?;
    Ok(principal)
}

/// Refuse a token that is limited to namespaces. Sessions and unlimited tokens pass.
fn unlimited(principal: &Principal) -> Result<(), Refusal> {
    let limited = matches!(
        &principal.credential,
        Credential::Token { namespaces, .. } if !namespaces.is_empty()
    );
    if limited {
        Err(Refusal::new(ProblemKind::Forbidden, LIMITED_DETAIL))
    } else {
        Ok(())
    }
}

/// The keys of `owner`, newest first.
async fn list_for(state: &AppState, owner: KeyOwner) -> Result<KeyList, OrgFailure> {
    let keys = state
        .meta
        .list_signing_keys(owner)
        .await
        .map_err(|err| orgs::store_refusal("listing signing keys", &err))?;
    Ok(KeyList {
        keys: keys.iter().map(key_info).collect(),
    })
}

/// Check the label and the key text, store the key for `owner` and audit it.
async fn register(
    state: &AppState,
    principal: &Principal,
    owner: KeyOwner,
    request: &AddKeyRequest,
) -> Result<KeyInfo, OrgFailure> {
    let name = checked_name(&request.name)?;
    let key = parse_key(&request.public_key)?;
    let in_use = state
        .meta
        .list_signing_keys(owner)
        .await
        .map_err(|err| orgs::store_refusal("listing signing keys", &err))?
        .iter()
        .filter(|key| key.revoked_at.is_none())
        .count();
    if in_use >= MAX_KEYS_IN_USE {
        return Err(Refusal::new(ProblemKind::InvalidRequest, TOO_MANY_DETAIL).into());
    }
    let at = timestamp::now_rfc3339();
    let stored = state
        .meta
        .add_signing_key(owner, &name, key, &at)
        .await
        .map_err(|err| add_failure(&err))?;
    audit_key(state, principal, "key.add", &stored).await;
    Ok(key_info(&stored))
}

/// Revoke the key `id` of `owner`, and audit it. A key of another owner, a missing key and a key
/// that is already revoked all answer the same 404.
async fn revoke_for(
    state: &AppState,
    principal: &Principal,
    owner: KeyOwner,
    id: &str,
) -> Result<(), OrgFailure> {
    let key_id = EntityId::parse_as(IdKind::Key, id).map_err(|_| not_found())?;
    let key = state
        .meta
        .get_signing_key(key_id)
        .await
        .map_err(|err| orgs::store_refusal("reading a signing key", &err))?
        .filter(|key| key.owner == owner)
        .ok_or_else(not_found)?;
    let at = timestamp::now_rfc3339();
    let revoked = state
        .meta
        .revoke_signing_key(owner, key_id, &at)
        .await
        .map_err(|err| orgs::store_refusal("revoking a signing key", &err))?;
    if !revoked {
        return Err(not_found());
    }
    audit_key(state, principal, "key.revoke", &key).await;
    Ok(())
}

/// The label of a key: trimmed, 1 to 100 characters, on one line.
fn checked_name(raw: &str) -> Result<String, FieldError> {
    let name = raw.trim();
    let length = name.chars().count();
    if length == 0 || length > MAX_NAME_CHARS || !is_plain_text(name) {
        return Err(FieldError::new("name", NAME_MESSAGE));
    }
    Ok(name.to_owned())
}

/// Read the public key. The message for a private key says so and never repeats the text.
fn parse_key(text: &str) -> Result<PublicKey, FieldError> {
    PublicKey::parse(text).map_err(|err| match err {
        CoreError::InvalidKey(message) => FieldError::new("public_key", message),
        _ => FieldError::new("public_key", KEY_MESSAGE),
    })
}

/// A taken key is a 409; any other store failure is logged and answered as a 500.
fn add_failure(err: &MetaError) -> OrgFailure {
    match err {
        MetaError::NameTaken => Refusal::new(ProblemKind::NameTaken, KEY_TAKEN_DETAIL).into(),
        other => orgs::store_refusal("registering a signing key", other).into(),
    }
}

/// The 404 for a key that the caller may not revoke, or that does not exist.
fn not_found() -> OrgFailure {
    Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL).into()
}

/// Record `action` on the key, with its fingerprint as the only detail.
async fn audit_key(state: &AppState, principal: &Principal, action: &str, key: &SigningKey) {
    let detail = json!({"fingerprint": key.fingerprint});
    org_audit(state, principal, action, key.id.to_string(), detail).await;
}
