// SPDX-License-Identifier: Apache-2.0
//! Mock handlers for signing keys, revision signatures and the commit gate of organizations that
//! take only signed revisions. The gate records each accepted manifest and its signatures, so
//! tests can check what the client put in the commit body.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get};
use axum::{Json, Router};
use kipu_core::manifest::{Manifest, Signature};
use kipu_core::signing::{PublicKey, SecretKey, ALGORITHM};
use kipu_core::wire::CommitBody;
use kipu_core::wire_keys::{
    AddKeyRequest, AddSignaturesRequest, KeyInfo, KeyList, SignatureInfo, SignatureList,
};
use kipu_core::{Digest, EntityId, IdKind};
use serde_json::Value;

use crate::mock_fixtures::Fixture;
use crate::mock_routes::resolve_revision;
use crate::mock_server::{lock, problem, MockState, Shared, NOW};
use crate::mock_transfer;

/// The refusal an organization that takes only signed revisions gives an unsigned commit.
pub(crate) const SIGNATURE_REQUIRED: &str = "This organization takes only signed revisions on the default branch. Push with kipu push --sign-key.";

/// Keys, signatures and recorded commits that the mock remembers.
#[derive(Debug, Default)]
pub(crate) struct KeyState {
    /// Keys of the mock account, newest first, revoked ones included.
    pub(crate) keys: Vec<KeyInfo>,
    /// Keys of organizations, by handle.
    pub(crate) org_keys: BTreeMap<String, Vec<KeyInfo>>,
    /// Signatures stored for each revision, in the order they arrived.
    pub(crate) signatures: HashMap<Digest, Vec<Signature>>,
    /// The manifest of each accepted commit, as the client sent it, by revision id.
    pub(crate) manifests: HashMap<Digest, Value>,
    /// Refuse every commit that carries no signature.
    pub(crate) require_signed: bool,
}

/// The test key pair for `seed`, the same every time.
pub(crate) fn test_key(seed: u8) -> SecretKey {
    SecretKey::from_seed(&[seed; 32])
}

/// Register the public half of `key` for the mock account and return what the server stored.
pub(crate) async fn register(fx: &Fixture, key: &SecretKey) -> KeyInfo {
    fx.client()
        .add_key("laptop", &key.public().to_base64())
        .await
        .expect("register the key")
}

/// A stored key from a registration request, or the refusal the server gives for a bad one.
fn new_key(name: &str, text: &str) -> Result<KeyInfo, Response> {
    let valid_name =
        (1..=100).contains(&name.chars().count()) && !name.chars().any(char::is_control);
    if !valid_name {
        let detail = "the name must be 1 to 100 characters without control characters";
        return Err(problem(StatusCode::BAD_REQUEST, "invalid-request", detail));
    }
    let public = PublicKey::parse(text)
        .map_err(|err| problem(StatusCode::BAD_REQUEST, "invalid-request", &err.to_string()))?;
    Ok(KeyInfo {
        id: EntityId::generate(IdKind::Key).to_string(),
        name: name.to_owned(),
        alg: ALGORITHM.to_owned(),
        public_key: public.to_base64(),
        fingerprint: public.fingerprint(),
        created_at: NOW.to_owned(),
        revoked_at: None,
    })
}

/// Add a key to `keys` unless the same key is already in use there.
fn register_in(keys: &mut Vec<KeyInfo>, body: &AddKeyRequest) -> Response {
    let info = match new_key(&body.name, &body.public_key) {
        Ok(info) => info,
        Err(refusal) => return refusal,
    };
    let in_use = keys
        .iter()
        .any(|key| key.fingerprint == info.fingerprint && key.revoked_at.is_none());
    if in_use {
        return problem(
            StatusCode::CONFLICT,
            "name-taken",
            "this key is already registered",
        );
    }
    keys.insert(0, info.clone());
    (StatusCode::CREATED, Json(info)).into_response()
}

/// Mark the key `id` in `keys` as revoked.
fn revoke_in(keys: &mut [KeyInfo], id: &str) -> Response {
    match keys.iter_mut().find(|key| key.id == id) {
        Some(key) => {
            key.revoked_at.get_or_insert_with(|| NOW.to_owned());
            StatusCode::NO_CONTENT.into_response()
        }
        None => problem(StatusCode::NOT_FOUND, "not-found", "no such key"),
    }
}

pub(crate) async fn list_keys(State(shared): State<Shared>) -> Json<KeyList> {
    let keys = lock(&shared).keys.keys.clone();
    Json(KeyList { keys })
}

pub(crate) async fn add_key(
    State(shared): State<Shared>,
    Json(body): Json<AddKeyRequest>,
) -> Response {
    register_in(&mut lock(&shared).keys.keys, &body)
}

pub(crate) async fn revoke_key(State(shared): State<Shared>, Path(id): Path<String>) -> Response {
    revoke_in(&mut lock(&shared).keys.keys, &id)
}

pub(crate) async fn list_org_keys(
    State(shared): State<Shared>,
    Path(org): Path<String>,
) -> Json<KeyList> {
    let keys = lock(&shared).keys.org_keys.get(&org).cloned();
    Json(KeyList {
        keys: keys.unwrap_or_default(),
    })
}

pub(crate) async fn add_org_key(
    State(shared): State<Shared>,
    Path(org): Path<String>,
    Json(body): Json<AddKeyRequest>,
) -> Response {
    let mut state = lock(&shared);
    register_in(state.keys.org_keys.entry(org).or_default(), &body)
}

pub(crate) async fn revoke_org_key(
    State(shared): State<Shared>,
    Path((org, id)): Path<(String, String)>,
) -> Response {
    let mut state = lock(&shared);
    match state.keys.org_keys.get_mut(&org) {
        Some(keys) => revoke_in(keys, &id),
        None => problem(StatusCode::NOT_FOUND, "not-found", "no such key"),
    }
}

/// The keys in use for a model: the account's and those of the organization of the same handle.
pub(crate) async fn model_keys(
    State(shared): State<Shared>,
    Path((namespace, _name)): Path<(String, String)>,
) -> Json<KeyList> {
    let state = lock(&shared);
    let org_keys = state.keys.org_keys.get(&namespace).into_iter().flatten();
    let keys = state
        .keys
        .keys
        .iter()
        .chain(org_keys)
        .filter(|key| key.revoked_at.is_none())
        .cloned()
        .collect();
    Json(KeyList { keys })
}

/// The stored key with the id of `sig`, among the account's and all organizations' keys.
fn key_of<'a>(state: &'a MockState, sig: &Signature) -> Option<&'a KeyInfo> {
    let id = sig.key_id.to_string();
    state
        .keys
        .keys
        .iter()
        .chain(state.keys.org_keys.values().flatten())
        .find(|key| key.id == id)
}

/// What the mock says about one signature: `verified`, `invalid` or `unknown_key`.
fn state_of(state: &MockState, revision: Digest, sig: &Signature) -> &'static str {
    let Some(key) = key_of(state, sig) else {
        return "unknown_key";
    };
    let valid =
        PublicKey::parse(&key.public_key).is_ok_and(|public| public.signed(&revision, &sig.sig));
    if valid {
        "verified"
    } else {
        "invalid"
    }
}

fn signature_list(state: &MockState, revision: Digest) -> SignatureList {
    let signatures = state
        .keys
        .signatures
        .get(&revision)
        .into_iter()
        .flatten()
        .map(|sig| signature_info(state, revision, sig))
        .collect();
    SignatureList {
        revision,
        signatures,
    }
}

fn signature_info(state: &MockState, revision: Digest, sig: &Signature) -> SignatureInfo {
    let key = key_of(state, sig);
    SignatureInfo {
        key_id: sig.key_id.to_string(),
        alg: sig.alg.clone(),
        sig: sig.sig.clone(),
        state: state_of(state, revision, sig).to_owned(),
        key_name: key.map(|key| key.name.clone()),
        fingerprint: key.map(|key| key.fingerprint.clone()),
    }
}

fn not_found() -> Response {
    problem(StatusCode::NOT_FOUND, "not-found", "no such revision")
}

pub(crate) async fn revision_signatures(
    State(shared): State<Shared>,
    Path((_namespace, _name, revision)): Path<(String, String, String)>,
) -> Response {
    let state = lock(&shared);
    match resolve_revision(&state, &revision) {
        Some(digest) => Json(signature_list(&state, digest)).into_response(),
        None => not_found(),
    }
}

pub(crate) async fn add_signatures(
    State(shared): State<Shared>,
    Path((_namespace, _name, revision)): Path<(String, String, String)>,
    Json(body): Json<AddSignaturesRequest>,
) -> Response {
    let mut state = lock(&shared);
    let Some(digest) = resolve_revision(&state, &revision) else {
        return not_found();
    };
    let all_verified = body
        .signatures
        .iter()
        .all(|sig| state_of(&state, digest, sig) == "verified");
    if !all_verified {
        let detail = "a signature does not match its key, or the key is not registered";
        return problem(StatusCode::BAD_REQUEST, "invalid-request", detail);
    }
    state
        .keys
        .signatures
        .entry(digest)
        .or_default()
        .extend(body.signatures);
    Json(signature_list(&state, digest)).into_response()
}

/// The commit route. An organization that requires signatures refuses an unsigned commit; any
/// other commit goes to the ordinary commit handler, and an accepted one is recorded here.
pub(crate) async fn commit(
    State(shared): State<Shared>,
    Path(path): Path<(String, String)>,
    Json(body): Json<CommitBody>,
) -> Response {
    if lock(&shared).keys.require_signed && body.signatures.is_empty() {
        return problem(
            StatusCode::FORBIDDEN,
            "signature-required",
            SIGNATURE_REQUIRED,
        );
    }
    let recorded = record_of(&body);
    let response = mock_transfer::commit(State(Arc::clone(&shared)), Path(path), Json(body));
    if let Some((revision, manifest, signatures)) = recorded {
        if response.status() == StatusCode::CREATED {
            let mut state = lock(&shared);
            state.keys.manifests.insert(revision, manifest);
            state.keys.signatures.insert(revision, signatures);
        }
    }
    response
}

/// The revision id, manifest and signatures of a commit body, when the manifest reads.
fn record_of(body: &CommitBody) -> Option<(Digest, Value, Vec<Signature>)> {
    let revision = Manifest::from_value(body.manifest.clone())
        .ok()?
        .revision_id()
        .ok()?;
    Some((revision, body.manifest.clone(), body.signatures.clone()))
}

/// The key routes of the account, of organizations, of models and of revision signatures.
pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/v1/keys", get(list_keys).post(add_key))
        .route("/api/v1/keys/{id}", delete(revoke_key))
        .route(
            "/api/v1/orgs/{org}/keys",
            get(list_org_keys).post(add_org_key),
        )
        .route("/api/v1/orgs/{org}/keys/{id}", delete(revoke_org_key))
        .route("/api/v1/models/{ns}/{name}/keys", get(model_keys))
        .route(
            "/api/v1/models/{ns}/{name}/revisions/{revision}/signatures",
            get(revision_signatures).post(add_signatures),
        )
}
