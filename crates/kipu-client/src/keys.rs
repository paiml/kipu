// SPDX-License-Identifier: Apache-2.0
//! Signing keys: register and revoke public keys for the account or an organization, list the
//! keys that may sign a model, and sign revisions that are already stored.

use kipu_core::manifest::Signature;
use kipu_core::signing::{PublicKey, SecretKey, ALGORITHM};
use kipu_core::wire_keys::{AddKeyRequest, AddSignaturesRequest, KeyInfo, KeyList, SignatureList};
use kipu_core::{Digest, EntityId, IdKind};

use crate::api::Repo;
use crate::error::{ClientError, Result};
use crate::http::{encode, Http};
use crate::Client;

/// The API path of the signing keys of the caller.
const ACCOUNT_KEYS: &str = "/api/v1/keys";

/// The API path of the signing keys of an organization, `/api/v1/orgs/{org}/keys`.
fn org_keys_path(org: &str) -> String {
    format!("/api/v1/orgs/{}/keys", encode(org))
}

/// The body that registers `public_key` under `name`.
fn add_key_body(name: &str, public_key: &str) -> AddKeyRequest {
    AddKeyRequest {
        name: name.to_owned(),
        public_key: public_key.to_owned(),
    }
}

impl Client {
    /// The signing keys of the caller, revoked ones included, newest first.
    pub async fn list_keys(&self) -> Result<KeyList> {
        self.http.json(self.http.get(ACCOUNT_KEYS)).await
    }

    /// Register a public key for the caller. `public_key` may be in any form that the core reads,
    /// such as base64 or a PEM file; a private key is refused by the server.
    pub async fn add_key(&self, name: &str, public_key: &str) -> Result<KeyInfo> {
        let body = add_key_body(name, public_key);
        self.http
            .json(self.http.post(ACCOUNT_KEYS).json(&body))
            .await
    }

    /// Revoke one of the caller's keys by its id. Signatures made with it stop counting as valid.
    pub async fn revoke_key(&self, id: &str) -> Result<()> {
        let request = self.http.delete(&format!("{ACCOUNT_KEYS}/{}", encode(id)));
        self.http.send(request).await?;
        Ok(())
    }

    /// The signing keys of an organization, revoked ones included.
    pub async fn list_org_keys(&self, org: &str) -> Result<KeyList> {
        self.http.json(self.http.get(&org_keys_path(org))).await
    }

    /// Register a public key for an organization. The caller must be an owner of it.
    pub async fn add_org_key(&self, org: &str, name: &str, public_key: &str) -> Result<KeyInfo> {
        let body = add_key_body(name, public_key);
        self.http
            .json(self.http.post(&org_keys_path(org)).json(&body))
            .await
    }

    /// Revoke one of the keys of an organization by its id.
    pub async fn revoke_org_key(&self, org: &str, id: &str) -> Result<()> {
        let path = format!("{}/{}", org_keys_path(org), encode(id));
        self.http.send(self.http.delete(&path)).await?;
        Ok(())
    }

    /// The keys that may sign revisions of a model: the caller's own and the owning
    /// organization's, that are in use.
    pub async fn model_keys(&self, namespace: &str, name: &str) -> Result<KeyList> {
        let repo = Repo { namespace, name };
        self.http
            .json(self.http.get(&format!("{}/keys", repo.api())))
            .await
    }

    /// The signatures of one revision. `revision` is a branch, a tag or a revision id.
    pub async fn revision_signatures(
        &self,
        namespace: &str,
        name: &str,
        revision: &str,
    ) -> Result<SignatureList> {
        let repo = Repo { namespace, name };
        let path = signatures_path(&repo, revision);
        self.http.json(self.http.get(&path)).await
    }

    /// Sign a revision that is already stored, with a key that is in use for the model. `revision`
    /// is a branch, a tag or a revision id. Returns the signatures the revision has afterwards.
    pub async fn sign_revision(
        &self,
        namespace: &str,
        name: &str,
        revision: &str,
        key: &SecretKey,
    ) -> Result<SignatureList> {
        let repo = Repo { namespace, name };
        let key_id = registered_key_id(&self.http, repo, key).await?;
        let stored = self.revision_signatures(namespace, name, revision).await?;
        let body = AddSignaturesRequest {
            signatures: vec![signature_for(key_id, key, &stored.revision)],
        };
        let path = signatures_path(&repo, &stored.revision.to_string());
        self.http.json(self.http.post(&path).json(&body)).await
    }
}

/// The API path of the signatures of a revision.
fn signatures_path(repo: &Repo<'_>, revision: &str) -> String {
    format!("{}/revisions/{}/signatures", repo.api(), encode(revision))
}

/// The id of the key in use for the model that matches `key`. A key that is not listed, or that
/// is revoked, is refused before anything is sent that depends on it.
pub(crate) async fn registered_key_id(
    http: &Http,
    repo: Repo<'_>,
    key: &SecretKey,
) -> Result<EntityId> {
    let public = key.public();
    let list: KeyList = http.json(http.get(&format!("{}/keys", repo.api()))).await?;
    let found = list.keys.iter().find(|info| {
        info.revoked_at.is_none()
            && PublicKey::parse(&info.public_key).is_ok_and(|candidate| candidate == public)
    });
    let info = found.ok_or_else(|| ClientError::UnregisteredKey {
        fingerprint: public.fingerprint(),
    })?;
    Ok(EntityId::parse_as(IdKind::Key, &info.id)?)
}

/// The detached signature of `revision` by `key`, which is registered under `key_id`.
pub(crate) fn signature_for(key_id: EntityId, key: &SecretKey, revision: &Digest) -> Signature {
    Signature {
        key_id,
        alg: ALGORITHM.to_owned(),
        sig: key.sign(revision),
    }
}
