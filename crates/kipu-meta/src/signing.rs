// SPDX-License-Identifier: Apache-2.0
//! Registered signing keys, and the signatures of revisions.

use async_trait::async_trait;
use kipu_core::signing::PublicKey;
use kipu_core::{Digest, EntityId};

use crate::Result;

/// Who a signing key belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyOwner {
    /// One account.
    Account(EntityId),
    /// An organization.
    Org(EntityId),
}

impl KeyOwner {
    /// Stable lowercase name of the kind, used in storage.
    #[must_use]
    pub fn kind(self) -> &'static str {
        match self {
            Self::Account(_) => "account",
            Self::Org(_) => "org",
        }
    }

    /// Identifier of the account or organization.
    #[must_use]
    pub fn id(self) -> EntityId {
        match self {
            Self::Account(id) | Self::Org(id) => id,
        }
    }
}

/// A registered public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningKey {
    /// Identifier with the `key_` prefix.
    pub id: EntityId,
    /// Who registered it.
    pub owner: KeyOwner,
    /// Label given on registration.
    pub name: String,
    /// The key.
    pub public_key: PublicKey,
    /// `SHA256:` and the unpadded base64 of the SHA-256 of the key bytes.
    pub fingerprint: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
    /// When the key was revoked, if it was.
    pub revoked_at: Option<String>,
}

/// A signature to store next to a revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewSignature {
    /// The key that is said to have made it.
    pub key_id: EntityId,
    /// Base64 signature over the revision id.
    pub sig: String,
}

/// A stored signature with the key it names, when that key is registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSignature {
    /// The signed revision.
    pub revision: Digest,
    /// The key that is said to have made it.
    pub key_id: EntityId,
    /// Base64 signature over the revision id.
    pub sig: String,
    /// The registered key, whoever owns it.
    pub key: Option<SigningKey>,
}

/// Storage of keys and signatures.
#[async_trait]
pub trait SigningStore: Send + Sync {
    /// Register a key. `NameTaken` when this owner registered it before, even if it was revoked.
    async fn add_signing_key(
        &self,
        owner: KeyOwner,
        name: &str,
        key: PublicKey,
        at: &str,
    ) -> Result<SigningKey>;
    /// Keys of an owner, newest first, revoked ones included.
    async fn list_signing_keys(&self, owner: KeyOwner) -> Result<Vec<SigningKey>>;
    /// A key by id, whoever owns it.
    async fn get_signing_key(&self, id: EntityId) -> Result<Option<SigningKey>>;
    /// Revoke a key of `owner`. False when the owner has no such key in use.
    async fn revoke_signing_key(&self, owner: KeyOwner, id: EntityId, at: &str) -> Result<bool>;
    /// Add signatures to a stored revision. One that the same key made before is replaced.
    /// `NotFound` when the repository has no such revision.
    async fn add_signatures(
        &self,
        repo_id: EntityId,
        revision: Digest,
        signatures: &[NewSignature],
    ) -> Result<()>;
    /// Signatures of the given revisions of a repository, ordered by revision and key id.
    async fn list_signatures(
        &self,
        repo_id: EntityId,
        revisions: &[Digest],
    ) -> Result<Vec<StoredSignature>>;
}
