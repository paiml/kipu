// SPDX-License-Identifier: Apache-2.0
//! JSON bodies of the signing key and signature routes.

use serde::{Deserialize, Serialize};

use crate::digest::Digest;
use crate::manifest::Signature;

/// `POST /api/v1/keys` and `POST /api/v1/orgs/{handle}/keys`: register a public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddKeyRequest {
    /// Label shown next to signatures, such as the name of the machine that holds the key.
    pub name: String,
    /// The public key in any form that [`crate::signing::PublicKey::parse`] reads.
    pub public_key: String,
}

/// One registered key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    /// Identifier with the `key_` prefix.
    pub id: String,
    /// Label given on registration.
    pub name: String,
    /// `ed25519`.
    pub alg: String,
    /// The public key in base64.
    pub public_key: String,
    /// `SHA256:` and the unpadded base64 of the SHA-256 of the key bytes.
    pub fingerprint: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
    /// When the key was revoked; `null` while it is in use.
    pub revoked_at: Option<String>,
}

/// `GET /api/v1/keys` and `GET /api/v1/orgs/{handle}/keys`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyList {
    /// Keys, newest first, revoked ones included.
    pub keys: Vec<KeyInfo>,
}

/// `POST /api/v1/models/{ns}/{name}/revisions/{revision}/signatures`: sign a revision that is
/// already stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddSignaturesRequest {
    /// Signatures over the revision id.
    pub signatures: Vec<Signature>,
}

/// One signature of a revision, checked when it was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureInfo {
    /// Id of the signing key.
    pub key_id: String,
    /// `ed25519`.
    pub alg: String,
    /// The signature in base64.
    pub sig: String,
    /// `verified`, `revoked_key`, `unknown_key` or `invalid`.
    pub state: String,
    /// Label of the key, when it belongs to the author or the owning organization.
    pub key_name: Option<String>,
    /// Fingerprint of the key, under the same condition.
    pub fingerprint: Option<String>,
}

/// `GET /api/v1/models/{ns}/{name}/revisions/{revision}/signatures`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureList {
    /// The full revision id.
    pub revision: Digest,
    /// Its signatures, ordered by key id; empty for an unsigned revision.
    pub signatures: Vec<SignatureInfo>,
}
