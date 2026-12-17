// SPDX-License-Identifier: Apache-2.0
//! Records for browsing revisions and for upload sessions.

use std::str::FromStr;

use kipu_core::{CoreError, Digest, EntityId};

/// A stored revision: the manifest bytes exactly as committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionRecord {
    /// BLAKE3 of `manifest_bytes`, prefixed.
    pub id: Digest,
    /// Canonical manifest, stored verbatim.
    pub manifest_bytes: Vec<u8>,
    /// Account that made the commit.
    pub author: EntityId,
    /// RFC 3339 UTC timestamp from the manifest.
    pub created_at: String,
}

/// A branch or tag and the revision it points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefRecord {
    /// Full name, `refs/heads/...` or `refs/tags/...`.
    pub name: String,
    /// Revision the reference points at.
    pub revision: Digest,
    /// Time of the last move, RFC 3339 UTC.
    pub updated_at: String,
}

/// Lifecycle of an upload session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadState {
    /// Parts may still arrive.
    Open,
    /// The blob was stored.
    Completed,
    /// Expired or abandoned.
    Aborted,
}

impl UploadState {
    /// The value stored in the database.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }
}

impl FromStr for UploadState {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "open" => Ok(Self::Open),
            "completed" => Ok(Self::Completed),
            "aborted" => Ok(Self::Aborted),
            other => Err(CoreError::InvalidName(format!(
                "unknown upload state {other:?}"
            ))),
        }
    }
}

/// Input for opening an upload session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUpload {
    /// Session id with the `up_` prefix.
    pub id: EntityId,
    /// Repository the blob is pushed to.
    pub repo_id: EntityId,
    /// Account that pushes.
    pub account_id: EntityId,
    /// Declared BLAKE3 of the blob.
    pub blake3: Digest,
    /// Declared SHA-256 of the blob.
    pub sha256: Digest,
    /// Declared size in bytes.
    pub size: u64,
    /// Backend that will hold the blob.
    pub backend: String,
    /// When the session lapses, RFC 3339 UTC.
    pub expires_at: String,
}

/// A stored upload session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    /// What the session was opened with.
    pub spec: NewUpload,
    /// Where it is in its lifecycle.
    pub state: UploadState,
}
