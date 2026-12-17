// SPDX-License-Identifier: Apache-2.0
//! Tags, visibility, soft and hard deletion, restore and purging of repository bytes.

use kipu_core::wire::{
    CreateRefRequest, DeletedModels, LifecycleResponse, ModelSummary, PurgeRequest, PurgeResponse,
    RefInfo, UpdateModelRequest,
};
use kipu_core::Digest;

use super::repo;
use crate::error::ClientError;
use crate::http::{encode, encode_path};
use crate::Client;

/// The kind of reference that `delete_ref` removes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    /// A tag, `refs/tags/...`.
    Tag,
    /// A branch, `refs/heads/...`.
    Branch,
}

impl RefKind {
    /// The path segment the API uses for this kind.
    fn segment(self) -> &'static str {
        match self {
            Self::Tag => "tags",
            Self::Branch => "heads",
        }
    }
}

/// The file whose bytes `purge_file` removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PurgeTarget {
    /// A file by its repository path, looked up in `revision` (the default branch when `None`).
    Path {
        /// Repository path of the file.
        path: String,
        /// Revision to look the path up in.
        revision: Option<String>,
    },
    /// A blob by its BLAKE3 digest, bare hex.
    Blake3(String),
}

/// The body of `POST .../purge` for a target.
fn purge_request(target: PurgeTarget, reason: &str, confirm: bool) -> PurgeRequest {
    let (path, revision, blake3) = match target {
        PurgeTarget::Path { path, revision } => (Some(path), revision, None),
        PurgeTarget::Blake3(hex) => (None, None, Some(hex)),
    };
    PurgeRequest {
        path,
        revision,
        blake3,
        reason: reason.to_owned(),
        confirm,
    }
}

impl Client {
    /// Create the tag `refs/tags/{tag}` at `revision`. An existing tag is a `Problem` with status 409.
    pub async fn create_tag(
        &self,
        namespace: &str,
        name: &str,
        tag: &str,
        revision: Digest,
    ) -> Result<RefInfo, ClientError> {
        let body = CreateRefRequest {
            name: format!("refs/tags/{tag}"),
            revision,
        };
        let path = format!("{}/refs", repo(namespace, name).api());
        self.http.json(self.http.post(&path).json(&body)).await
    }

    /// Delete a tag or a branch. The default branch cannot be deleted.
    pub async fn delete_ref(
        &self,
        namespace: &str,
        name: &str,
        kind: RefKind,
        short_name: &str,
    ) -> Result<(), ClientError> {
        let path = format!(
            "{}/refs/{}/{}",
            repo(namespace, name).api(),
            kind.segment(),
            encode_path(short_name)
        );
        let request = self.http.delete(&path);
        self.http.send(request).await?;
        Ok(())
    }

    /// Change the visibility keyword of a repository: `public`, `view_only`, `internal` or `private`.
    pub async fn set_visibility(
        &self,
        namespace: &str,
        name: &str,
        visibility: &str,
    ) -> Result<ModelSummary, ClientError> {
        let body = UpdateModelRequest {
            visibility: Some(visibility.to_owned()),
        };
        let path = repo(namespace, name).api();
        let request = self.http.patch(&path).json(&body);
        self.http.json(request).await
    }

    /// Soft-delete a repository. It stays restorable until the lifecycle answer says otherwise.
    pub async fn delete_model(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<LifecycleResponse, ClientError> {
        let path = repo(namespace, name).api();
        let request = self.http.delete(&path);
        self.http.json(request).await
    }

    /// Restore a soft-deleted repository the caller owns.
    pub async fn restore_model(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<LifecycleResponse, ClientError> {
        let path = format!("{}/restore", repo(namespace, name).api());
        self.http.json(self.http.post(&path)).await
    }

    /// The soft-deleted repositories the caller may restore.
    pub async fn deleted_models(&self) -> Result<DeletedModels, ClientError> {
        self.http
            .json(self.http.get("/api/v1/deleted-models"))
            .await
    }

    /// Remove a soft-deleted repository for good. Instance administrators only.
    pub async fn hard_delete_model(&self, namespace: &str, name: &str) -> Result<(), ClientError> {
        let path = format!(
            "/api/v1/admin/models/{}/{}",
            encode(namespace),
            encode(name)
        );
        let request = self.http.delete(&path);
        self.http.send(request).await?;
        Ok(())
    }

    /// Remove the bytes of one file. Without `confirm` nothing changes and the answer previews
    /// what would be affected. `reason` is recorded in the audit log.
    pub async fn purge_file(
        &self,
        namespace: &str,
        name: &str,
        target: PurgeTarget,
        reason: &str,
        confirm: bool,
    ) -> Result<PurgeResponse, ClientError> {
        let body = purge_request(target, reason, confirm);
        let path = format!("{}/purge", repo(namespace, name).api());
        self.http.json(self.http.post(&path).json(&body)).await
    }
}
