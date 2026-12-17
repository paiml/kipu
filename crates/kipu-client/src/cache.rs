// SPDX-License-Identifier: Apache-2.0
//! Content-addressed local blob cache.
//!
//! Finished blobs live at `{root}/blobs/blake3/{first two hex}/{hex}` and are read-only. Downloads
//! in progress live at `{root}/tmp/{hex}.part` so that an interrupted download can resume.

use std::path::{Path, PathBuf};

use kipu_core::Digest;

use crate::error::Result;

/// Handle on one cache root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BlobCache {
    root: PathBuf,
}

impl BlobCache {
    pub(crate) fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Where a finished blob is stored.
    pub(crate) fn blob_path(&self, digest: &Digest) -> PathBuf {
        let hex = digest.hex();
        self.root
            .join("blobs")
            .join("blake3")
            .join(&hex[..2])
            .join(&hex)
    }

    /// Where the download of a blob is staged.
    pub(crate) fn partial_path(&self, digest: &Digest) -> PathBuf {
        self.root.join("tmp").join(format!("{}.part", digest.hex()))
    }

    /// Whether a finished blob is present.
    pub(crate) async fn contains(&self, digest: &Digest) -> bool {
        tokio::fs::metadata(self.blob_path(digest))
            .await
            .is_ok_and(|metadata| metadata.is_file())
    }

    /// Create the staging directory.
    pub(crate) async fn ensure_staging_dir(&self) -> Result<()> {
        tokio::fs::create_dir_all(self.root.join("tmp")).await?;
        Ok(())
    }

    /// Move a verified download into the cache and make it read-only.
    pub(crate) async fn install(&self, partial: &Path, digest: &Digest) -> Result<PathBuf> {
        let target = self.blob_path(digest);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::rename(partial, &target).await?;
        let mut permissions = tokio::fs::metadata(&target).await?.permissions();
        permissions.set_readonly(true);
        tokio::fs::set_permissions(&target, permissions).await?;
        Ok(target)
    }
}
