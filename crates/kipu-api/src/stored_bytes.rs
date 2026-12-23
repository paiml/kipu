// SPDX-License-Identifier: Apache-2.0
//! Storing a small file that the server made itself as a blob of a repository.
//!
//! The bytes are digested, then the blob's lock is held on the repository's backend. Under the
//! lock a purged digest is refused when its tombstone says so, and the bytes are written unless
//! that backend already holds them. The blob row is recorded for the backend in the same step.

use kipu_core::Digest;
use kipu_meta::{BlobRecord, Repo};
use kipu_storage::bytes_stream;

use crate::commit::Reject;
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::state::AppState;
use crate::transfer::{purge_refuses, PURGED_UPLOAD_DETAIL};

impl From<Refusal> for Reject {
    fn from(refusal: Refusal) -> Self {
        Self::new(refusal.kind, refusal.detail)
    }
}

/// Store `bytes` as a blob of `repo` and return their BLAKE3 digest. A blob that the backend
/// already holds is not written again.
pub(crate) async fn store_bytes(
    state: &AppState,
    repo: &Repo,
    bytes: Vec<u8>,
) -> Result<Digest, Reject> {
    let blake3 = Digest::blake3_of(&bytes);
    let sha256 = Digest::sha256_of(&bytes);
    let size = bytes.len() as u64;
    let store = state.blobs_of(repo)?;
    let _lock = state.blob_locks.lock(&repo.storage_backend, blake3).await;
    refuse_purged(state, blake3).await?;
    if !stored_here(state, repo, blake3).await? {
        store
            .put(&blake3, bytes_stream(bytes))
            .await
            .map_err(|err| internal(err, "writing a stored file"))?;
    }
    // Recorded again also when the bytes are there: that ends a wait for garbage collection.
    record(state, repo, blake3, sha256, size).await?;
    Ok(blake3)
}

/// Refuse a digest whose purge forbids storing the same bytes again.
async fn refuse_purged(state: &AppState, blake3: Digest) -> Result<(), Reject> {
    let refused = purge_refuses(state, blake3)
        .await
        .map_err(|err| internal(err, "tombstone lookup"))?;
    if refused {
        return Err(Reject::new(ProblemKind::Purged, PURGED_UPLOAD_DETAIL));
    }
    Ok(())
}

/// Whether the repository's backend already holds the blob. A copy on another backend does not
/// count.
async fn stored_here(state: &AppState, repo: &Repo, blake3: Digest) -> Result<bool, Reject> {
    let found = state
        .meta
        .blob_on(blake3, &repo.storage_backend)
        .await
        .map_err(|err| internal(err, "blob location lookup"))?;
    Ok(found.is_some())
}

async fn record(
    state: &AppState,
    repo: &Repo,
    blake3: Digest,
    sha256: Digest,
    size: u64,
) -> Result<(), Reject> {
    state
        .meta
        .put_blob_record(BlobRecord {
            blake3,
            sha256: Some(sha256),
            size,
            backend: repo.storage_backend.clone(),
        })
        .await
        .map_err(|err| internal(err, "recording a blob"))
}

/// Log the real failure and return the refusal that is shown to the client.
fn internal(err: impl std::fmt::Display, what: &str) -> Reject {
    tracing::error!(error = %err, "{what} failed");
    Refusal::internal().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{StorageKind, DEFAULT_STORAGE};
    use crate::tests::{complete_setup, fixture, fixture_with_config, Fixture, PASSWORD};
    use kipu_core::{timestamp, Visibility};
    use kipu_meta::NewRepo;
    use tempfile::TempDir;

    const DATA: &[u8] = b"a small file made by the server";
    const ARCHIVE: &str = "archive";

    /// The server with its first account, which owns the repositories of these tests.
    async fn ready(fx: Fixture) -> Fixture {
        complete_setup(&fx, "ada", PASSWORD).await;
        fx
    }

    /// A repository of `ada` on the named backend.
    async fn repo_on(state: &AppState, name: &str, backend: &str) -> Repo {
        let new = NewRepo {
            namespace: "ada".to_owned(),
            name: name.to_owned(),
            visibility: Visibility::Private,
            storage_backend: backend.to_owned(),
        };
        state.meta.create_repo(new).await.unwrap()
    }

    /// The size of the blob on the named backend, or `None` when it is absent there.
    async fn size_on(state: &AppState, backend: &str, digest: Digest) -> Option<u64> {
        state
            .blobs
            .get(backend)
            .unwrap()
            .head(&digest)
            .await
            .unwrap()
    }

    /// Remove the bytes from the default backend and purge the blob, as a confirmed purge does.
    async fn purge(state: &AppState, digest: Digest) {
        let refuse = state.config.limits.refuse_purged_reupload;
        let store = state.blobs.get(DEFAULT_STORAGE).unwrap();
        store.delete(&digest).await.unwrap();
        let purged = state
            .meta
            .purge_blob(digest, "court order", &timestamp::now_rfc3339(), refuse)
            .await
            .unwrap();
        assert!(purged, "the blob was recorded before the purge");
    }

    /// A server whose confirmed purges refuse, or allow, a later upload of the same bytes; the
    /// file is stored and purged, then stored again.
    async fn store_after_purge(refuse: bool) -> (Fixture, Result<Digest, Reject>) {
        let fx = ready(
            fixture_with_config(move |config| {
                config.limits.refuse_purged_reupload = refuse;
            })
            .await,
        )
        .await;
        let repo = repo_on(&fx.state, "m", DEFAULT_STORAGE).await;
        let digest = store_bytes(&fx.state, &repo, DATA.to_vec()).await.unwrap();
        purge(&fx.state, digest).await;
        let again = store_bytes(&fx.state, &repo, DATA.to_vec()).await;
        (fx, again)
    }

    #[tokio::test]
    async fn a_new_file_is_written_and_recorded_on_the_backend() {
        let fx = ready(fixture().await).await;
        let repo = repo_on(&fx.state, "m", DEFAULT_STORAGE).await;
        let digest = store_bytes(&fx.state, &repo, DATA.to_vec()).await.unwrap();
        assert_eq!(digest, Digest::blake3_of(DATA));
        assert_eq!(
            size_on(&fx.state, DEFAULT_STORAGE, digest).await,
            Some(DATA.len() as u64)
        );
        let record = fx
            .state
            .meta
            .blob_on(digest, DEFAULT_STORAGE)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.sha256, Some(Digest::sha256_of(DATA)));
        assert_eq!(record.size, DATA.len() as u64);
    }

    #[tokio::test]
    async fn the_same_file_again_is_not_written_again() {
        let fx = ready(fixture().await).await;
        let repo = repo_on(&fx.state, "m", DEFAULT_STORAGE).await;
        let digest = store_bytes(&fx.state, &repo, DATA.to_vec()).await.unwrap();
        let store = fx.state.blobs.get(DEFAULT_STORAGE).unwrap();
        store.delete(&digest).await.unwrap();
        let again = store_bytes(&fx.state, &repo, DATA.to_vec()).await.unwrap();
        assert_eq!(again, digest);
        assert_eq!(size_on(&fx.state, DEFAULT_STORAGE, digest).await, None);
    }

    #[tokio::test]
    async fn a_purged_digest_is_refused_when_the_setting_refuses() {
        let (fx, again) = store_after_purge(true).await;
        let refusal = again.unwrap_err();
        assert_eq!(refusal.kind, ProblemKind::Purged);
        assert_eq!(refusal.detail, PURGED_UPLOAD_DETAIL);
        let digest = Digest::blake3_of(DATA);
        assert_eq!(size_on(&fx.state, DEFAULT_STORAGE, digest).await, None);
        assert!(fx
            .state
            .meta
            .blob_on(digest, DEFAULT_STORAGE)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_purged_digest_is_stored_again_when_the_setting_allows_it() {
        let (fx, again) = store_after_purge(false).await;
        let digest = again.unwrap();
        assert_eq!(digest, Digest::blake3_of(DATA));
        assert_eq!(
            size_on(&fx.state, DEFAULT_STORAGE, digest).await,
            Some(DATA.len() as u64)
        );
    }

    #[tokio::test]
    async fn a_second_backend_gets_its_own_copy_while_the_first_keeps_its_own() {
        let archive = TempDir::new().unwrap();
        let root = archive.path().to_path_buf();
        let fx = ready(
            fixture_with_config(move |config| {
                config
                    .storage
                    .insert(ARCHIVE.to_owned(), StorageKind::Local { root });
            })
            .await,
        )
        .await;
        let first = repo_on(&fx.state, "one", DEFAULT_STORAGE).await;
        let second = repo_on(&fx.state, "two", ARCHIVE).await;
        let digest = store_bytes(&fx.state, &first, DATA.to_vec()).await.unwrap();
        let again = store_bytes(&fx.state, &second, DATA.to_vec())
            .await
            .unwrap();
        assert_eq!(again, digest);
        assert_eq!(
            size_on(&fx.state, DEFAULT_STORAGE, digest).await,
            Some(DATA.len() as u64)
        );
        assert_eq!(
            size_on(&fx.state, ARCHIVE, digest).await,
            Some(DATA.len() as u64)
        );
        let on_archive = fx.state.meta.blob_on(digest, ARCHIVE).await.unwrap();
        assert!(on_archive.is_some());
    }

    #[tokio::test]
    async fn two_calls_at_once_store_one_blob_and_both_succeed() {
        let fx = ready(fixture().await).await;
        let repo = repo_on(&fx.state, "m", DEFAULT_STORAGE).await;
        let (a, b) = tokio::join!(
            store_bytes(&fx.state, &repo, DATA.to_vec()),
            store_bytes(&fx.state, &repo, DATA.to_vec()),
        );
        let digest = Digest::blake3_of(DATA);
        assert_eq!(a.unwrap(), digest);
        assert_eq!(b.unwrap(), digest);
        assert_eq!(
            size_on(&fx.state, DEFAULT_STORAGE, digest).await,
            Some(DATA.len() as u64)
        );
        assert!(fx
            .state
            .meta
            .blob_on(digest, DEFAULT_STORAGE)
            .await
            .unwrap()
            .is_some());
    }
}
