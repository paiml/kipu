// SPDX-License-Identifier: Apache-2.0
//! Locks on single blobs. Storing a blob and removing one each take two steps, the bytes on the
//! backend and the row in the database. Whoever does either holds the lock of that blob on that
//! backend for both steps, so a removal can never take the bytes of a blob that was just recorded.
//!
//! The locks live in this process: only one server may write to a database and its backends.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use kipu_core::Digest;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};

/// A backend name and a digest on it.
type Key = (String, Digest);

/// Held while the bytes and the row of one blob change together. Dropping it releases the blob.
#[derive(Debug)]
#[must_use]
pub struct BlobLock {
    _guard: OwnedMutexGuard<()>,
}

/// The locks that are in use.
#[derive(Debug, Default)]
pub struct BlobLocks {
    used: Mutex<HashMap<Key, Arc<AsyncMutex<()>>>>,
}

impl BlobLocks {
    /// Wait for the blob and hold it.
    pub async fn lock(&self, backend: &str, digest: Digest) -> BlobLock {
        BlobLock {
            _guard: self.entry(backend, digest).lock_owned().await,
        }
    }

    /// Hold the blob if nobody does right now.
    pub fn try_lock(&self, backend: &str, digest: Digest) -> Option<BlobLock> {
        let entry = self.entry(backend, digest);
        let guard = entry.try_lock_owned().ok()?;
        Some(BlobLock { _guard: guard })
    }

    /// The lock of one blob. Locks that nobody holds or waits for are forgotten first.
    fn entry(&self, backend: &str, digest: Digest) -> Arc<AsyncMutex<()>> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.retain(|_, lock| Arc::strong_count(lock) > 1);
        Arc::clone(used.entry((backend.to_owned(), digest)).or_default())
    }

    /// Return once somebody waits for a blob that the caller holds.
    #[cfg(test)]
    pub(crate) async fn until_awaited(&self, backend: &str, digest: Digest) {
        // The map, the holder and this call have one reference each.
        while Arc::strong_count(&self.entry(backend, digest)) < 4 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_held_blob_is_refused_until_it_is_released() {
        let locks = BlobLocks::default();
        let digest = Digest::blake3_of(b"weights");
        let held = locks.lock("default", digest).await;
        assert!(locks.try_lock("default", digest).is_none());
        drop(held);
        assert!(locks.try_lock("default", digest).is_some());
    }

    #[tokio::test]
    async fn other_blobs_and_other_backends_are_independent() {
        let locks = BlobLocks::default();
        let digest = Digest::blake3_of(b"weights");
        let _held = locks.lock("default", digest).await;
        assert!(locks.try_lock("archive", digest).is_some());
        assert!(locks
            .try_lock("default", Digest::blake3_of(b"other"))
            .is_some());
    }

    #[tokio::test]
    async fn waiting_ends_when_the_holder_is_done() {
        let locks = Arc::new(BlobLocks::default());
        let digest = Digest::blake3_of(b"weights");
        let held = locks.lock("default", digest).await;
        let waiting = tokio::spawn({
            let locks = Arc::clone(&locks);
            async move {
                let _lock = locks.lock("default", digest).await;
            }
        });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(held);
        waiting.await.unwrap();
    }

    #[tokio::test]
    async fn released_locks_are_forgotten() {
        let locks = BlobLocks::default();
        for n in 0..50u8 {
            drop(locks.lock("default", Digest::blake3_of(&[n])).await);
        }
        drop(locks.lock("default", Digest::blake3_of(b"last")).await);
        assert_eq!(locks.used.lock().unwrap().len(), 1);
    }
}
