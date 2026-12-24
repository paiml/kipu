// SPDX-License-Identifier: Apache-2.0
//! The `.apr` files of a revision, as the model page shows them: the header and the metadata
//! of the first few files, read with ranged reads. Results are cached by blob digest, since a
//! blob never changes, so a file that is not a readable `.apr` file
//! costs one read too. A read that failed is tried again the next time.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use kipu_core::apr::{self, AprHeader, AprMetadata, HEADER_LEN};
use kipu_core::Digest;
use kipu_meta::{EntryRow, Repo};

use crate::card_data::read_range;
use crate::state::AppState;

/// Most `.apr` files of a revision that are read and shown.
pub(crate) const MAX_APR_FILES: usize = 4;
/// Most results the cache holds before it starts again from empty.
pub(crate) const CACHE_ENTRIES: usize = 256;

/// What the header and the metadata of one `.apr` file say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AprSummary {
    /// The fixed header at the start of the file.
    pub(crate) header: AprHeader,
    /// The wanted metadata fields; `None` when the metadata is absent or unreadable.
    pub(crate) metadata: Option<AprMetadata>,
}

/// An `.apr` file of the revision that was read.
#[derive(Debug, Clone)]
pub(crate) struct AprFile {
    /// Path of the file in the repository.
    pub(crate) path: String,
    /// What the file says.
    pub(crate) summary: Arc<AprSummary>,
}

/// What the cache knows about one blob.
#[derive(Debug, Clone)]
pub(crate) enum Cached {
    /// The blob has not been read.
    Miss,
    /// The blob was read and is not a readable `.apr` file.
    Failed,
    /// The blob was read and its summary is known.
    Read(Arc<AprSummary>),
}

/// Results by blob digest.
#[derive(Debug, Default)]
pub(crate) struct AprCache {
    entries: Mutex<HashMap<Digest, Option<Arc<AprSummary>>>>,
}

impl AprCache {
    /// What is known about `digest`.
    pub(crate) fn get(&self, digest: &Digest) -> Cached {
        match self.lock().get(digest) {
            None => Cached::Miss,
            Some(None) => Cached::Failed,
            Some(Some(summary)) => Cached::Read(Arc::clone(summary)),
        }
    }

    /// Store the result for `digest`, a summary or a failure. A full cache is emptied first.
    pub(crate) fn insert(&self, digest: Digest, summary: Option<Arc<AprSummary>>) {
        let mut entries = self.lock();
        if entries.len() >= CACHE_ENTRIES && !entries.contains_key(&digest) {
            entries.clear();
        }
        entries.insert(digest, summary);
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<Digest, Option<Arc<AprSummary>>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Whether a path names an `.apr` file.
pub(crate) fn is_apr_path(path: &str) -> bool {
    path.rsplit_once('.')
        .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("apr"))
}

/// The readable `.apr` files among the first [`MAX_APR_FILES`] of `entries`, in their order.
/// A file that is not a readable `.apr` file is left out without a message.
pub(crate) async fn load(state: &AppState, repo: &Repo, entries: &[EntryRow]) -> Vec<AprFile> {
    let mut files = Vec::new();
    let candidates = entries
        .iter()
        .filter(|entry| is_apr_path(&entry.path))
        .take(MAX_APR_FILES);
    for entry in candidates {
        if let Some(summary) = summary_of(state, repo, entry).await {
            files.push(AprFile {
                path: entry.path.clone(),
                summary,
            });
        }
    }
    files
}

/// The cached summary of one file, read and cached when it is not known yet.
async fn summary_of(state: &AppState, repo: &Repo, entry: &EntryRow) -> Option<Arc<AprSummary>> {
    match state.apr_cache.get(&entry.blake3) {
        Cached::Read(summary) => return Some(summary),
        Cached::Failed => return None,
        Cached::Miss => {}
    }
    let read = read_summary(state, repo, entry).await?;
    let summary = read.map(Arc::new);
    state.apr_cache.insert(entry.blake3, summary.clone());
    summary
}

/// Read the header and then the metadata section. The outer `None` is a read that failed, which
/// may work the next time; the inner one is a file without an `.apr` header.
async fn read_summary(
    state: &AppState,
    repo: &Repo,
    entry: &EntryRow,
) -> Option<Option<AprSummary>> {
    let first_len = entry.size.min(HEADER_LEN);
    let first = read_range(state, repo, &entry.blake3, 0..first_len).await?;
    let Some(header) = apr::parse_header(&first, entry.size) else {
        return Some(None);
    };
    let metadata = match header.metadata.clone() {
        Some(range) => {
            let json = read_range(state, repo, &entry.blake3, range).await?;
            // The section can be megabytes long, so it is not parsed on a thread that serves
            // other requests.
            tokio::task::spawn_blocking(move || apr::parse_metadata(&json))
                .await
                .ok()?
        }
        None => None,
    };
    Some(Some(AprSummary { header, metadata }))
}
