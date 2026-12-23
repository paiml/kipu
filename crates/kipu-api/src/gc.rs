// SPDX-License-Identifier: Apache-2.0
//! Garbage collection: mark what nothing uses, and remove what has been unused for the grace period.
//!
//! Nothing that a reachable revision lists is ever removed. A blob is removed in three steps: its
//! lock is taken without waiting, the database gives it up, and only then are the bytes deleted.

use std::collections::HashSet;
use std::sync::Arc;

use kipu_core::timestamp;
use kipu_core::wire_jobs::{GcReport, GcStorage};
use kipu_core::Digest;
use kipu_meta::{BlobMark, BlobRecord, MetaError};
use kipu_storage::BlobStore;

use crate::session::plus_seconds;
use crate::staging::{remove_session, session_dir};
use crate::state::AppState;

/// Seconds in one day, the unit of the grace period.
const DAY_SECONDS: i64 = 24 * 60 * 60;
/// The cutoff when the grace period cannot be computed. Nothing is that old, so nothing is removed.
const NEVER: &str = "0000-01-01T00:00:00Z";
/// What a backend that cannot be listed reports; the server log holds the reason.
const LIST_FAILED: &str = "The backend could not list its files. See the server log.";

/// The times and settings of one run, fixed when it starts.
struct Run {
    /// When the run started; also the time of every new mark.
    now: String,
    /// Marks at or before this time are due.
    cutoff: String,
    /// Whether the run may remove what is due.
    confirm: bool,
}

impl Run {
    /// A run that starts now, with a cutoff `grace_days` days back.
    fn new(grace_days: i64, confirm: bool) -> Self {
        let now = timestamp::now_rfc3339();
        let seconds = grace_days.saturating_mul(DAY_SECONDS).saturating_neg();
        let cutoff = plus_seconds(&now, seconds).unwrap_or_else(|| NEVER.to_owned());
        Self {
            now,
            cutoff,
            confirm,
        }
    }
}

/// What became of one due blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Its bytes and its location are gone.
    Removed,
    /// Something uses it again, or it is being stored right now.
    Kept,
    /// The database let it go but the backend did not delete the bytes.
    Failed,
}

/// What nothing uses, and with `confirm` its removal. Every backend is handled on its own; a
/// database error ends the run.
pub(crate) async fn collect(state: &AppState, confirm: bool) -> Result<GcReport, MetaError> {
    let grace_days = state.config.gc.grace_days;
    let run = Run::new(grace_days, confirm);
    let mut report = GcReport {
        confirmed: confirm,
        grace_days,
        ..GcReport::default()
    };
    report.uploads_expired = expire_uploads(state, &run.now).await?;
    collect_revisions(state, &run, &mut report).await?;
    let backends: Vec<(String, Arc<dyn BlobStore>)> = state
        .blobs
        .iter()
        .map(|(name, store)| (name.to_owned(), Arc::clone(store)))
        .collect();
    for (name, store) in &backends {
        report
            .storages
            .push(collect_storage(state, name, store, &run).await?);
    }
    Ok(report)
}

/// Abort the upload sessions that lapsed and delete their staged parts. Returns how many lapsed.
async fn expire_uploads(state: &AppState, now: &str) -> Result<u64, MetaError> {
    let ids = state.meta.expire_uploads(now).await?;
    for id in &ids {
        remove_session(&session_dir(&state.data_dir, *id)).await;
    }
    Ok(u64::try_from(ids.len()).unwrap_or(u64::MAX))
}

/// Mark the unreachable revisions and, with `confirm`, remove the ones that are due.
async fn collect_revisions(
    state: &AppState,
    run: &Run,
    report: &mut GcReport,
) -> Result<(), MetaError> {
    state.meta.mark_revisions(&run.now).await?;
    let marks = state.meta.revision_marks(&run.cutoff).await?;
    report.revisions_waiting = marks.waiting;
    report.revisions_due = marks.due;
    if run.confirm {
        report.revisions_removed = state.meta.prune_revisions(&run.cutoff).await?;
        report.revisions_due = report.revisions_removed;
    }
    Ok(())
}

/// Look at one backend and, with `confirm`, remove its due blobs. A backend that cannot be listed
/// is reported and left alone, since the unused files cannot be told apart without its listing.
async fn collect_storage(
    state: &AppState,
    name: &str,
    store: &Arc<dyn BlobStore>,
    run: &Run,
) -> Result<GcStorage, MetaError> {
    let mut out = GcStorage {
        storage: name.to_owned(),
        ..GcStorage::default()
    };
    let listed = match store.list("").await {
        Ok(listed) => listed,
        Err(err) => {
            tracing::warn!(error = %err, backend = name, "listing the backend failed");
            out.error = Some(LIST_FAILED.to_owned());
            return Ok(out);
        }
    };
    let located = state.meta.located_blobs(name).await?;
    let unlocated = untracked(&listed, &located);
    state.meta.mark_blobs(name, &unlocated, &run.now).await?;
    let due = split_marks(store, state.meta.blob_marks(name).await?, run, &mut out).await;
    if run.confirm {
        for (digest, size) in due {
            match remove_one(state, name, store, digest, run).await? {
                Outcome::Removed => out.removed.add(size),
                Outcome::Kept => out.kept += 1,
                Outcome::Failed => out.failed += 1,
            }
        }
    }
    Ok(out)
}

/// Digests the backend lists that no location in the database names.
fn untracked(listed: &[Digest], located: &[BlobRecord]) -> Vec<Digest> {
    let known: HashSet<Digest> = located.iter().map(|record| record.blake3).collect();
    listed
        .iter()
        .copied()
        .filter(|digest| !known.contains(digest))
        .collect()
}

/// Count every mark as waiting or due, and return the due ones with their sizes.
async fn split_marks(
    store: &Arc<dyn BlobStore>,
    marks: Vec<BlobMark>,
    run: &Run,
    out: &mut GcStorage,
) -> Vec<(Digest, u64)> {
    let mut due = Vec::new();
    for mark in marks {
        let size = size_of(store, &mark).await;
        if mark.since.as_str() <= run.cutoff.as_str() {
            out.due.add(size);
            due.push((mark.blake3, size));
        } else {
            out.waiting.add(size);
        }
    }
    due
}

/// The size of a marked blob: the recorded one, or what the backend reports for bytes the
/// database does not know. Zero when neither is available.
async fn size_of(store: &Arc<dyn BlobStore>, mark: &BlobMark) -> u64 {
    match mark.size {
        Some(size) => size,
        None => store.head(&mark.blake3).await.ok().flatten().unwrap_or(0),
    }
}

/// Remove one due blob, holding its lock for the claim and the delete. The lock is never waited
/// for: a blob that someone holds is kept.
async fn remove_one(
    state: &AppState,
    backend: &str,
    store: &Arc<dyn BlobStore>,
    digest: Digest,
    run: &Run,
) -> Result<Outcome, MetaError> {
    let Some(_lock) = state.blob_locks.try_lock(backend, digest) else {
        return Ok(Outcome::Kept);
    };
    if !state
        .meta
        .claim_blob(backend, digest, &run.cutoff, &run.now)
        .await?
    {
        return Ok(Outcome::Kept);
    }
    match store.delete(&digest).await {
        Ok(()) => Ok(Outcome::Removed),
        Err(err) => {
            tracing::error!(error = %err, backend, blake3 = %digest, "deleting an unused blob failed");
            Ok(Outcome::Failed)
        }
    }
}
