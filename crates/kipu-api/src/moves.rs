// SPDX-License-Identifier: Apache-2.0
//! Moving a model to another storage backend.
//!
//! Each file the model lists is copied to the new backend under that blob's lock there, and
//! recorded on it. Then the repository is switched to the new backend. A file that was pushed
//! while the copy ran is caught by the switch, which then copies again. The old files stay where
//! they are until garbage collection removes the ones that no model on the old backend uses.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::{stream, StreamExt};
use kipu_core::wire_jobs::{FileTotals, JobProgress, JobRequest, MoveReport};
use kipu_core::{Digest, EntityId};
use kipu_meta::{BackendSwitch, BlobRecord, MetaError, Repo};
use kipu_storage::{BlobStore, StorageError};
use serde_json::json;

use crate::blob_locks::BlobLock;
use crate::state::AppState;

/// Files copied at the same time.
const PARALLEL: usize = 4;
/// Copy rounds before the move gives up because the model keeps changing.
const ROUNDS: usize = 5;
/// Least time between two progress writes.
const PROGRESS_EVERY: Duration = Duration::from_secs(1);
const NO_MODEL: &str = "No model has that name.";
pub(crate) const ALREADY: &str = "The model is already on that backend.";
const NO_BACKEND: &str = "The backend that holds the model is not configured on this server.";
pub(crate) const COPY_FAILED: &str =
    "A file could not be copied to the new backend, so the model stayed where it was. See the server log.";
const CHANGED: &str =
    "The model received files during every copy, so it stayed where it was. Start the move again.";
const NOT_BOUND: &str =
    "The model was moved or removed during the copy, so it stayed where it was.";

/// Split `namespace/name`. Both parts must be present and no further slash may follow.
#[must_use]
pub(crate) fn split_model(text: &str) -> Option<(&str, &str)> {
    let (namespace, name) = text.split_once('/')?;
    let whole = !namespace.is_empty() && !name.is_empty() && !name.contains('/');
    whole.then_some((namespace, name))
}

/// Where the files come from and go to. Copies only borrow these, so the progress and the tally
/// can change while the copies run.
#[derive(Clone, Copy)]
struct Ends<'a> {
    state: &'a AppState,
    from: &'a dyn BlobStore,
    from_name: &'a str,
    to: &'a dyn BlobStore,
    to_name: &'a str,
}

/// What became of one file on the new backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placed {
    /// Copied by this run.
    Copied(u64),
    /// The new backend had it already.
    Present(u64),
    /// It was purged after this round listed it, so there is nothing to copy.
    Purged,
}

/// Each file once, with its outcome from the first round that saw it.
#[derive(Default)]
struct Tally {
    placed: HashMap<Digest, Placed>,
}

impl Tally {
    /// Keep the first outcome of `digest`; a later round lists it again.
    fn add(&mut self, digest: Digest, placed: Placed) {
        self.placed.entry(digest).or_insert(placed);
    }

    /// Count the outcomes into the report.
    fn fill(&self, report: &mut MoveReport) {
        for placed in self.placed.values() {
            match *placed {
                Placed::Copied(size) => report.copied.add(size),
                Placed::Present(size) => report.present.add(size),
                Placed::Purged => {}
            }
        }
    }
}

/// Progress of the running job: the files of the current round, and when it was last written.
struct Progress {
    id: u64,
    done: FileTotals,
    total: FileTotals,
    last_write: Option<Instant>,
}

impl Progress {
    fn new(id: u64) -> Self {
        Self {
            id,
            done: FileTotals::default(),
            total: FileTotals::default(),
            last_write: None,
        }
    }

    /// A round starts with the files it lists.
    fn begin_round(&mut self, blobs: &[BlobRecord]) {
        self.done = FileTotals::default();
        self.total = FileTotals::default();
        for blob in blobs {
            self.total.add(blob.size);
        }
    }

    /// One more file is done. The text to save, at most once a second.
    fn file_done(&mut self, size: u64) -> Option<String> {
        self.done.add(size);
        if self
            .last_write
            .is_some_and(|at| at.elapsed() < PROGRESS_EVERY)
        {
            return None;
        }
        self.last_write = Some(Instant::now());
        let progress = JobProgress {
            done: self.done,
            total: self.total,
        };
        Some(json!(progress).to_string())
    }
}

/// Count a file as done, and save the progress when it is time to. A failure to save it does not
/// stop the move.
async fn save_progress(ends: Ends<'_>, progress: &Mutex<&mut Progress>, size: u64) {
    let (id, text) = {
        let mut progress = progress.lock().unwrap_or_else(PoisonError::into_inner);
        (progress.id, progress.file_done(size))
    };
    let Some(text) = text else {
        return;
    };
    if let Err(err) = ends.state.meta.set_job_progress(id, &text).await {
        tracing::warn!(error = %err, job = id, "saving the progress of a move failed");
    }
}

/// Move the model named in `request` to the backend it names, and report what happened. The
/// model stays where it was unless every file is on the new backend and the switch was made.
pub(crate) async fn run(
    state: &AppState,
    id: u64,
    request: &JobRequest,
) -> Result<MoveReport, MetaError> {
    let model = request.model.clone().unwrap_or_default();
    let to = request.to.clone().unwrap_or_default();
    let mut report = MoveReport {
        model: model.clone(),
        to: to.clone(),
        ..MoveReport::default()
    };
    let Some(repo) = find_repo(state, &model).await? else {
        report.error = Some(NO_MODEL.to_owned());
        return Ok(report);
    };
    report.from = repo.storage_backend.clone();
    if report.from == to {
        report.error = Some(ALREADY.to_owned());
        return Ok(report);
    }
    let (Some(from), Some(target)) = (state.blobs.get(&report.from), state.blobs.get(&to)) else {
        report.error = Some(NO_BACKEND.to_owned());
        return Ok(report);
    };
    let ends = Ends {
        state,
        from: from.as_ref(),
        from_name: &report.from,
        to: target.as_ref(),
        to_name: &to,
    };
    let mut progress = Progress::new(id);
    let mut tally = Tally::default();
    let stopped = move_repo(ends, &repo, &mut progress, &mut tally).await?;
    tally.fill(&mut report);
    report.error = stopped.map(str::to_owned);
    Ok(report)
}

async fn find_repo(state: &AppState, model: &str) -> Result<Option<Repo>, MetaError> {
    let Some((namespace, name)) = split_model(model) else {
        return Ok(None);
    };
    state.meta.get_repo(namespace, name).await
}

/// Copy and switch, up to [`ROUNDS`] times. `None` when the model is now on the new backend;
/// otherwise the sentence that says why it stayed. A database failure is returned as an error.
async fn move_repo(
    ends: Ends<'_>,
    repo: &Repo,
    progress: &mut Progress,
    tally: &mut Tally,
) -> Result<Option<&'static str>, MetaError> {
    for _ in 0..ROUNDS {
        let copied = copy_round(ends, repo.id, progress, tally).await;
        if !fully_copied(copied, repo)? {
            return Ok(Some(COPY_FAILED));
        }
        let switched = switch(ends, repo.id).await?;
        if !matches!(switched, BackendSwitch::Missing(_)) {
            return Ok((switched == BackendSwitch::NotBound).then_some(NOT_BOUND));
        }
    }
    Ok(Some(CHANGED))
}

/// Bind the repository to the new backend, when every file it lists is there.
async fn switch(ends: Ends<'_>, repo_id: EntityId) -> Result<BackendSwitch, MetaError> {
    let meta = &ends.state.meta;
    meta.switch_backend(repo_id, ends.from_name, ends.to_name)
        .await
}

/// Whether the round copied every file. A file that could not be copied is logged; a database
/// failure is returned as an error.
fn fully_copied(round: Result<(), Fault>, repo: &Repo) -> Result<bool, MetaError> {
    match round {
        Ok(()) => Ok(true),
        Err(Fault::Store(err)) => Err(err),
        Err(Fault::Copy(err)) => {
            tracing::error!(error = %err, model = %repo.name, "copying a file for a move failed");
            Ok(false)
        }
    }
}

/// Why a copy round stopped.
#[derive(Debug)]
enum Fault {
    /// The database failed; the job ends with the store error.
    Store(MetaError),
    /// A backend failed, or a source file did not hold the bytes its digest names.
    Copy(StorageError),
}

impl From<MetaError> for Fault {
    fn from(err: MetaError) -> Self {
        Self::Store(err)
    }
}

impl From<StorageError> for Fault {
    fn from(err: StorageError) -> Self {
        Self::Copy(err)
    }
}

/// Place every file the repository lists on the new backend, [`PARALLEL`] at a time. The first
/// failure stops the round; the files placed before it stay placed.
async fn copy_round(
    ends: Ends<'_>,
    repo_id: EntityId,
    progress: &mut Progress,
    tally: &mut Tally,
) -> Result<(), Fault> {
    let blobs = ends.state.meta.repo_blobs(repo_id).await?;
    progress.begin_round(&blobs);
    let progress = Mutex::new(progress);
    let mut placing = stream::iter(blobs)
        .map(|blob| place_and_count(ends, blob, &progress))
        .buffer_unordered(PARALLEL);
    // Nothing may be awaited in this loop but the stream. The copies only advance while it is
    // polled, and one of them can be inside a write transaction that everything else waits for.
    while let Some(outcome) = placing.next().await {
        let (digest, placed) = outcome?;
        tally.add(digest, placed);
    }
    Ok(())
}

/// Place one file, then count it in the progress of the round.
async fn place_and_count(
    ends: Ends<'_>,
    blob: BlobRecord,
    progress: &Mutex<&mut Progress>,
) -> Result<(Digest, Placed), Fault> {
    let (digest, placed) = place(ends, blob).await?;
    let size = match placed {
        Placed::Copied(size) | Placed::Present(size) => size,
        Placed::Purged => 0,
    };
    save_progress(ends, progress, size).await;
    Ok((digest, placed))
}

/// Hold the file on both backends, locked by name as a purge locks them, so that neither waits for
/// the other. A purge then removes the file before this copy starts or after it is recorded.
async fn lock_both(ends: Ends<'_>, digest: Digest) -> [BlobLock; 2] {
    let locks = &ends.state.blob_locks;
    let mut names = [ends.from_name, ends.to_name];
    names.sort_unstable();
    [
        locks.lock(names[0], digest).await,
        locks.lock(names[1], digest).await,
    ]
}

/// Put one file on the new backend while it is locked on both. A file that the new backend has is not
/// copied again; the bytes are written and the location recorded in the same step.
async fn place(ends: Ends<'_>, blob: BlobRecord) -> Result<(Digest, Placed), Fault> {
    let digest = blob.blake3;
    let size = blob.size;
    let _locks = lock_both(ends, digest).await;
    if ends
        .state
        .meta
        .blob_on(digest, ends.to_name)
        .await?
        .is_some()
    {
        return Ok((digest, Placed::Present(size)));
    }
    if ends.state.meta.blob_backends(digest).await?.is_empty() {
        return Ok((digest, Placed::Purged));
    }
    if ends.to.head(&digest).await?.is_some() {
        record(ends, &blob).await?;
        return Ok((digest, Placed::Present(size)));
    }
    let stream = ends.from.get(&digest, None).await?;
    ends.to.put(&digest, stream).await?;
    record(ends, &blob).await?;
    Ok((digest, Placed::Copied(size)))
}

/// Record the file as located on the new backend.
async fn record(ends: Ends<'_>, blob: &BlobRecord) -> Result<(), MetaError> {
    ends.state
        .meta
        .put_blob_record(BlobRecord {
            blake3: blob.blake3,
            sha256: blob.sha256,
            size: blob.size,
            backend: ends.to_name.to_owned(),
        })
        .await
}
