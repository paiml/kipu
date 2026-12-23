// SPDX-License-Identifier: Apache-2.0
//! Records and store operations of the maintenance jobs: garbage collection, integrity checks and
//! the list of their runs.
//!
//! A revision is reachable when a branch or tag of its repository points at it or at a revision
//! that descends from it. A blob is used on a backend when a reachable revision of a repository
//! bound to that backend lists it, whatever the state of the repository. Everything else is
//! marked with the time it was first found unused, and may be removed once the mark is old enough.

use async_trait::async_trait;
use kipu_core::{CoreError, Digest};

use crate::{BlobRecord, Result};

/// What a job does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    /// Garbage collection.
    Gc,
    /// Integrity check.
    Fsck,
}

impl JobKind {
    /// The stored keyword.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gc => "gc",
            Self::Fsck => "fsck",
        }
    }
}

impl std::str::FromStr for JobKind {
    type Err = CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, CoreError> {
        match s {
            "gc" => Ok(Self::Gc),
            "fsck" => Ok(Self::Fsck),
            _ => Err(CoreError::UnknownValue(s.to_owned())),
        }
    }
}

/// How far a job got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Still running.
    Running,
    /// Ran to its end.
    Succeeded,
    /// Ended early, or could not work on one of the backends.
    Failed,
    /// The server stopped while it ran.
    Interrupted,
}

impl JobState {
    /// The stored keyword.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Interrupted => "interrupted",
        }
    }
}

impl std::str::FromStr for JobState {
    type Err = CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, CoreError> {
        match s {
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "interrupted" => Ok(Self::Interrupted),
            _ => Err(CoreError::UnknownValue(s.to_owned())),
        }
    }
}

/// One run of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Number of the run, counting up.
    pub id: u64,
    /// What it does.
    pub kind: JobKind,
    /// How far it got.
    pub state: JobState,
    /// The options it was started with, as JSON text.
    pub options: String,
    /// Handle of the administrator who started it, or `system`.
    pub started_by: String,
    /// RFC 3339 UTC timestamp.
    pub started_at: String,
    /// RFC 3339 UTC timestamp; `None` while it runs.
    pub finished_at: Option<String>,
    /// What it found and did, as JSON text; `None` until it ends, and after an interruption.
    pub result: Option<String>,
}

/// Unreachable revisions, split by whether their grace period is over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RevisionMarks {
    /// Still inside the grace period.
    pub waiting: u64,
    /// Marked at or before the cutoff.
    pub due: u64,
}

/// An unused blob on one backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMark {
    /// The blob.
    pub blake3: Digest,
    /// Its recorded size; `None` for bytes that the database does not know on this backend.
    pub size: Option<u64>,
    /// When it was first found unused, RFC 3339 UTC.
    pub since: String,
}

/// Garbage collection, integrity checks and the runs of both.
#[async_trait]
pub trait MaintenanceStore: Send + Sync {
    /// Record a new run and return its number. `None` while another run has not ended.
    async fn start_job(
        &self,
        kind: JobKind,
        options: &str,
        started_by: &str,
        at: &str,
    ) -> Result<Option<u64>>;
    /// End a running job. False when it is not running. `Invalid` when `state` is `Running`.
    async fn finish_job(&self, id: u64, state: JobState, result: &str, at: &str) -> Result<bool>;
    /// Mark every running job interrupted; called at startup, when none can really be running.
    async fn interrupt_jobs(&self, at: &str) -> Result<u64>;
    /// One run.
    async fn get_job(&self, id: u64) -> Result<Option<Job>>;
    /// Runs, newest first.
    async fn list_jobs(&self, limit: u32) -> Result<Vec<Job>>;
    /// The newest run of one kind.
    async fn latest_job(&self, kind: JobKind) -> Result<Option<Job>>;

    /// Mark every unreachable revision that is not marked yet with `at`, and remove the marks of
    /// revisions that are reachable again.
    async fn mark_revisions(&self, at: &str) -> Result<()>;
    /// Count the marked revisions; those marked at or before `cutoff` are due.
    async fn revision_marks(&self, cutoff: &str) -> Result<RevisionMarks>;
    /// Remove every revision that was marked at or before `cutoff` and is still unreachable, with
    /// its rows. Reachability is computed again in the same write transaction. Returns how many.
    async fn prune_revisions(&self, cutoff: &str) -> Result<u64>;
    /// Every present blob located on `backend`, ordered by digest.
    async fn located_blobs(&self, backend: &str) -> Result<Vec<BlobRecord>>;
    /// Mark the unused blobs of `backend` that are not marked yet with `at`, and remove the marks
    /// of blobs that are used again or not on the backend any more. Unused are the blobs located there, and the `untracked`
    /// digests (bytes found on the backend without a location), that no reachable revision of a
    /// repository on that backend lists and that no open, unexpired upload session for that
    /// backend will bring. An `untracked` digest that has a location by now is not special.
    async fn mark_blobs(&self, backend: &str, untracked: &[Digest], at: &str) -> Result<()>;
    /// Every mark on `backend`, ordered by digest.
    async fn blob_marks(&self, backend: &str) -> Result<Vec<BlobMark>>;
    /// Give up one unused blob: in one write transaction, check that it was marked at or before
    /// `cutoff`, that no revision at all of a repository on `backend` lists it, and that no open,
    /// unexpired (at `now`) session for `backend` will bring it; then remove its location and its
    /// mark, and its blob row when it is present, has no location left and no revision lists it.
    /// True when the caller must now delete the bytes. False changes nothing.
    ///
    /// The caller holds the lock of the blob, so nobody stores it at the same time.
    async fn claim_blob(
        &self,
        backend: &str,
        blake3: Digest,
        cutoff: &str,
        now: &str,
    ) -> Result<bool>;
}
