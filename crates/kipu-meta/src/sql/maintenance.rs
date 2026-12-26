// SPDX-License-Identifier: Apache-2.0
//! The maintenance operations of the store. The statements are in `jobs` and `gc`.

use async_trait::async_trait;
use kipu_core::{Digest, EntityId};

use super::Store;
use super::{gc, jobs, moves};
use crate::{
    BackendSwitch, BlobMark, BlobRecord, Job, JobKind, JobState, MaintenanceStore, Result,
    RevisionMarks,
};

#[async_trait]
impl MaintenanceStore for Store {
    async fn start_job(
        &self,
        kind: JobKind,
        options: &str,
        started_by: &str,
        at: &str,
    ) -> Result<Option<u64>> {
        jobs::start_job(&self.pool, kind, options, started_by, at).await
    }

    async fn finish_job(&self, id: u64, state: JobState, result: &str, at: &str) -> Result<bool> {
        jobs::finish_job(&self.pool, id, state, result, at).await
    }

    async fn interrupt_jobs(&self, at: &str) -> Result<u64> {
        jobs::interrupt_jobs(&self.pool, at).await
    }

    async fn get_job(&self, id: u64) -> Result<Option<Job>> {
        jobs::get_job(&self.pool, id).await
    }

    async fn list_jobs(&self, limit: u32) -> Result<Vec<Job>> {
        jobs::list_jobs(&self.pool, limit).await
    }

    async fn set_job_progress(&self, id: u64, progress: &str) -> Result<bool> {
        moves::set_job_progress(&self.pool, id, progress).await
    }

    async fn repo_blobs(&self, repo_id: EntityId) -> Result<Vec<BlobRecord>> {
        moves::repo_blobs(&self.pool, repo_id).await
    }

    async fn switch_backend(
        &self,
        repo_id: EntityId,
        from: &str,
        to: &str,
    ) -> Result<BackendSwitch> {
        moves::switch_backend(&self.pool, repo_id, from, to).await
    }

    async fn latest_job(&self, kind: JobKind) -> Result<Option<Job>> {
        jobs::latest_job(&self.pool, kind).await
    }

    async fn mark_revisions(&self, at: &str) -> Result<()> {
        gc::mark_revisions(&self.pool, at).await
    }

    async fn revision_marks(&self, cutoff: &str) -> Result<RevisionMarks> {
        gc::revision_marks(&self.pool, cutoff).await
    }

    async fn prune_revisions(&self, cutoff: &str) -> Result<u64> {
        gc::prune_revisions(&self.pool, cutoff).await
    }

    async fn located_blobs(&self, backend: &str) -> Result<Vec<BlobRecord>> {
        gc::located_blobs(&self.pool, backend).await
    }

    async fn mark_blobs(&self, backend: &str, untracked: &[Digest], at: &str) -> Result<()> {
        gc::mark_blobs(&self.pool, backend, untracked, at).await
    }

    async fn blob_marks(&self, backend: &str) -> Result<Vec<BlobMark>> {
        gc::blob_marks(&self.pool, backend).await
    }

    async fn claim_blob(
        &self,
        backend: &str,
        blake3: Digest,
        cutoff: &str,
        now: &str,
    ) -> Result<bool> {
        gc::claim_blob(&self.pool, backend, blake3, cutoff, now).await
    }
}
