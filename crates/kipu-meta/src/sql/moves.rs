// SPDX-License-Identifier: Apache-2.0
//! Statements for moving a repository to another storage backend: the progress of a running job,
//! the blobs that a repository lists, and the switch of its backend.
//!
//! A switch checks and writes in one write transaction, so a blob that lands on the old backend
//! cannot slip between the check and the switch: its upload session is aborted by the switch.

use kipu_core::EntityId;

use super::locations::blob_from_row;
use super::store::to_i64;
use super::transfer::stored_size;
use super::{begin_write, write_one, Pool};
use crate::{BackendSwitch, BlobRecord, Result};

const SET_PROGRESS: &str = "UPDATE jobs SET progress = $1 WHERE id = $2 AND state = 'running'";
const BACKEND_OF: &str = "SELECT storage_backend FROM repos WHERE id = $1";
/// The present blobs that the revisions of a repository list, each once.
const LISTED_BLOBS: &str = "SELECT DISTINCT b.blake3, b.sha256, b.size FROM revision_entries e \
     JOIN blobs b ON b.blake3 = e.blake3 \
     WHERE e.repo_id = $1 AND b.state = 'present' ORDER BY b.blake3";
/// The present blobs that the revisions of a repository list and that are not located on the new
/// backend. Binds the repository and the new backend.
const MISSING_ON: &str = "SELECT COUNT(DISTINCT e.blake3) FROM revision_entries e \
     JOIN blobs b ON b.blake3 = e.blake3 \
     WHERE e.repo_id = $1 AND b.state = 'present' \
     AND NOT EXISTS (SELECT 1 FROM blob_locations l WHERE l.blake3 = e.blake3 AND l.backend = $2)";
const SET_BACKEND: &str = "UPDATE repos SET storage_backend = $1 WHERE id = $2";
const ABORT_UPLOADS: &str =
    "UPDATE upload_sessions SET state = 'aborted' WHERE repo_id = $1 AND state = 'open'";

/// Say how far a running run got. False when the run is not running, or does not exist.
pub(crate) async fn set_job_progress(pool: &Pool, id: u64, progress: &str) -> Result<bool> {
    let Ok(key) = to_i64(id) else {
        return Ok(false);
    };
    let statement = sqlx::query(SET_PROGRESS).bind(progress).bind(key);
    Ok(write_one(pool, statement).await? == 1)
}

/// The present blobs that the revisions of a repository list, once each, ordered by digest. Each
/// carries the repository's backend. Empty for an unknown repository.
pub(crate) async fn repo_blobs(pool: &Pool, repo_id: EntityId) -> Result<Vec<BlobRecord>> {
    let key = repo_id.to_string();
    let backend: Option<String> = sqlx::query_scalar(BACKEND_OF)
        .bind(&key)
        .fetch_optional(pool)
        .await?;
    let Some(backend) = backend else {
        return Ok(Vec::new());
    };
    let rows = sqlx::query(LISTED_BLOBS).bind(&key).fetch_all(pool).await?;
    rows.iter()
        .map(|row| blob_from_row(row, &backend))
        .collect()
}

/// Bind a repository from `from` to `to`, when it is bound to `from` and every present blob its
/// revisions list is located on `to`. A switch aborts the open upload sessions of the repository.
pub(crate) async fn switch_backend(
    pool: &Pool,
    repo_id: EntityId,
    from: &str,
    to: &str,
) -> Result<BackendSwitch> {
    let key = repo_id.to_string();
    let mut tx = begin_write(pool).await?;
    let bound: Option<String> = sqlx::query_scalar(BACKEND_OF)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await?;
    if bound.as_deref() != Some(from) {
        return Ok(BackendSwitch::NotBound);
    }
    let missing: i64 = sqlx::query_scalar(MISSING_ON)
        .bind(&key)
        .bind(to)
        .fetch_one(&mut *tx)
        .await?;
    if missing > 0 {
        return Ok(BackendSwitch::Missing(stored_size(missing)?));
    }
    sqlx::query(SET_BACKEND)
        .bind(to)
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    sqlx::query(ABORT_UPLOADS)
        .bind(&key)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(BackendSwitch::Switched)
}
