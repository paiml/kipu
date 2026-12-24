// SPDX-License-Identifier: Apache-2.0
//! Statements for tags, visibility, repository removal and purging blobs.

use kipu_core::{Algorithm, Digest, EntityId, Visibility};
use sqlx::Row;

use super::store::{classify, repo_from_row};
use super::{begin_write, write_one, Conn, Pool};
use crate::lifecycle::Tombstone;
use crate::validate::require_algorithm;
use crate::{MetaError, Repo, RepoState, Result};

const CREATE_TAG: &str = "INSERT INTO refs (repo_id, name, revision_id, updated_at, updated_by) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (repo_id, name) DO NOTHING";
const KNOWN_REVISION: &str =
    "SELECT CAST(1 AS BIGINT) FROM revisions WHERE repo_id = $1 AND id = $2";
const DELETE_REF: &str = "DELETE FROM refs WHERE repo_id = $1 AND name = $2";
const SET_VISIBILITY: &str = "UPDATE repos SET visibility = $1 WHERE id = $2";
const SET_STATE: &str = "UPDATE repos SET state = $1, deleted_at = $2 WHERE id = $3 AND state = $4";
const LIST_BY_STATE: &str = "SELECT id, namespace, name, visibility, storage_backend, \
     default_branch, state, deleted_at FROM repos WHERE state = $1 \
     ORDER BY namespace, name LIMIT $2";
const DELETE_REPO: &str = "DELETE FROM repos WHERE id = $1 AND state = 'soft_deleted'";
const BLOB_REPOS: &str = "SELECT DISTINCT r.namespace, r.name FROM revision_entries e \
     JOIN repos r ON r.id = e.repo_id WHERE e.blake3 = $1 ORDER BY r.namespace, r.name";
const PURGE_BLOB: &str = "UPDATE blobs SET state = 'purged', purged_at = $1, purge_reason = $2 \
     WHERE blake3 = $3 AND state = 'present'";
const DELETE_LOCATIONS: &str = "DELETE FROM blob_locations WHERE blake3 = $1";
const INSERT_TOMBSTONE: &str = "INSERT INTO tombstones (blake3, reason, at, refuse_reupload) \
     VALUES ($1, $2, $3, $4) ON CONFLICT (blake3) DO NOTHING";
const GET_TOMBSTONE: &str =
    "SELECT blake3, reason, at, refuse_reupload FROM tombstones WHERE blake3 = $1";
const PURGED_IN_REVISION: &str = "SELECT DISTINCT e.blake3 FROM revision_entries e \
     JOIN blobs b ON b.blake3 = e.blake3 \
     WHERE e.repo_id = $1 AND e.revision_id = $2 AND b.state = 'purged'";
/// Statements that remove the rows of a repository, children before parents.
const REPO_CHILDREN: [&str; 11] = [
    "DELETE FROM repo_facets WHERE repo_id = $1",
    "DELETE FROM repo_search WHERE repo_id = $1",
    "DELETE FROM signatures WHERE repo_id = $1",
    "DELETE FROM revision_entries WHERE repo_id = $1",
    "DELETE FROM refs WHERE repo_id = $1",
    "DELETE FROM gc_revision_marks WHERE repo_id = $1",
    "DELETE FROM revision_parents WHERE repo_id = $1",
    "DELETE FROM revisions WHERE repo_id = $1",
    "DELETE FROM repo_grants WHERE repo_id = $1",
    "DELETE FROM redirects WHERE repo_id = $1",
    "DELETE FROM upload_sessions WHERE repo_id = $1",
];

/// Create a tag; `false` when the name is already used. The revision must belong to the repository.
pub(crate) async fn create_tag(
    pool: &Pool,
    repo_id: EntityId,
    name: &str,
    revision: Digest,
    by: EntityId,
    at: &str,
) -> Result<bool> {
    let known: Option<i64> = sqlx::query_scalar(KNOWN_REVISION)
        .bind(repo_id.to_string())
        .bind(revision.to_string())
        .fetch_optional(pool)
        .await?;
    if known.is_none() {
        return Err(MetaError::NotFound);
    }
    let statement = sqlx::query(CREATE_TAG)
        .bind(repo_id.to_string())
        .bind(name)
        .bind(revision.to_string())
        .bind(at)
        .bind(by.to_string());
    let changed = write_one(pool, statement).await.map_err(classify)?;
    Ok(changed == 1)
}

/// Remove a reference; `false` when it did not exist.
pub(crate) async fn delete_ref(pool: &Pool, repo_id: EntityId, name: &str) -> Result<bool> {
    let statement = sqlx::query(DELETE_REF).bind(repo_id.to_string()).bind(name);
    let changed = write_one(pool, statement).await?;
    Ok(changed == 1)
}

/// Change a repository's visibility; `false` when it does not exist.
pub(crate) async fn set_visibility(
    pool: &Pool,
    repo_id: EntityId,
    visibility: Visibility,
) -> Result<bool> {
    let statement = sqlx::query(SET_VISIBILITY)
        .bind(visibility.as_str())
        .bind(repo_id.to_string());
    let changed = write_one(pool, statement).await?;
    Ok(changed == 1)
}

/// Move a repository from state `from` to `to`, stamping `deleted_at`. `false` when it was not in
/// state `from`.
pub(crate) async fn transition_repo(
    pool: &Pool,
    repo_id: EntityId,
    from: RepoState,
    to: RepoState,
    deleted_at: Option<&str>,
) -> Result<bool> {
    let statement = sqlx::query(SET_STATE)
        .bind(to.as_str())
        .bind(deleted_at)
        .bind(repo_id.to_string())
        .bind(from.as_str());
    let changed = write_one(pool, statement).await?;
    Ok(changed == 1)
}

/// Repositories in `state`, ordered by namespace and name.
pub(crate) async fn list_repos_in_state(
    pool: &Pool,
    state: RepoState,
    limit: u32,
) -> Result<Vec<Repo>> {
    let rows = sqlx::query(LIST_BY_STATE)
        .bind(state.as_str())
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    rows.iter().map(repo_from_row).collect()
}

/// Remove a soft-deleted repository and everything that belongs to it, in one transaction.
/// Blob rows stay: other repositories may share them, and garbage collection decides.
pub(crate) async fn delete_repo_rows(pool: &Pool, repo_id: EntityId) -> Result<bool> {
    let mut tx = begin_write(pool).await?;
    if delete_repo_in(&mut tx, &repo_id.to_string()).await? == 1 {
        tx.commit().await?;
        return Ok(true);
    }
    tx.rollback().await?;
    Ok(false)
}

/// The statements of [`delete_repo_rows`]. Returns 0 when the repository is not soft-deleted, and
/// then the caller must roll back.
pub(super) async fn delete_repo_in(conn: &mut Conn, id: &str) -> Result<u64> {
    for statement in REPO_CHILDREN {
        sqlx::query(statement).bind(id).execute(&mut *conn).await?;
    }
    let done = sqlx::query(DELETE_REPO)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(done.rows_affected())
}

/// `(namespace, name)` of every repository whose revisions list the blob.
pub(crate) async fn blob_repos(pool: &Pool, blake3: Digest) -> Result<Vec<(String, String)>> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let rows = sqlx::query(BLOB_REPOS)
        .bind(blake3.hex())
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|row| Ok((row.try_get("namespace")?, row.try_get("name")?)))
        .collect()
}

/// Mark a blob purged and write its tombstone. `false` when it was not present.
pub(crate) async fn purge_blob(
    pool: &Pool,
    blake3: Digest,
    reason: &str,
    at: &str,
    refuse_reupload: bool,
) -> Result<bool> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let mut tx = begin_write(pool).await?;
    let done = sqlx::query(PURGE_BLOB)
        .bind(at)
        .bind(reason)
        .bind(blake3.hex())
        .execute(&mut *tx)
        .await?;
    if done.rows_affected() == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    sqlx::query(DELETE_LOCATIONS)
        .bind(blake3.hex())
        .execute(&mut *tx)
        .await?;
    sqlx::query(INSERT_TOMBSTONE)
        .bind(blake3.hex())
        .bind(reason)
        .bind(at)
        .bind(i64::from(refuse_reupload))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// The tombstone of a purged blob, if one was written.
pub(crate) async fn tombstone(pool: &Pool, blake3: Digest) -> Result<Option<Tombstone>> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let row = sqlx::query(GET_TOMBSTONE)
        .bind(blake3.hex())
        .fetch_optional(pool)
        .await?;
    row.map(|row| {
        let refuse: i64 = row.try_get("refuse_reupload")?;
        Ok(Tombstone {
            blake3,
            reason: row.try_get("reason")?,
            at: row.try_get("at")?,
            refuse_reupload: refuse != 0,
        })
    })
    .transpose()
}

/// Digests of purged blobs among the files of one revision.
pub(crate) async fn purged_digests(
    pool: &Pool,
    repo_id: EntityId,
    revision: Digest,
) -> Result<Vec<Digest>> {
    let rows = sqlx::query(PURGED_IN_REVISION)
        .bind(repo_id.to_string())
        .bind(revision.to_string())
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|row| {
            let hex: String = row.try_get("blake3")?;
            Digest::from_hex(Algorithm::Blake3, &hex)
                .map_err(|_| MetaError::Invalid(format!("stored digest is malformed: {hex}")))
        })
        .collect()
}
