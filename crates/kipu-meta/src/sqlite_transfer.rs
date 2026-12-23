// SPDX-License-Identifier: Apache-2.0
//! SQLite queries for repository listing, blobs, revisions, references and upload sessions.

use kipu_core::{Algorithm, Digest, EntityId, IdKind};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::sqlite::{repo_from_row, stored, stored_id, to_i64};
use crate::validate::require_algorithm;
use crate::{
    BlobRecord, EntryRow, MetaError, NewUpload, RefRecord, Repo, Result, RevisionRecord, Upload,
    UploadState,
};

const LIST_REPOS: &str = "SELECT id, namespace, name, visibility, storage_backend, \
     default_branch, state, deleted_at FROM repos \
     WHERE state = 'active' AND (namespace, name) > (?, ?) \
     ORDER BY namespace, name LIMIT ?";
const REPO_BY_ID: &str = "SELECT id, namespace, name, visibility, storage_backend, \
     default_branch, state, deleted_at FROM repos WHERE id = ?";
const GET_BLOB: &str = "SELECT blake3, sha256, size, backend FROM blobs \
     WHERE blake3 = ? AND state = 'present'";
const GET_REVISION: &str = "SELECT id, manifest_bytes, author_id, created_at \
     FROM revisions WHERE repo_id = ? AND id = ?";
const LIST_ENTRIES: &str = "SELECT path, blake3, size, mode FROM revision_entries \
     WHERE repo_id = ? AND revision_id = ? ORDER BY path";
const REVISION_TOTALS: &str = "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM revision_entries \
     WHERE repo_id = ? AND revision_id = ?";
const COUNT_REVISIONS: &str = "SELECT COUNT(*) FROM revisions WHERE repo_id = ?";
const LIST_REFS: &str =
    "SELECT name, revision_id, updated_at FROM refs WHERE repo_id = ? ORDER BY name";
const INSERT_UPLOAD: &str = "INSERT INTO upload_sessions \
     (id, repo_id, account_id, blake3, sha256, size, backend, state, expires_at) \
     VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)";
const GET_UPLOAD: &str =
    "SELECT id, repo_id, account_id, blake3, sha256, size, backend, state, expires_at \
     FROM upload_sessions WHERE id = ?";
const FIND_UPLOAD: &str =
    "SELECT id, repo_id, account_id, blake3, sha256, size, backend, state, expires_at \
     FROM upload_sessions WHERE repo_id = ? AND account_id = ? AND blake3 = ? \
     AND state = 'open' AND expires_at > ? ORDER BY expires_at DESC LIMIT 1";
const CLOSE_UPLOAD: &str = "UPDATE upload_sessions SET state = ? WHERE id = ? AND state = 'open'";
const OPEN_EXPIRED: &str =
    "SELECT id FROM upload_sessions WHERE state = 'open' AND expires_at <= ?";

/// Active repositories after `(namespace, name)`, in that order.
pub(crate) async fn list_repos(
    pool: &SqlitePool,
    after: Option<(&str, &str)>,
    limit: u32,
) -> Result<Vec<Repo>> {
    let (namespace, name) = after.unwrap_or(("", ""));
    let rows = sqlx::query(LIST_REPOS)
        .bind(namespace)
        .bind(name)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    rows.iter().map(repo_from_row).collect()
}

/// A repository by id.
pub(crate) async fn get_repo_by_id(pool: &SqlitePool, id: EntityId) -> Result<Option<Repo>> {
    let row = sqlx::query(REPO_BY_ID)
        .bind(id.to_string())
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(repo_from_row).transpose()
}

/// The present blob with this BLAKE3 digest.
pub(crate) async fn get_blob(pool: &SqlitePool, blake3: Digest) -> Result<Option<BlobRecord>> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let row = sqlx::query(GET_BLOB)
        .bind(blake3.hex())
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(blob_from_row).transpose()
}

fn blob_from_row(row: &SqliteRow) -> Result<BlobRecord> {
    let blake3: String = row.try_get("blake3")?;
    let sha256: Option<String> = row.try_get("sha256")?;
    let size: i64 = row.try_get("size")?;
    Ok(BlobRecord {
        blake3: hex_digest(Algorithm::Blake3, &blake3)?,
        sha256: sha256
            .map(|hex| hex_digest(Algorithm::Sha256, &hex))
            .transpose()?,
        size: stored_size(size)?,
        backend: row.try_get("backend")?,
    })
}

/// One revision of a repository.
pub(crate) async fn get_revision(
    pool: &SqlitePool,
    repo_id: EntityId,
    id: Digest,
) -> Result<Option<RevisionRecord>> {
    let row = sqlx::query(GET_REVISION)
        .bind(repo_id.to_string())
        .bind(id.to_string())
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(revision_from_row).transpose()
}

fn revision_from_row(row: &SqliteRow) -> Result<RevisionRecord> {
    let id: String = row.try_get("id")?;
    let author: String = row.try_get("author_id")?;
    Ok(RevisionRecord {
        id: stored(&id, "revision id")?,
        manifest_bytes: row.try_get("manifest_bytes")?,
        author: stored_id(IdKind::Account, &author)?,
        created_at: row.try_get("created_at")?,
    })
}

/// Files of a revision, ordered by path.
pub(crate) async fn list_entries(
    pool: &SqlitePool,
    repo_id: EntityId,
    revision: Digest,
) -> Result<Vec<EntryRow>> {
    let rows = sqlx::query(LIST_ENTRIES)
        .bind(repo_id.to_string())
        .bind(revision.to_string())
        .fetch_all(pool)
        .await?;
    rows.iter().map(entry_from_row).collect()
}

fn entry_from_row(row: &SqliteRow) -> Result<EntryRow> {
    let blake3: String = row.try_get("blake3")?;
    let size: i64 = row.try_get("size")?;
    Ok(EntryRow {
        path: row.try_get("path")?,
        blake3: hex_digest(Algorithm::Blake3, &blake3)?,
        size: stored_size(size)?,
        mode: row.try_get("mode")?,
    })
}

/// Number of files and their total size in one revision.
pub(crate) async fn revision_totals(
    pool: &SqlitePool,
    repo_id: EntityId,
    revision: Digest,
) -> Result<(u64, u64)> {
    let (files, size): (i64, i64) = sqlx::query_as(REVISION_TOTALS)
        .bind(repo_id.to_string())
        .bind(revision.to_string())
        .fetch_one(pool)
        .await?;
    Ok((stored_size(files)?, stored_size(size)?))
}

/// The number of revisions of a repository.
pub(crate) async fn count_revisions(pool: &SqlitePool, repo_id: EntityId) -> Result<u64> {
    let count: i64 = sqlx::query_scalar(COUNT_REVISIONS)
        .bind(repo_id.to_string())
        .fetch_one(pool)
        .await?;
    stored_size(count)
}

/// Branches and tags of a repository, ordered by name.
pub(crate) async fn list_refs(pool: &SqlitePool, repo_id: EntityId) -> Result<Vec<RefRecord>> {
    let rows = sqlx::query(LIST_REFS)
        .bind(repo_id.to_string())
        .fetch_all(pool)
        .await?;
    rows.iter().map(ref_from_row).collect()
}

fn ref_from_row(row: &SqliteRow) -> Result<RefRecord> {
    let revision: String = row.try_get("revision_id")?;
    Ok(RefRecord {
        name: row.try_get("name")?,
        revision: stored(&revision, "reference target")?,
        updated_at: row.try_get("updated_at")?,
    })
}

/// Open a session for one blob.
pub(crate) async fn create_upload(pool: &SqlitePool, new: NewUpload) -> Result<()> {
    require_algorithm(&new.blake3, Algorithm::Blake3)?;
    require_algorithm(&new.sha256, Algorithm::Sha256)?;
    if new.id.kind() != IdKind::Upload {
        return Err(MetaError::Invalid(
            "upload id has the wrong kind".to_owned(),
        ));
    }
    sqlx::query(INSERT_UPLOAD)
        .bind(new.id.to_string())
        .bind(new.repo_id.to_string())
        .bind(new.account_id.to_string())
        .bind(new.blake3.hex())
        .bind(new.sha256.hex())
        .bind(to_i64(new.size)?)
        .bind(new.backend)
        .bind(new.expires_at)
        .execute(pool)
        .await?;
    Ok(())
}

/// A session by id, in any state.
pub(crate) async fn get_upload(pool: &SqlitePool, id: EntityId) -> Result<Option<Upload>> {
    let row = sqlx::query(GET_UPLOAD)
        .bind(id.to_string())
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(upload_from_row).transpose()
}

/// The open, unexpired session of this account for this blob in this repository.
pub(crate) async fn find_open_upload(
    pool: &SqlitePool,
    repo_id: EntityId,
    account_id: EntityId,
    blake3: Digest,
    now: &str,
) -> Result<Option<Upload>> {
    let row = sqlx::query(FIND_UPLOAD)
        .bind(repo_id.to_string())
        .bind(account_id.to_string())
        .bind(blake3.hex())
        .bind(now)
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(upload_from_row).transpose()
}

/// Move an open session to `state`. False when it was not open.
pub(crate) async fn set_upload_state(
    pool: &SqlitePool,
    id: EntityId,
    state: UploadState,
) -> Result<bool> {
    let done = sqlx::query(CLOSE_UPLOAD)
        .bind(state.as_str())
        .bind(id.to_string())
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Abort every open session that lapsed at or before `now`, and return their ids.
pub(crate) async fn expire_uploads(pool: &SqlitePool, now: &str) -> Result<Vec<EntityId>> {
    let ids: Vec<String> = sqlx::query_scalar(OPEN_EXPIRED)
        .bind(now)
        .fetch_all(pool)
        .await?;
    let mut expired = Vec::with_capacity(ids.len());
    for text in ids {
        let id = stored_id(IdKind::Upload, &text)?;
        if set_upload_state(pool, id, UploadState::Aborted).await? {
            expired.push(id);
        }
    }
    Ok(expired)
}

fn upload_from_row(row: &SqliteRow) -> Result<Upload> {
    let id: String = row.try_get("id")?;
    let repo_id: String = row.try_get("repo_id")?;
    let account_id: String = row.try_get("account_id")?;
    let blake3: String = row.try_get("blake3")?;
    let sha256: Option<String> = row.try_get("sha256")?;
    let size: i64 = row.try_get("size")?;
    let state: String = row.try_get("state")?;
    Ok(Upload {
        spec: NewUpload {
            id: stored_id(IdKind::Upload, &id)?,
            repo_id: stored_id(IdKind::Repo, &repo_id)?,
            account_id: stored_id(IdKind::Account, &account_id)?,
            blake3: hex_digest(Algorithm::Blake3, &blake3)?,
            sha256: hex_digest(Algorithm::Sha256, &sha256.unwrap_or_default())?,
            size: stored_size(size)?,
            backend: row.try_get("backend")?,
            expires_at: row.try_get("expires_at")?,
        },
        state: stored(&state, "upload state")?,
    })
}

pub(crate) fn hex_digest(algorithm: Algorithm, hex: &str) -> Result<Digest> {
    Digest::from_hex(algorithm, hex)
        .map_err(|_| MetaError::Invalid(format!("stored digest is malformed: {hex}")))
}

pub(crate) fn stored_size(size: i64) -> Result<u64> {
    u64::try_from(size).map_err(|_| MetaError::Invalid(format!("stored size is negative: {size}")))
}
