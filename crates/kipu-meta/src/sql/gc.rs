// SPDX-License-Identifier: Apache-2.0
//! Statements for garbage collection: what is reachable, what is marked, what may go.
//!
//! A revision is reachable when a reference of its repository points at it or at one of its
//! descendants. The walk is the recursive common table expression `REACHABLE`, built into every
//! statement that needs it. Statements that read and then write run in one write transaction, so
//! a commit cannot land between the read and the write.

use kipu_core::{Algorithm, Digest};
use sqlx::{AssertSqlSafe, Row};

use super::locations::blob_from_row;
use super::transfer::{hex_digest, stored_size};
use super::{begin_write, json_rows, Conn, DbRow, Pool};
use crate::validate::require_algorithm;
use crate::{BlobMark, BlobRecord, Result, RevisionMarks};

/// The revisions reachable from a reference, as the common table expression `reachable`.
const REACHABLE: &str = "reachable (repo_id, revision_id) AS ( \
     SELECT repo_id, revision_id FROM refs \
     UNION \
     SELECT p.repo_id, p.parent_id FROM revision_parents p \
     JOIN reachable r ON r.repo_id = p.repo_id AND r.revision_id = p.revision_id)";
/// The blobs that a reachable revision of a repository on the backend lists, or that an open,
/// unexpired session for the backend will bring. Binds: backend, now.
const USED_ON: &str = "used (blake3) AS ( \
     SELECT e.blake3 FROM reachable r JOIN repos p ON p.id = r.repo_id \
     JOIN revision_entries e ON e.repo_id = r.repo_id AND e.revision_id = r.revision_id \
     WHERE p.storage_backend = $1 \
     UNION SELECT blake3 FROM upload_sessions \
     WHERE backend = $1 AND state = 'open' AND expires_at > $2)";
/// The blobs located on the backend and the untracked digests of the call. Binds the JSON array of
/// the untracked digests as $3, which `json_rows` unfolds into rows.
const CANDIDATES: &str = "candidates (blake3) AS ( \
     SELECT blake3 FROM blob_locations WHERE backend = $1 UNION";

const MARK_NEW_REVISIONS: &str = "INSERT INTO gc_revision_marks (repo_id, revision_id, since) \
     SELECT v.repo_id, v.id, $1 FROM revisions v \
     WHERE NOT EXISTS (SELECT 1 FROM reachable r \
         WHERE r.repo_id = v.repo_id AND r.revision_id = v.id) \
     ON CONFLICT (repo_id, revision_id) DO NOTHING";
const UNMARK_REACHABLE_REVISIONS: &str = "DELETE FROM gc_revision_marks \
     WHERE (repo_id, revision_id) IN (SELECT repo_id, revision_id FROM reachable)";
const COUNT_REVISION_MARKS: &str = "SELECT COUNT(CASE WHEN since <= $1 THEN 1 END), COUNT(*) \
     FROM gc_revision_marks";
/// Unreachable revisions marked at or before the cutoff. Binds the cutoff.
const DOOMED_SELECT: &str = "SELECT m.repo_id, m.revision_id FROM gc_revision_marks m \
     WHERE m.since <= $1 AND NOT EXISTS \
     (SELECT CAST(1 AS BIGINT) FROM reachable r WHERE r.repo_id = m.repo_id AND r.revision_id = m.revision_id)";
/// Child rows of the doomed revisions, removed before the revisions themselves.
const DELETE_DOOMED_CHILDREN: [&str; 4] = [
    "DELETE FROM revision_entries WHERE (repo_id, revision_id) IN (SELECT * FROM doomed)",
    "DELETE FROM signatures WHERE (repo_id, revision_id) IN (SELECT * FROM doomed)",
    "DELETE FROM revision_parents WHERE (repo_id, revision_id) IN (SELECT * FROM doomed)",
    "DELETE FROM gc_revision_marks WHERE (repo_id, revision_id) IN (SELECT * FROM doomed)",
];
const DELETE_DOOMED: &str = "DELETE FROM revisions WHERE (repo_id, id) IN (SELECT * FROM doomed)";

const LOCATED_BLOBS: &str = "SELECT b.blake3, b.sha256, b.size FROM blobs b \
     JOIN blob_locations l ON l.blake3 = b.blake3 \
     WHERE l.backend = $1 AND b.state = 'present' ORDER BY b.blake3";
/// A mark's size is known only where the blob is located on the same backend.
const LIST_BLOB_MARKS: &str = "SELECT m.blake3, m.since, \
     CASE WHEN l.backend IS NULL THEN NULL ELSE b.size END AS size \
     FROM gc_blob_marks m \
     LEFT JOIN blob_locations l ON l.blake3 = m.blake3 AND l.backend = m.backend \
     LEFT JOIN blobs b ON b.blake3 = m.blake3 \
     WHERE m.backend = $1 ORDER BY m.blake3";
const MARK_UNUSED_BLOBS: &str = "INSERT INTO gc_blob_marks (backend, blake3, since) \
     SELECT $1, c.blake3, $2 FROM candidates c \
     WHERE c.blake3 NOT IN (SELECT blake3 FROM used) \
     ON CONFLICT (backend, blake3) DO NOTHING";
/// Marks of blobs that are used again, and of blobs that are not on the backend any more.
const UNMARK_USED_BLOBS: &str = "DELETE FROM gc_blob_marks WHERE backend = $1 \
     AND (blake3 IN (SELECT blake3 FROM used) \
         OR blake3 NOT IN (SELECT blake3 FROM candidates))";

const DUE_MARK: &str =
    "SELECT CAST(1 AS BIGINT) FROM gc_blob_marks WHERE backend = $1 AND blake3 = $2 AND since <= $3";
const LISTED_ON: &str = "SELECT CAST(1 AS BIGINT) FROM revision_entries e \
     JOIN repos p ON p.id = e.repo_id WHERE e.blake3 = $1 AND p.storage_backend = $2 LIMIT 1";
const OPEN_SESSION_ON: &str = "SELECT CAST(1 AS BIGINT) FROM upload_sessions \
     WHERE blake3 = $1 AND backend = $2 AND state = 'open' AND expires_at > $3 LIMIT 1";
const DROP_LOCATION: &str = "DELETE FROM blob_locations WHERE blake3 = $1 AND backend = $2";
const DROP_MARK: &str = "DELETE FROM gc_blob_marks WHERE backend = $1 AND blake3 = $2";
/// A present blob row goes once nothing locates, lists or tombstones it.
const DROP_BLOB_ROW: &str = "DELETE FROM blobs WHERE blake3 = $1 AND state = 'present' \
     AND NOT EXISTS (SELECT 1 FROM blob_locations WHERE blake3 = $1) \
     AND NOT EXISTS (SELECT 1 FROM revision_entries WHERE blake3 = $1) \
     AND NOT EXISTS (SELECT 1 FROM tombstones WHERE blake3 = $1)";

/// Prefix a statement with the recursive walk of `REACHABLE`. Only constants are joined here.
fn with_reachable(body: &str) -> AssertSqlSafe<String> {
    AssertSqlSafe(format!("WITH RECURSIVE {REACHABLE} {body}"))
}

/// The temporary table that holds the revisions to prune. A table, not a common table expression,
/// because the revisions' own marks are deleted before the revisions.
const CREATE_DOOMED: &str = "CREATE TEMP TABLE doomed (repo_id TEXT, revision_id TEXT)";

/// Fill `doomed` with the marked revisions that are still unreachable. Binds the cutoff.
fn fill_doomed() -> AssertSqlSafe<String> {
    AssertSqlSafe(format!(
        "INSERT INTO doomed WITH RECURSIVE {REACHABLE} {DOOMED_SELECT}"
    ))
}

/// Prefix a statement with the candidates and the used blobs of one backend.
fn with_used_blobs(body: &str) -> AssertSqlSafe<String> {
    let untracked = json_rows(3);
    AssertSqlSafe(format!(
        "WITH RECURSIVE {REACHABLE}, {CANDIDATES} {untracked}), {USED_ON} {body}"
    ))
}

/// Mark unreachable revisions that are not marked yet with `at`, and unmark reachable ones.
pub(crate) async fn mark_revisions(pool: &Pool, at: &str) -> Result<()> {
    let mut tx = begin_write(pool).await?;
    sqlx::query(with_reachable(MARK_NEW_REVISIONS))
        .bind(at)
        .execute(&mut *tx)
        .await?;
    sqlx::query(with_reachable(UNMARK_REACHABLE_REVISIONS))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Count the marked unreachable revisions, split at the cutoff.
pub(crate) async fn revision_marks(pool: &Pool, cutoff: &str) -> Result<RevisionMarks> {
    let (due, total): (i64, i64) = sqlx::query_as(COUNT_REVISION_MARKS)
        .bind(cutoff)
        .fetch_one(pool)
        .await?;
    let due = stored_size(due)?;
    let total = stored_size(total)?;
    Ok(RevisionMarks {
        waiting: total.saturating_sub(due),
        due,
    })
}

/// Remove the revisions marked at or before the cutoff that are still unreachable, with their
/// rows. Reachability is computed inside the transaction, so a revision that became reachable
/// after it was marked is kept.
pub(crate) async fn prune_revisions(pool: &Pool, cutoff: &str) -> Result<u64> {
    let mut tx = begin_write(pool).await?;
    sqlx::query(CREATE_DOOMED).execute(&mut *tx).await?;
    sqlx::query(fill_doomed())
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
    for statement in DELETE_DOOMED_CHILDREN {
        sqlx::query(statement).execute(&mut *tx).await?;
    }
    let done = sqlx::query(DELETE_DOOMED).execute(&mut *tx).await?;
    sqlx::query("DROP TABLE doomed").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(done.rows_affected())
}

/// Every present blob located on `backend`, ordered by digest.
pub(crate) async fn located_blobs(pool: &Pool, backend: &str) -> Result<Vec<BlobRecord>> {
    let rows = sqlx::query(LOCATED_BLOBS)
        .bind(backend)
        .fetch_all(pool)
        .await?;
    rows.iter().map(|row| blob_from_row(row, backend)).collect()
}

/// Mark the blobs of `backend` that nothing uses, and unmark the ones that are used again. The
/// candidates are the blobs located there and the untracked digests.
pub(crate) async fn mark_blobs(
    pool: &Pool,
    backend: &str,
    untracked: &[Digest],
    at: &str,
) -> Result<()> {
    let listed = untracked_json(untracked)?;
    let mut tx = begin_write(pool).await?;
    sqlx::query(with_used_blobs(MARK_UNUSED_BLOBS))
        .bind(backend)
        .bind(at)
        .bind(&listed)
        .execute(&mut *tx)
        .await?;
    sqlx::query(with_used_blobs(UNMARK_USED_BLOBS))
        .bind(backend)
        .bind(at)
        .bind(&listed)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Every mark on `backend`, ordered by digest. The size is known only where the blob is located
/// on that backend.
pub(crate) async fn blob_marks(pool: &Pool, backend: &str) -> Result<Vec<BlobMark>> {
    let rows = sqlx::query(LIST_BLOB_MARKS)
        .bind(backend)
        .fetch_all(pool)
        .await?;
    rows.iter().map(mark_from_row).collect()
}

/// Give up one unused blob when it is due, unused and not protected, in one write transaction.
pub(crate) async fn claim_blob(
    pool: &Pool,
    backend: &str,
    blake3: Digest,
    cutoff: &str,
    now: &str,
) -> Result<bool> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let mut tx = begin_write(pool).await?;
    if !may_claim(&mut tx, backend, &blake3.hex(), cutoff, now).await? {
        tx.rollback().await?;
        return Ok(false);
    }
    release(&mut tx, backend, &blake3.hex()).await?;
    tx.commit().await?;
    Ok(true)
}

/// Whether the mark is due, and no revision at all of a repository on `backend` lists the blob,
/// and no open, unexpired session for `backend` brings it.
async fn may_claim(
    conn: &mut Conn,
    backend: &str,
    blake3: &str,
    cutoff: &str,
    now: &str,
) -> Result<bool> {
    let due: Option<i64> = sqlx::query_scalar(DUE_MARK)
        .bind(backend)
        .bind(blake3)
        .bind(cutoff)
        .fetch_optional(&mut *conn)
        .await?;
    if due.is_none() {
        return Ok(false);
    }
    let listed: Option<i64> = sqlx::query_scalar(LISTED_ON)
        .bind(blake3)
        .bind(backend)
        .fetch_optional(&mut *conn)
        .await?;
    let open: Option<i64> = sqlx::query_scalar(OPEN_SESSION_ON)
        .bind(blake3)
        .bind(backend)
        .bind(now)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(listed.is_none() && open.is_none())
}

/// Remove the location and the mark on `backend`, and the blob row when nothing else needs it.
async fn release(conn: &mut Conn, backend: &str, blake3: &str) -> Result<()> {
    sqlx::query(DROP_LOCATION)
        .bind(blake3)
        .bind(backend)
        .execute(&mut *conn)
        .await?;
    sqlx::query(DROP_MARK)
        .bind(backend)
        .bind(blake3)
        .execute(&mut *conn)
        .await?;
    sqlx::query(DROP_BLOB_ROW)
        .bind(blake3)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// The untracked digests as a JSON array of hex strings, so one statement takes all of them.
fn untracked_json(untracked: &[Digest]) -> Result<String> {
    let mut items = Vec::with_capacity(untracked.len());
    for digest in untracked {
        require_algorithm(digest, Algorithm::Blake3)?;
        items.push(format!("\"{}\"", digest.hex()));
    }
    Ok(format!("[{}]", items.join(",")))
}

/// A mark row.
fn mark_from_row(row: &DbRow) -> Result<BlobMark> {
    let blake3: String = row.try_get("blake3")?;
    let size: Option<i64> = row.try_get("size")?;
    Ok(BlobMark {
        blake3: hex_digest(Algorithm::Blake3, &blake3)?,
        size: size.map(stored_size).transpose()?,
        since: row.try_get("since")?,
    })
}
