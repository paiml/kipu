// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for garbage collection: what is reachable, what is marked, what may go.
//!
//! A revision is reachable when a reference of its repository points at it or at one of its
//! descendants. The walk is the recursive common table expression `REACHABLE`, built into every
//! statement that needs it. Statements that read and then write begin with `BEGIN IMMEDIATE`, so
//! a commit cannot land between the read and the write.

use kipu_core::{Algorithm, Digest};
use sqlx::sqlite::SqliteRow;
use sqlx::{AssertSqlSafe, Connection, Row, SqliteConnection, SqlitePool};

use crate::sqlite_locations::blob_from_row;
use crate::sqlite_transfer::{hex_digest, stored_size};
use crate::validate::require_algorithm;
use crate::{BlobMark, BlobRecord, Result, RevisionMarks};

const BEGIN_IMMEDIATE: &str = "BEGIN IMMEDIATE";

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
     WHERE p.storage_backend = ?1 \
     UNION SELECT blake3 FROM upload_sessions \
     WHERE backend = ?1 AND state = 'open' AND expires_at > ?2)";
/// The blobs located on the backend and the untracked digests of the call. Binds the JSON array of
/// the untracked digests as ?3.
const CANDIDATES: &str = "candidates (blake3) AS ( \
     SELECT blake3 FROM blob_locations WHERE backend = ?1 \
     UNION SELECT value FROM json_each(?3))";

const MARK_NEW_REVISIONS: &str = "INSERT INTO gc_revision_marks (repo_id, revision_id, since) \
     SELECT v.repo_id, v.id, ? FROM revisions v \
     WHERE NOT EXISTS (SELECT 1 FROM reachable r \
         WHERE r.repo_id = v.repo_id AND r.revision_id = v.id) \
     ON CONFLICT (repo_id, revision_id) DO NOTHING";
const UNMARK_REACHABLE_REVISIONS: &str = "DELETE FROM gc_revision_marks \
     WHERE (repo_id, revision_id) IN (SELECT repo_id, revision_id FROM reachable)";
const COUNT_REVISION_MARKS: &str = "SELECT COALESCE(SUM(since <= ?), 0), COUNT(*) \
     FROM gc_revision_marks";
/// Unreachable revisions marked at or before the cutoff. Binds the cutoff.
const DOOMED_SELECT: &str = "SELECT m.repo_id, m.revision_id FROM gc_revision_marks m \
     WHERE m.since <= ? AND NOT EXISTS \
     (SELECT 1 FROM reachable r WHERE r.repo_id = m.repo_id AND r.revision_id = m.revision_id)";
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
     WHERE l.backend = ? AND b.state = 'present' ORDER BY b.blake3";
/// A mark's size is known only where the blob is located on the same backend.
const LIST_BLOB_MARKS: &str = "SELECT m.blake3, m.since, \
     CASE WHEN l.backend IS NULL THEN NULL ELSE b.size END AS size \
     FROM gc_blob_marks m \
     LEFT JOIN blob_locations l ON l.blake3 = m.blake3 AND l.backend = m.backend \
     LEFT JOIN blobs b ON b.blake3 = m.blake3 \
     WHERE m.backend = ? ORDER BY m.blake3";
const MARK_UNUSED_BLOBS: &str = "INSERT INTO gc_blob_marks (backend, blake3, since) \
     SELECT ?1, c.blake3, ?2 FROM candidates c \
     WHERE c.blake3 NOT IN (SELECT blake3 FROM used) \
     ON CONFLICT (backend, blake3) DO NOTHING";
/// Marks of blobs that are used again, and of blobs that are not on the backend any more.
const UNMARK_USED_BLOBS: &str = "DELETE FROM gc_blob_marks WHERE backend = ?1 \
     AND (blake3 IN (SELECT blake3 FROM used) \
         OR blake3 NOT IN (SELECT blake3 FROM candidates))";

const DUE_MARK: &str =
    "SELECT 1 FROM gc_blob_marks WHERE backend = ? AND blake3 = ? AND since <= ?";
const LISTED_ON: &str = "SELECT 1 FROM revision_entries e \
     JOIN repos p ON p.id = e.repo_id WHERE e.blake3 = ? AND p.storage_backend = ? LIMIT 1";
const OPEN_SESSION_ON: &str = "SELECT 1 FROM upload_sessions \
     WHERE blake3 = ? AND backend = ? AND state = 'open' AND expires_at > ? LIMIT 1";
const DROP_LOCATION: &str = "DELETE FROM blob_locations WHERE blake3 = ? AND backend = ?";
const DROP_MARK: &str = "DELETE FROM gc_blob_marks WHERE backend = ? AND blake3 = ?";
/// A present blob row goes once nothing locates, lists or tombstones it.
const DROP_BLOB_ROW: &str = "DELETE FROM blobs WHERE blake3 = ?1 AND state = 'present' \
     AND NOT EXISTS (SELECT 1 FROM blob_locations WHERE blake3 = ?1) \
     AND NOT EXISTS (SELECT 1 FROM revision_entries WHERE blake3 = ?1) \
     AND NOT EXISTS (SELECT 1 FROM tombstones WHERE blake3 = ?1)";

/// Prefix a statement with the recursive walk of `REACHABLE`. Only constants are joined here.
fn with_reachable(body: &str) -> AssertSqlSafe<String> {
    AssertSqlSafe(format!("WITH RECURSIVE {REACHABLE} {body}"))
}

/// Create the temporary table `doomed` that holds the revisions to prune. A table, not a common
/// table expression, because the revisions' own marks are deleted before the revisions.
fn create_doomed() -> AssertSqlSafe<String> {
    AssertSqlSafe(format!(
        "CREATE TEMP TABLE doomed AS WITH RECURSIVE {REACHABLE} {DOOMED_SELECT}"
    ))
}

/// Prefix a statement with the candidates and the used blobs of one backend.
fn with_used_blobs(body: &str) -> AssertSqlSafe<String> {
    AssertSqlSafe(format!(
        "WITH RECURSIVE {REACHABLE}, {CANDIDATES}, {USED_ON} {body}"
    ))
}

/// Mark unreachable revisions that are not marked yet with `at`, and unmark reachable ones.
pub(crate) async fn mark_revisions(pool: &SqlitePool, at: &str) -> Result<()> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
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
pub(crate) async fn revision_marks(pool: &SqlitePool, cutoff: &str) -> Result<RevisionMarks> {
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
pub(crate) async fn prune_revisions(pool: &SqlitePool, cutoff: &str) -> Result<u64> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
    sqlx::query(create_doomed())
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
pub(crate) async fn located_blobs(pool: &SqlitePool, backend: &str) -> Result<Vec<BlobRecord>> {
    let rows = sqlx::query(LOCATED_BLOBS)
        .bind(backend)
        .fetch_all(pool)
        .await?;
    rows.iter().map(|row| blob_from_row(row, backend)).collect()
}

/// Mark the blobs of `backend` that nothing uses, and unmark the ones that are used again. The
/// candidates are the blobs located there and the untracked digests.
pub(crate) async fn mark_blobs(
    pool: &SqlitePool,
    backend: &str,
    untracked: &[Digest],
    at: &str,
) -> Result<()> {
    let listed = untracked_json(untracked)?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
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
pub(crate) async fn blob_marks(pool: &SqlitePool, backend: &str) -> Result<Vec<BlobMark>> {
    let rows = sqlx::query(LIST_BLOB_MARKS)
        .bind(backend)
        .fetch_all(pool)
        .await?;
    rows.iter().map(mark_from_row).collect()
}

/// Give up one unused blob when it is due, unused and not protected, in one write transaction.
pub(crate) async fn claim_blob(
    pool: &SqlitePool,
    backend: &str,
    blake3: Digest,
    cutoff: &str,
    now: &str,
) -> Result<bool> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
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
    conn: &mut SqliteConnection,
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
async fn release(conn: &mut SqliteConnection, backend: &str, blake3: &str) -> Result<()> {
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
fn mark_from_row(row: &SqliteRow) -> Result<BlobMark> {
    let blake3: String = row.try_get("blake3")?;
    let size: Option<i64> = row.try_get("size")?;
    Ok(BlobMark {
        blake3: hex_digest(Algorithm::Blake3, &blake3)?,
        size: size.map(stored_size).transpose()?,
        since: row.try_get("since")?,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use kipu_core::{Digest, EntityId};
    use sqlx::migrate::Migrator;

    use crate::conformance::{new_account, new_repo, request, MAIN};
    use crate::sqlite::SqliteStore;
    use crate::MetadataStore;

    const CREATED: &str = "2026-12-15T10:11:00Z";
    const EARLIER: [(&str, &str); 5] = [
        ("0001_init.sql", include_str!("../migrations/0001_init.sql")),
        (
            "0002_instance_admin.sql",
            include_str!("../migrations/0002_instance_admin.sql"),
        ),
        (
            "0003_upload_sessions.sql",
            include_str!("../migrations/0003_upload_sessions.sql"),
        ),
        (
            "0004_organizations.sql",
            include_str!("../migrations/0004_organizations.sql"),
        ),
        (
            "0005_blob_locations.sql",
            include_str!("../migrations/0005_blob_locations.sql"),
        ),
    ];

    /// Write the migrations that predate 0006 to `dir`, so the migrator can apply only them.
    fn write_earlier_migrations(dir: &Path) {
        for (name, sql) in EARLIER {
            std::fs::write(dir.join(name), sql).expect("write migration");
        }
    }

    /// Insert a revision with plain statements, because 0006 does not exist yet when it is
    /// stored. The manifest is kept verbatim, whatever its bytes.
    async fn seed_manifest(
        store: &SqliteStore,
        repo: EntityId,
        owner: EntityId,
        manifest: Vec<u8>,
    ) -> Digest {
        let revision = Digest::blake3_of(&manifest);
        sqlx::query("INSERT INTO revisions (repo_id, id, manifest_bytes, author_id, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(repo.to_string())
            .bind(revision.to_string())
            .bind(manifest)
            .bind(owner.to_string())
            .bind(CREATED)
            .execute(&store.pool)
            .await
            .expect("revision row");
        revision
    }

    /// A manifest listing `parents`, as stored by the earlier schema.
    fn manifest_with_parents(label: &str, parents: &[Digest]) -> Vec<u8> {
        let list: Vec<String> = parents.iter().map(|p| format!("\"{p}\"")).collect();
        format!(
            r#"{{"format":1,"message":"{label}","parents":[{}]}}"#,
            list.join(",")
        )
        .into_bytes()
    }

    /// The parents recorded for one revision, ordered.
    async fn parents_of(store: &SqliteStore, repo: EntityId, revision: Digest) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT parent_id FROM revision_parents \
             WHERE repo_id = ? AND revision_id = ? ORDER BY parent_id",
        )
        .bind(repo.to_string())
        .bind(revision.to_string())
        .fetch_all(&store.pool)
        .await
        .expect("parent rows")
    }

    /// A file database migrated to 0005 only, with one owner and one repository.
    async fn store_before_0006(dir: &Path) -> (SqliteStore, EntityId, EntityId) {
        let earlier = dir.join("earlier");
        std::fs::create_dir(&earlier).expect("create migrations dir");
        write_earlier_migrations(&earlier);
        let store = SqliteStore::open(dir.join("kipu.db"))
            .await
            .expect("open file database");
        Migrator::new(earlier.as_path())
            .await
            .expect("load 0001 to 0005")
            .run(&store.pool)
            .await
            .expect("apply 0001 to 0005");
        let owner = store
            .create_account(new_account("parents"))
            .await
            .expect("account");
        let repo = store
            .create_repo(new_repo("parents", "history"))
            .await
            .expect("repo");
        (store, owner.id, repo.id)
    }

    #[tokio::test]
    async fn migration_fills_parents_from_manifests_stored_before_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (store, owner, repo) = store_before_0006(dir.path()).await;
        let root = seed_manifest(&store, repo, owner, manifest_with_parents("root", &[])).await;
        let second = seed_manifest(
            &store,
            repo,
            owner,
            manifest_with_parents("second", &[root]),
        )
        .await;
        let merge = seed_manifest(
            &store,
            repo,
            owner,
            manifest_with_parents("merge", &[root, second]),
        )
        .await;
        let odd = seed_manifest(&store, repo, owner, b"not json at all".to_vec()).await;

        store.migrate().await.expect("migrate to 0006");

        assert_eq!(parents_of(&store, repo, root).await, Vec::<String>::new());
        assert_eq!(
            parents_of(&store, repo, second).await,
            vec![root.to_string()]
        );
        let mut both = vec![root.to_string(), second.to_string()];
        both.sort();
        assert_eq!(parents_of(&store, repo, merge).await, both);
        assert_eq!(
            parents_of(&store, repo, odd).await,
            Vec::<String>::new(),
            "a manifest that is not JSON records no parents"
        );
    }

    #[tokio::test]
    async fn commits_record_the_head_they_moved_from() {
        let store = SqliteStore::open_memory().await.expect("open memory");
        store.migrate().await.expect("migrate");
        let owner = store
            .create_account(new_account("linear"))
            .await
            .expect("account");
        let repo = store
            .create_repo(new_repo("linear", "line"))
            .await
            .expect("repo");
        let first = request(repo.id, MAIN, None, "one", owner.id, vec![]);
        let first_id = first.revision_id;
        store.commit_revision(first).await.expect("first commit");
        let second = request(repo.id, MAIN, Some(first_id), "two", owner.id, vec![]);
        let second_id = second.revision_id;
        store.commit_revision(second).await.expect("second commit");

        assert_eq!(
            parents_of(&store, repo.id, first_id).await,
            Vec::<String>::new()
        );
        assert_eq!(
            parents_of(&store, repo.id, second_id).await,
            vec![first_id.to_string()]
        );
    }
}
