// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for the backends that hold a blob: recording a location, looking one up,
//! and the totals shown per backend.

use kipu_core::{Algorithm, Digest};
use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::sqlite::to_i64;
use crate::sqlite_admin::unsigned;
use crate::sqlite_transfer::{hex_digest, stored_size};
use crate::validate::require_algorithm;
use crate::{BackendTotals, BlobRecord, Result};

const INSERT_BLOB: &str = "INSERT INTO blobs (blake3, sha256, size, backend, state) \
     VALUES (?, ?, ?, ?, 'present') ON CONFLICT (blake3) DO UPDATE \
     SET state = 'present', backend = excluded.backend, purged_at = NULL, purge_reason = NULL \
     WHERE blobs.state = 'purged'";
const ADD_LOCATION: &str = "INSERT INTO blob_locations (blake3, backend) VALUES (?, ?) \
     ON CONFLICT (blake3, backend) DO NOTHING";
/// A recorded blob is no longer unused on this backend, so its garbage collection mark goes.
const CLEAR_MARK: &str = "DELETE FROM gc_blob_marks WHERE backend = ? AND blake3 = ?";
/// The size of a present blob located on a backend; the commit check uses it.
pub(crate) const SIZE_ON: &str = "SELECT b.size FROM blobs b \
     JOIN blob_locations l ON l.blake3 = b.blake3 \
     WHERE b.blake3 = ? AND l.backend = ? AND b.state = 'present'";
const BLOB_ON: &str = "SELECT b.blake3, b.sha256, b.size FROM blobs b \
     JOIN blob_locations l ON l.blake3 = b.blake3 \
     WHERE b.blake3 = ? AND l.backend = ? AND b.state = 'present'";
const BLOB_BACKENDS: &str = "SELECT l.backend FROM blob_locations l \
     JOIN blobs b ON b.blake3 = l.blake3 \
     WHERE l.blake3 = ? AND b.state = 'present' \
     ORDER BY (l.backend = b.backend) DESC, l.backend";
const BACKEND_TOTALS: &str = "WITH names (backend) AS ( \
         SELECT backend FROM blob_locations UNION SELECT storage_backend FROM repos), \
     held AS (SELECT l.backend, COUNT(*) AS blobs, COALESCE(SUM(b.size), 0) AS bytes \
         FROM blob_locations l JOIN blobs b ON b.blake3 = l.blake3 \
         WHERE b.state = 'present' GROUP BY l.backend), \
     used AS (SELECT storage_backend AS backend, COUNT(*) AS repos \
         FROM repos GROUP BY storage_backend) \
     SELECT n.backend, COALESCE(h.blobs, 0), COALESCE(h.bytes, 0), COALESCE(u.repos, 0) \
     FROM names n LEFT JOIN held h ON h.backend = n.backend \
     LEFT JOIN used u ON u.backend = n.backend ORDER BY n.backend";

/// Record a blob on `record.backend`. The blob row is created or revived, and the location is
/// added in the same transaction.
pub(crate) async fn put_blob_record(pool: &SqlitePool, record: BlobRecord) -> Result<()> {
    require_algorithm(&record.blake3, Algorithm::Blake3)?;
    if let Some(sha256) = &record.sha256 {
        require_algorithm(sha256, Algorithm::Sha256)?;
    }
    let mut tx = pool.begin().await?;
    sqlx::query(INSERT_BLOB)
        .bind(record.blake3.hex())
        .bind(record.sha256.map(|d| d.hex()))
        .bind(to_i64(record.size)?)
        .bind(&record.backend)
        .execute(&mut *tx)
        .await?;
    sqlx::query(ADD_LOCATION)
        .bind(record.blake3.hex())
        .bind(&record.backend)
        .execute(&mut *tx)
        .await?;
    sqlx::query(CLEAR_MARK)
        .bind(&record.backend)
        .bind(record.blake3.hex())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// The present blob with this digest, if it is located on `backend`.
pub(crate) async fn blob_on(
    pool: &SqlitePool,
    blake3: Digest,
    backend: &str,
) -> Result<Option<BlobRecord>> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let row = sqlx::query(BLOB_ON)
        .bind(blake3.hex())
        .bind(backend)
        .fetch_optional(pool)
        .await?;
    row.as_ref()
        .map(|row| blob_from_row(row, backend))
        .transpose()
}

/// Backends that hold the present blob. The backend it was first recorded on comes first.
pub(crate) async fn blob_backends(pool: &SqlitePool, blake3: Digest) -> Result<Vec<String>> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let names = sqlx::query_scalar(BLOB_BACKENDS)
        .bind(blake3.hex())
        .fetch_all(pool)
        .await?;
    Ok(names)
}

/// Blob and repository totals for every backend that holds a blob or is used by a repository.
pub(crate) async fn backend_totals(pool: &SqlitePool) -> Result<Vec<BackendTotals>> {
    let rows: Vec<(String, i64, i64, i64)> = sqlx::query_as(BACKEND_TOTALS).fetch_all(pool).await?;
    Ok(rows
        .into_iter()
        .map(|(backend, blobs, bytes, repos)| BackendTotals {
            backend,
            blobs: unsigned(blobs),
            bytes: unsigned(bytes),
            repos: unsigned(repos),
        })
        .collect())
}

/// Read a blob row; the backend is the one the caller asked for.
pub(crate) fn blob_from_row(row: &SqliteRow, backend: &str) -> Result<BlobRecord> {
    let blake3: String = row.try_get("blake3")?;
    let sha256: Option<String> = row.try_get("sha256")?;
    let size: i64 = row.try_get("size")?;
    Ok(BlobRecord {
        blake3: hex_digest(Algorithm::Blake3, &blake3)?,
        sha256: sha256
            .map(|hex| hex_digest(Algorithm::Sha256, &hex))
            .transpose()?,
        size: stored_size(size)?,
        backend: backend.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use kipu_core::{Digest, EntityId, Visibility};
    use sqlx::migrate::Migrator;

    use crate::conformance::{new_account, request, MAIN};
    use crate::sqlite::SqliteStore;
    use crate::{EntryRow, MetadataStore, NewRepo};

    const CREATED: &str = "2026-12-15T10:11:00Z";
    const EARLIER: [(&str, &str); 3] = [
        ("0001_init.sql", include_str!("../migrations/0001_init.sql")),
        (
            "0002_instance_admin.sql",
            include_str!("../migrations/0002_instance_admin.sql"),
        ),
        (
            "0003_upload_sessions.sql",
            include_str!("../migrations/0003_upload_sessions.sql"),
        ),
    ];

    /// Write the migrations that predate 0005 to `dir`, so the migrator can apply only them.
    fn write_earlier_migrations(dir: &Path) {
        for (name, sql) in EARLIER {
            std::fs::write(dir.join(name), sql).expect("write migration");
        }
    }

    /// Insert a blob, a repository's first revision and its reference with plain statements,
    /// because the store's own commit path needs the location table that 0005 creates.
    async fn seed_before_0005(
        store: &SqliteStore,
        repo: &crate::Repo,
        owner: EntityId,
        data: &[u8],
    ) -> Digest {
        let digest = Digest::blake3_of(data);
        let size = i64::try_from(data.len()).expect("small test blob");
        sqlx::query("INSERT INTO blobs (blake3, sha256, size, backend) VALUES (?, ?, ?, ?)")
            .bind(digest.hex())
            .bind(Digest::sha256_of(data).hex())
            .bind(size)
            .bind("local")
            .execute(&store.pool)
            .await
            .expect("blob row");
        let manifest = b"{\"format\":1,\"message\":\"first\"}".to_vec();
        let revision = Digest::blake3_of(&manifest);
        sqlx::query("INSERT INTO revisions (repo_id, id, manifest_bytes, author_id, created_at) VALUES (?, ?, ?, ?, ?)")
            .bind(repo.id.to_string())
            .bind(revision.to_string())
            .bind(manifest)
            .bind(owner.to_string())
            .bind(CREATED)
            .execute(&store.pool)
            .await
            .expect("revision row");
        sqlx::query("INSERT INTO revision_entries (repo_id, revision_id, path, blake3, size, mode) VALUES (?, ?, 'weights.bin', ?, ?, 'file')")
            .bind(repo.id.to_string())
            .bind(revision.to_string())
            .bind(digest.hex())
            .bind(size)
            .execute(&store.pool)
            .await
            .expect("entry row");
        sqlx::query("INSERT INTO refs (repo_id, name, revision_id, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)")
            .bind(repo.id.to_string())
            .bind(MAIN)
            .bind(revision.to_string())
            .bind(CREATED)
            .bind(owner.to_string())
            .execute(&store.pool)
            .await
            .expect("ref row");
        revision
    }

    /// An owner with one public repository on the local backend.
    async fn seed_owner_and_repo(store: &SqliteStore) -> (EntityId, crate::Repo) {
        let owner = store
            .create_account(new_account("owner"))
            .await
            .expect("account");
        let repo = store
            .create_repo(NewRepo {
                namespace: "owner".to_owned(),
                name: "model".to_owned(),
                visibility: Visibility::Public,
                storage_backend: "local".to_owned(),
            })
            .await
            .expect("repo");
        (owner.id, repo)
    }

    /// The migrated store keeps the blob's location and the old revision, and takes a new commit.
    async fn check_migrated(
        store: &SqliteStore,
        repo: &crate::Repo,
        owner: EntityId,
        seeded: (Digest, Digest, &[u8]),
    ) {
        let (digest, revision, data) = seeded;
        assert_eq!(
            store
                .blob_on(digest, "local")
                .await
                .expect("blob_on")
                .map(|b| b.blake3),
            Some(digest),
            "the existing blob is located on its backend after migrating"
        );
        assert_eq!(
            store.blob_backends(digest).await.expect("backends"),
            vec!["local".to_owned()]
        );
        let files = store
            .list_entries(repo.id, revision)
            .await
            .expect("entries");
        assert_eq!(files.len(), 1, "the earlier revision keeps its file");

        let entry = EntryRow {
            path: "weights.bin".to_owned(),
            blake3: digest,
            size: u64::try_from(data.len()).expect("small test blob"),
            mode: "file".to_owned(),
        };
        let next = request(repo.id, MAIN, Some(revision), "second", owner, vec![entry]);
        let second = next.revision_id;
        let previous = store
            .commit_revision(next)
            .await
            .expect("commit after migrating");
        assert_eq!(previous, Some(revision));
        assert_eq!(
            store.get_ref(repo.id, MAIN).await.expect("ref"),
            Some(second),
            "a new commit moves the reference after migrating"
        );
    }

    #[tokio::test]
    async fn populated_database_migrates_and_takes_new_commits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let earlier = dir.path().join("earlier");
        std::fs::create_dir(&earlier).expect("create migrations dir");
        write_earlier_migrations(&earlier);
        let store = SqliteStore::open(dir.path().join("kipu.db"))
            .await
            .expect("open file database");
        Migrator::new(earlier.as_path())
            .await
            .expect("load 0001 to 0003")
            .run(&store.pool)
            .await
            .expect("apply 0001 to 0003");
        let (owner, repo) = seed_owner_and_repo(&store).await;
        let data = b"weights from before 0005";
        let digest = Digest::blake3_of(data);
        let revision = seed_before_0005(&store, &repo, owner, data).await;

        store.migrate().await.expect("migrate to 0005");
        check_migrated(&store, &repo, owner, (digest, revision, data)).await;
    }
}
