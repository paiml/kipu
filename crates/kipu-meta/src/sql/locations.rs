// SPDX-License-Identifier: Apache-2.0
//! Statements for the backends that hold a blob: recording a location, looking one up,
//! and the totals shown per backend.

use kipu_core::{Algorithm, Digest};
use sqlx::Row;

use super::admin::unsigned;
use super::store::to_i64;
use super::transfer::{hex_digest, stored_size};
use super::{begin_write, DbRow, Pool};
use crate::validate::require_algorithm;
use crate::{BackendTotals, BlobRecord, Result};

const INSERT_BLOB: &str = "INSERT INTO blobs (blake3, sha256, size, backend, state) \
     VALUES ($1, $2, $3, $4, 'present') ON CONFLICT (blake3) DO UPDATE \
     SET state = 'present', backend = excluded.backend, purged_at = NULL, purge_reason = NULL \
     WHERE blobs.state = 'purged'";
const ADD_LOCATION: &str = "INSERT INTO blob_locations (blake3, backend) VALUES ($1, $2) \
     ON CONFLICT (blake3, backend) DO NOTHING";
/// A recorded blob is no longer unused on this backend, so its garbage collection mark goes.
const CLEAR_MARK: &str = "DELETE FROM gc_blob_marks WHERE backend = $1 AND blake3 = $2";
/// The size of a present blob located on a backend; the commit check uses it.
pub(crate) const SIZE_ON: &str = "SELECT b.size FROM blobs b \
     JOIN blob_locations l ON l.blake3 = b.blake3 \
     WHERE b.blake3 = $1 AND l.backend = $2 AND b.state = 'present'";
const BLOB_ON: &str = "SELECT b.blake3, b.sha256, b.size FROM blobs b \
     JOIN blob_locations l ON l.blake3 = b.blake3 \
     WHERE b.blake3 = $1 AND l.backend = $2 AND b.state = 'present'";
const BLOB_BACKENDS: &str = "SELECT l.backend FROM blob_locations l \
     JOIN blobs b ON b.blake3 = l.blake3 \
     WHERE l.blake3 = $1 AND b.state = 'present' \
     ORDER BY (l.backend = b.backend) DESC, l.backend";
const BACKEND_TOTALS: &str = "WITH names (backend) AS ( \
         SELECT backend FROM blob_locations UNION SELECT storage_backend FROM repos), \
     held AS (SELECT l.backend, COUNT(*) AS blobs, CAST(COALESCE(SUM(b.size), 0) AS BIGINT) AS bytes \
         FROM blob_locations l JOIN blobs b ON b.blake3 = l.blake3 \
         WHERE b.state = 'present' GROUP BY l.backend), \
     used AS (SELECT storage_backend AS backend, COUNT(*) AS repos \
         FROM repos GROUP BY storage_backend) \
     SELECT n.backend, COALESCE(h.blobs, 0), COALESCE(h.bytes, 0), COALESCE(u.repos, 0) \
     FROM names n LEFT JOIN held h ON h.backend = n.backend \
     LEFT JOIN used u ON u.backend = n.backend ORDER BY n.backend";

/// Record a blob on `record.backend`. The blob row is created or revived, and the location is
/// added in the same transaction.
pub(crate) async fn put_blob_record(pool: &Pool, record: BlobRecord) -> Result<()> {
    require_algorithm(&record.blake3, Algorithm::Blake3)?;
    if let Some(sha256) = &record.sha256 {
        require_algorithm(sha256, Algorithm::Sha256)?;
    }
    let mut tx = begin_write(pool).await?;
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
    pool: &Pool,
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
pub(crate) async fn blob_backends(pool: &Pool, blake3: Digest) -> Result<Vec<String>> {
    require_algorithm(&blake3, Algorithm::Blake3)?;
    let names = sqlx::query_scalar(BLOB_BACKENDS)
        .bind(blake3.hex())
        .fetch_all(pool)
        .await?;
    Ok(names)
}

/// Blob and repository totals for every backend that holds a blob or is used by a repository.
pub(crate) async fn backend_totals(pool: &Pool) -> Result<Vec<BackendTotals>> {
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
pub(crate) fn blob_from_row(row: &DbRow, backend: &str) -> Result<BlobRecord> {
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
