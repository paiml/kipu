// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for the runs of maintenance jobs.
//!
//! At most one run is running at a time: the unique index `jobs_one_running` admits a single
//! row with state `running`, and `start_job` relies on that index rather than on a check first,
//! so two starts at the same moment cannot both succeed.

use sqlx::sqlite::SqliteRow;
use sqlx::{Row, SqlitePool};

use crate::sqlite::{stored, to_i64};
use crate::sqlite_admin::unsigned;
use crate::{Job, JobKind, JobState, MetaError, Result};

// SQLite extended result code of a violated UNIQUE constraint, see https://www.sqlite.org/rescode.html.
const CODE_UNIQUE: &str = "2067";
// The only unique index that a run can violate: one running row at a time.
const RUNNING_INDEX_COLUMN: &str = "jobs.state";

const INSERT_JOB: &str =
    "INSERT INTO jobs (kind, options, started_by, started_at) VALUES (?, ?, ?, ?)";
const FINISH_JOB: &str =
    "UPDATE jobs SET state = ?, result = ?, finished_at = ? WHERE id = ? AND state = 'running'";
const INTERRUPT_JOBS: &str =
    "UPDATE jobs SET state = 'interrupted', finished_at = ?, result = NULL WHERE state = 'running'";
const GET_JOB: &str = "SELECT id, kind, state, options, started_by, started_at, finished_at, \
     result FROM jobs WHERE id = ?";
const LIST_JOBS: &str = "SELECT id, kind, state, options, started_by, started_at, finished_at, \
     result FROM jobs ORDER BY id DESC LIMIT ?";
const LATEST_JOB: &str = "SELECT id, kind, state, options, started_by, started_at, finished_at, \
     result FROM jobs WHERE kind = ? ORDER BY id DESC LIMIT 1";

/// Record a new run as running and return its number. `None` when another run is running: only
/// the violation of the running index gives `None`, every other database error is returned.
pub(crate) async fn start_job(
    pool: &SqlitePool,
    kind: JobKind,
    options: &str,
    started_by: &str,
    at: &str,
) -> Result<Option<u64>> {
    let inserted = sqlx::query(INSERT_JOB)
        .bind(kind.as_str())
        .bind(options)
        .bind(started_by)
        .bind(at)
        .execute(pool)
        .await;
    match inserted {
        Ok(done) => Ok(Some(unsigned(done.last_insert_rowid()))),
        Err(err) if is_running_conflict(&err) => Ok(None),
        Err(err) => Err(MetaError::Db(err)),
    }
}

/// True only for the violation of the unique index over running jobs.
fn is_running_conflict(err: &sqlx::Error) -> bool {
    err.as_database_error().is_some_and(|db| {
        db.code().as_deref() == Some(CODE_UNIQUE) && db.message().contains(RUNNING_INDEX_COLUMN)
    })
}

/// End a running run with the given state and result. Refused for `Running` itself.
pub(crate) async fn finish_job(
    pool: &SqlitePool,
    id: u64,
    state: JobState,
    result: &str,
    at: &str,
) -> Result<bool> {
    if state == JobState::Running {
        return Err(MetaError::Invalid(
            "a job cannot finish in the running state".to_owned(),
        ));
    }
    let Ok(key) = i64::try_from(id) else {
        return Ok(false);
    };
    let done = sqlx::query(FINISH_JOB)
        .bind(state.as_str())
        .bind(result)
        .bind(at)
        .bind(key)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// Mark every running run interrupted, without a result. Returns how many changed.
pub(crate) async fn interrupt_jobs(pool: &SqlitePool, at: &str) -> Result<u64> {
    let done = sqlx::query(INTERRUPT_JOBS).bind(at).execute(pool).await?;
    Ok(done.rows_affected())
}

/// One run by its number.
pub(crate) async fn get_job(pool: &SqlitePool, id: u64) -> Result<Option<Job>> {
    let Ok(key) = to_i64(id) else {
        return Ok(None);
    };
    let row = sqlx::query(GET_JOB).bind(key).fetch_optional(pool).await?;
    row.as_ref().map(job_from_row).transpose()
}

/// The newest runs first, at most `limit` of them.
pub(crate) async fn list_jobs(pool: &SqlitePool, limit: u32) -> Result<Vec<Job>> {
    let rows = sqlx::query(LIST_JOBS)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    rows.iter().map(job_from_row).collect()
}

/// The newest run of one kind.
pub(crate) async fn latest_job(pool: &SqlitePool, kind: JobKind) -> Result<Option<Job>> {
    let row = sqlx::query(LATEST_JOB)
        .bind(kind.as_str())
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(job_from_row).transpose()
}

/// Read one run from a row of the job selects.
fn job_from_row(row: &SqliteRow) -> Result<Job> {
    let id: i64 = row.try_get("id")?;
    let kind: String = row.try_get("kind")?;
    let state: String = row.try_get("state")?;
    Ok(Job {
        id: unsigned(id),
        kind: stored(&kind, "job kind")?,
        state: stored(&state, "job state")?,
        options: row.try_get("options")?,
        started_by: row.try_get("started_by")?,
        started_at: row.try_get("started_at")?,
        finished_at: row.try_get("finished_at")?,
        result: row.try_get("result")?,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::sqlite::SqliteStore;
    use crate::{JobKind, JobState, MaintenanceStore, MetaError, MetadataStore};

    const AT: &str = "2026-03-01T10:00:00Z";

    /// Two starts at the same moment on a file database: exactly one run is recorded, the other
    /// start is told that a run is going, and the next start works once that run ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_starts_at_once_give_one_run() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = Arc::new(
            SqliteStore::open(dir.path().join("jobs.db"))
                .await
                .expect("open"),
        );
        store.migrate().await.expect("migrate");
        for _ in 0..5 {
            let first = Arc::clone(&store);
            let second = Arc::clone(&store);
            let a =
                tokio::spawn(async move { first.start_job(JobKind::Gc, "{}", "admin", AT).await });
            let b =
                tokio::spawn(
                    async move { second.start_job(JobKind::Fsck, "{}", "admin", AT).await },
                );
            let results = [
                a.await.expect("join a").expect("start a"),
                b.await.expect("join b").expect("start b"),
            ];
            let winners: Vec<u64> = results.iter().flatten().copied().collect();
            assert_eq!(winners.len(), 1, "{results:?}");
            assert!(store
                .finish_job(winners[0], JobState::Succeeded, "{}", AT)
                .await
                .expect("finish"));
        }
    }

    /// A refusal that is not the running index stays an error and is not reported as busy.
    #[tokio::test]
    async fn other_violations_stay_errors() {
        let store = SqliteStore::open_memory().await.expect("open");
        store.migrate().await.expect("migrate");
        let refused = store.start_job(JobKind::Gc, "{}", "", AT).await;
        assert!(matches!(refused, Err(MetaError::Db(_))), "{refused:?}");
        assert!(store
            .latest_job(JobKind::Gc)
            .await
            .expect("latest")
            .is_none());
    }
}
