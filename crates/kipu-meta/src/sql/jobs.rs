// SPDX-License-Identifier: Apache-2.0
//! Statements for the runs of maintenance jobs.
//!
//! At most one run is running at a time: the unique index `jobs_one_running` admits a single
//! row with state `running`, and `start_job` relies on that index rather than on a check first,
//! so two starts at the same moment cannot both succeed.

use sqlx::Row;

use super::admin::unsigned;
use super::store::{stored, to_i64};
use super::{DbRow, Pool};
use crate::{Job, JobKind, JobState, MetaError, Result};

// How each database names the unique index over running jobs in its error message: SQLite by the
// column, PostgreSQL by the index.
const RUNNING_INDEX: [&str; 2] = ["jobs.state", "jobs_one_running"];

const INSERT_JOB: &str =
    "INSERT INTO jobs (kind, options, started_by, started_at) VALUES ($1, $2, $3, $4) RETURNING id";
const FINISH_JOB: &str =
    "UPDATE jobs SET state = $1, result = $2, finished_at = $3 WHERE id = $4 AND state = 'running'";
const INTERRUPT_JOBS: &str =
    "UPDATE jobs SET state = 'interrupted', finished_at = $1, result = NULL WHERE state = 'running'";
const GET_JOB: &str = "SELECT id, kind, state, options, started_by, started_at, finished_at, \
     result, progress FROM jobs WHERE id = $1";
const LIST_JOBS: &str = "SELECT id, kind, state, options, started_by, started_at, finished_at, \
     result, progress FROM jobs ORDER BY id DESC LIMIT $1";
const LATEST_JOB: &str = "SELECT id, kind, state, options, started_by, started_at, finished_at, \
     result, progress FROM jobs WHERE kind = $1 ORDER BY id DESC LIMIT 1";

/// Record a new run as running and return its number. `None` when another run is running: only
/// the violation of the running index gives `None`, every other database error is returned.
pub(crate) async fn start_job(
    pool: &Pool,
    kind: JobKind,
    options: &str,
    started_by: &str,
    at: &str,
) -> Result<Option<u64>> {
    let inserted: std::result::Result<i64, sqlx::Error> = sqlx::query_scalar(INSERT_JOB)
        .bind(kind.as_str())
        .bind(options)
        .bind(started_by)
        .bind(at)
        .fetch_one(pool)
        .await;
    match inserted {
        Ok(id) => Ok(Some(unsigned(id))),
        Err(err) if is_running_conflict(&err) => Ok(None),
        Err(err) => Err(MetaError::Db(err)),
    }
}

/// True only for the violation of the unique index over running jobs.
fn is_running_conflict(err: &sqlx::Error) -> bool {
    err.as_database_error().is_some_and(|db| {
        db.is_unique_violation() && RUNNING_INDEX.iter().any(|name| db.message().contains(name))
    })
}

/// End a running run with the given state and result. Refused for `Running` itself.
pub(crate) async fn finish_job(
    pool: &Pool,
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
pub(crate) async fn interrupt_jobs(pool: &Pool, at: &str) -> Result<u64> {
    let done = sqlx::query(INTERRUPT_JOBS).bind(at).execute(pool).await?;
    Ok(done.rows_affected())
}

/// One run by its number.
pub(crate) async fn get_job(pool: &Pool, id: u64) -> Result<Option<Job>> {
    let Ok(key) = to_i64(id) else {
        return Ok(None);
    };
    let row = sqlx::query(GET_JOB).bind(key).fetch_optional(pool).await?;
    row.as_ref().map(job_from_row).transpose()
}

/// The newest runs first, at most `limit` of them.
pub(crate) async fn list_jobs(pool: &Pool, limit: u32) -> Result<Vec<Job>> {
    let rows = sqlx::query(LIST_JOBS)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    rows.iter().map(job_from_row).collect()
}

/// The newest run of one kind.
pub(crate) async fn latest_job(pool: &Pool, kind: JobKind) -> Result<Option<Job>> {
    let row = sqlx::query(LATEST_JOB)
        .bind(kind.as_str())
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(job_from_row).transpose()
}

/// Read one run from a row of the job selects.
fn job_from_row(row: &DbRow) -> Result<Job> {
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
        progress: row.try_get("progress")?,
    })
}
