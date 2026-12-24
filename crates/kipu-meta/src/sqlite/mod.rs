// SPDX-License-Identifier: Apache-2.0
//! SQLite metadata store.
//!
//! File databases run in WAL mode with a five second busy timeout, and foreign keys are enforced
//! on every connection. Write transactions begin with `BEGIN IMMEDIATE`, so concurrent writers
//! queue on the write lock instead of failing on a stale read snapshot.
//!
//! The statements are shared with the PostgreSQL store: the files in `sql` are compiled once per
//! database against the types and helpers that this module gives them.

#[path = "../sql/admin.rs"]
mod admin;
#[path = "../sql/gc.rs"]
mod gc;
#[path = "../sql/jobs.rs"]
mod jobs;
#[path = "../sql/lifecycle.rs"]
mod lifecycle;
#[path = "../sql/locations.rs"]
mod locations;
#[path = "../sql/maintenance.rs"]
mod maintenance;
#[path = "../sql/orgs.rs"]
mod orgs;
#[path = "../sql/store.rs"]
mod store;
#[path = "../sql/teams.rs"]
mod teams;
#[path = "../sql/transfer.rs"]
mod transfer;

#[cfg(test)]
mod admin_tests;
#[cfg(test)]
mod gc_tests;
#[cfg(test)]
mod jobs_tests;
#[cfg(test)]
mod locations_tests;
#[cfg(test)]
mod orgs_tests;
#[cfg(test)]
mod store_tests;

use std::path::Path;
use std::time::Duration;

use sqlx::migrate::Migrator;
use sqlx::query::Query;
use sqlx::sqlite::{
    SqliteArguments, SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions,
    SqliteRow,
};
use sqlx::{Sqlite, SqliteConnection, Transaction};

use crate::Result;

type Conn = SqliteConnection;
type Db = Sqlite;
type DbArguments = SqliteArguments;
type DbRow = SqliteRow;
type Pool = SqlitePool;
use SqliteStore as Store;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const FILE_POOL_SIZE: u32 = 8;
/// Unfolds the JSON array of digests bound as $3 into rows.
const UNTRACKED: &str = "SELECT value FROM json_each($3)";

/// SQLite-backed metadata store.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pub(crate) pool: SqlitePool,
}

impl SqliteStore {
    /// Open or create a database file in WAL mode with foreign keys enforced.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let pool = SqlitePoolOptions::new()
            .max_connections(FILE_POOL_SIZE)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// Open a private in-memory database. One connection is kept for the store's lifetime,
    /// because each in-memory connection would otherwise see its own empty database.
    pub async fn open_memory() -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// A SQLite file is on the server's own machine, and nothing marks which server uses it.
    pub(crate) async fn take_server_lock(&self) -> Result<bool> {
        std::future::ready(Ok(true)).await
    }
}

/// Begin a transaction that holds the write lock from its first statement.
async fn begin_write(pool: &Pool) -> std::result::Result<Transaction<'static, Db>, sqlx::Error> {
    pool.begin_with("BEGIN IMMEDIATE").await
}

/// Run one statement in a write transaction and return how many rows it changed.
async fn write_one(
    pool: &Pool,
    statement: Query<'_, Db, DbArguments>,
) -> std::result::Result<u64, sqlx::Error> {
    let mut tx = begin_write(pool).await?;
    let done = statement.execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(done.rows_affected())
}
