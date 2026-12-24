// SPDX-License-Identifier: Apache-2.0
//! SQLite metadata store.
//!
//! File databases run in WAL mode with a five second busy timeout, and foreign keys are enforced
//! on every connection. Write transactions begin with `BEGIN IMMEDIATE`, so concurrent writers
//! queue on the write lock instead of failing on a stale read snapshot.
//!
//! The statements are shared with the PostgreSQL store: the files in `sql` are compiled once per
//! database against the types and helpers that this module gives them.

#[path = "../sql/mod.rs"]
mod sql;

#[cfg(test)]
mod admin_tests;
#[cfg(test)]
pub(crate) mod backup_tests;
#[cfg(test)]
mod earlier_schemas;
#[cfg(test)]
mod gc_tests;
#[cfg(test)]
mod jobs_tests;
#[cfg(test)]
mod locations_tests;
#[cfg(test)]
mod orgs_tests;
#[cfg(test)]
mod search_tests;
#[cfg(test)]
mod store_tests;

use std::path::Path;
use std::time::Duration;

use sqlx::migrate::Migrator;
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

/// A `SELECT` that unfolds the JSON array of strings bound as `$placeholder` into rows.
fn json_rows(placeholder: usize) -> String {
    format!("SELECT value FROM json_each(${placeholder})")
}

/// The condition that the index row `s` holds the words that [`word_query`] was given, bound as
/// `$placeholder`.
fn words_match(placeholder: usize) -> String {
    format!("s.id IN (SELECT rowid FROM repo_search_words WHERE repo_search_words MATCH ${placeholder})")
}

/// The condition that `haystack` contains the text bound as `$placeholder`, ignoring case.
fn text_contains(haystack: &str, placeholder: usize) -> String {
    format!("instr(lower({haystack}), lower(${placeholder})) > 0")
}

/// The search for index text in which every one of `words` begins a word, such as
/// `"bert"* "base"*`. The words are letters and digits only.
fn word_query(words: impl Iterator<Item = String>) -> String {
    words
        .map(|word| format!("\"{word}\"*"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Begin a transaction that holds the write lock from its first statement.
async fn begin_write(pool: &Pool) -> std::result::Result<Transaction<'static, Db>, sqlx::Error> {
    pool.begin_with("BEGIN IMMEDIATE").await
}

/// Counts the migrations table, which is absent until the first migration runs.
const MIGRATIONS_TABLE_COUNT: &str =
    "SELECT CAST(COUNT(*) AS BIGINT) FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'";
/// Statements that run after restored rows are written, to bring identity counters up to date.
/// SQLite keeps its counters in the rows that it inserts, so there are none.
const RESTORE_FIXUPS: &[&str] = &[];

/// Begin a read transaction. SQLite fixes its view of the database at the first read.
async fn begin_snapshot(pool: &Pool) -> std::result::Result<Transaction<'static, Db>, sqlx::Error> {
    pool.begin().await
}
