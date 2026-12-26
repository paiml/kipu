// SPDX-License-Identifier: Apache-2.0
//! PostgreSQL metadata store.
//!
//! The statements are shared with the SQLite store: the files in `sql` are compiled once per
//! database against the types and helpers that this module gives them.
//!
//! Every write transaction takes one transaction-level advisory lock first. Writers therefore
//! queue, as they do on SQLite, and a check at the start of a transaction still holds at its end.
//! Reads never wait for it.

#[path = "../sql/mod.rs"]
mod sql;

#[cfg(test)]
mod live_tests;

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use sqlx::migrate::Migrator;
use sqlx::postgres::{PgArguments, PgConnectOptions, PgPool, PgPoolOptions, PgRow};
use sqlx::{ConnectOptions, PgConnection, Postgres, Transaction};
use tokio::sync::Mutex;

use crate::Result;

type Conn = PgConnection;
type Db = Postgres;
type DbArguments = PgArguments;
type DbRow = PgRow;
type Pool = PgPool;
use PgStore as Store;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations-postgres");
const POOL_SIZE: u32 = 16;
/// Advisory lock that a write transaction holds.
const WRITE_LOCK: i64 = 0x6b69_7075_0001;
/// Longest a request waits for a connection. A database that is away then gives an error page
/// instead of a page that never loads.
const ACQUIRE_LIMIT: Duration = Duration::from_secs(10);
/// Advisory lock that a running server holds on its own connection.
const SERVER_LOCK: i64 = 0x6b69_7075_0002;

/// PostgreSQL-backed metadata store.
#[derive(Clone)]
pub struct PgStore {
    pub(crate) pool: PgPool,
    options: PgConnectOptions,
    /// The connection that holds the server lock, once claimed.
    server: Arc<Mutex<Option<PgConnection>>>,
}

impl fmt::Debug for PgStore {
    /// The connection options hold the password, so they are left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgStore").finish_non_exhaustive()
    }
}

impl PgStore {
    /// Connect to the database that `url` names. A password given apart from the address replaces
    /// the one in it.
    pub async fn open(url: &str, password: Option<&str>) -> Result<Self> {
        let mut options = PgConnectOptions::from_str(url)?.application_name("kipu");
        if let Some(password) = password {
            options = options.password(password);
        }
        Self::connect(options).await
    }

    async fn connect(options: PgConnectOptions) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(POOL_SIZE)
            .acquire_timeout(ACQUIRE_LIMIT)
            .connect_with(options.clone())
            .await?;
        Ok(Self {
            pool,
            options,
            server: Arc::default(),
        })
    }

    /// Take the lock that one running server holds on the database. False when another server
    /// has it. The lock is given back when this store is dropped or its connection ends.
    pub(crate) async fn take_server_lock(&self) -> Result<bool> {
        let mut held = self.server.lock().await;
        if held.is_some() {
            return Ok(true);
        }
        let mut conn = self.options.connect().await?;
        let taken: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(SERVER_LOCK)
            .fetch_one(&mut conn)
            .await?;
        if taken {
            *held = Some(conn);
        }
        Ok(taken)
    }
}

/// A `SELECT` that unfolds the JSON array of strings bound as `$placeholder` into rows.
fn json_rows(placeholder: usize) -> String {
    format!("SELECT jsonb_array_elements_text(CAST(${placeholder} AS JSONB)) AS value")
}

/// The condition that the index row `s` holds the words that [`word_query`] was given, bound as
/// `$placeholder`.
fn words_match(placeholder: usize) -> String {
    format!("s.words @@ to_tsquery('simple', ${placeholder})")
}

/// The condition that `haystack` contains the text bound as `$placeholder`, ignoring case.
fn text_contains(haystack: &str, placeholder: usize) -> String {
    format!("strpos(lower({haystack}), lower(${placeholder})) > 0")
}

/// The search for index text in which every one of `words` begins a word, such as
/// `'bert':* & 'base':*`. The words are letters and digits only.
fn word_query(words: impl Iterator<Item = String>) -> String {
    words
        .map(|word| format!("'{word}':*"))
        .collect::<Vec<_>>()
        .join(" & ")
}

/// Begin a transaction that holds the write lock from its first statement.
async fn begin_write(pool: &Pool) -> std::result::Result<Transaction<'static, Db>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(WRITE_LOCK)
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Counts the migrations table, which is absent until the first migration runs.
const MIGRATIONS_TABLE_COUNT: &str =
    "SELECT CAST(CASE WHEN to_regclass('_sqlx_migrations') IS NULL THEN 0 ELSE 1 END AS BIGINT)";
/// Statements that run after restored rows are written. The identity counter of `audit_events`
/// moves past the highest restored id, so that the next event gets a free id.
const RESTORE_FIXUPS: &[&str] = &["SELECT setval(pg_get_serial_sequence('audit_events', 'id'), COALESCE(MAX(id), 0) + 1, false) FROM audit_events"];

/// Begin a read-only transaction that sees one snapshot until it ends.
async fn begin_snapshot(pool: &Pool) -> std::result::Result<Transaction<'static, Db>, sqlx::Error> {
    pool.begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
}
