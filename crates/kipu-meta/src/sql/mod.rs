// SPDX-License-Identifier: Apache-2.0
//! The statements that SQLite and PostgreSQL share. This module is compiled once inside each
//! store's module, which gives it the types of its database and the few helpers that differ.

mod access;
mod admin;
mod backup;
mod gc;
mod identities;
mod jobs;
mod lifecycle;
mod locations;
mod maintenance;
mod moves;
mod orgs;
mod privacy;
mod search;
mod signing;
pub(super) mod store;
mod teams;
mod transfer;

use sqlx::query::Query;

use super::{
    begin_snapshot, begin_write, json_rows, text_contains, word_query, words_match, Conn, Db,
    DbArguments, DbRow, Pool, Store, MIGRATIONS_TABLE_COUNT, MIGRATOR, RESTORE_FIXUPS,
};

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
