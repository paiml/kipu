// SPDX-License-Identifier: Apache-2.0
//! Statements for the administration pages: the list of accounts, the administrator role
//! and the instance totals.

use kipu_core::EntityId;

use super::store::account_from_row;
use super::{begin_write, Conn, Pool};
use crate::{Account, AdminChange, Result, SystemStats};

const LIST_ACCOUNTS: &str = "SELECT id, handle, display_name, email, password_hash, \
     instance_admin, state, created_at FROM accounts ORDER BY handle LIMIT $1";
const ADMIN_FLAG: &str = "SELECT instance_admin FROM accounts WHERE id = $1";
// Only an account that can sign in counts: a suspended administrator is not a spare.
pub(super) const COUNT_ADMINS: &str =
    "SELECT COUNT(*) FROM accounts WHERE instance_admin = 1 AND state = 'active'";
const SET_ADMIN: &str = "UPDATE accounts SET instance_admin = $1 WHERE id = $2";
const COUNT_ACCOUNTS: &str = "SELECT COUNT(*) FROM accounts";
const COUNT_REPOS: &str = "SELECT COUNT(*) FROM repos WHERE state = $1";
const COUNT_REVISIONS: &str = "SELECT COUNT(*) FROM revisions";
const BLOB_TOTALS: &str =
    "SELECT COUNT(*), CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM blobs WHERE state = 'present'";

/// Every account, ordered by handle.
pub(crate) async fn list_accounts(pool: &Pool, limit: u32) -> Result<Vec<Account>> {
    let rows = sqlx::query(LIST_ACCOUNTS)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    rows.iter().map(account_from_row).collect()
}

/// Grant or take away the administrator role, inside one write transaction so that two people
/// demoting two administrators at once cannot leave the instance with none.
pub(crate) async fn set_instance_admin(
    pool: &Pool,
    id: EntityId,
    admin: bool,
) -> Result<AdminChange> {
    let mut tx = begin_write(pool).await?;
    let change = apply_admin(&mut tx, id, admin).await?;
    tx.commit().await?;
    Ok(change)
}

async fn apply_admin(conn: &mut Conn, id: EntityId, admin: bool) -> Result<AdminChange> {
    let current: Option<i64> = sqlx::query_scalar(ADMIN_FLAG)
        .bind(id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    let Some(current) = current else {
        return Ok(AdminChange::NotFound);
    };
    if (current != 0) == admin {
        return Ok(AdminChange::Unchanged);
    }
    if !admin {
        let admins: i64 = sqlx::query_scalar(COUNT_ADMINS)
            .fetch_one(&mut *conn)
            .await?;
        if admins <= 1 {
            return Ok(AdminChange::LastAdmin);
        }
    }
    sqlx::query(SET_ADMIN)
        .bind(i64::from(admin))
        .bind(id.to_string())
        .execute(&mut *conn)
        .await?;
    Ok(AdminChange::Changed)
}

/// Totals over the whole instance.
pub(crate) async fn system_stats(pool: &Pool) -> Result<SystemStats> {
    let (blobs, blob_bytes): (i64, i64) = sqlx::query_as(BLOB_TOTALS).fetch_one(pool).await?;
    Ok(SystemStats {
        models: count_repos(pool, "active").await?,
        deleted_models: count_repos(pool, "soft_deleted").await?,
        revisions: count(pool, COUNT_REVISIONS).await?,
        blobs: unsigned(blobs),
        blob_bytes: unsigned(blob_bytes),
        accounts: count(pool, COUNT_ACCOUNTS).await?,
        admins: count(pool, COUNT_ADMINS).await?,
    })
}

async fn count(pool: &Pool, statement: &'static str) -> Result<u64> {
    let total: i64 = sqlx::query_scalar(statement).fetch_one(pool).await?;
    Ok(unsigned(total))
}

async fn count_repos(pool: &Pool, state: &str) -> Result<u64> {
    let total: i64 = sqlx::query_scalar(COUNT_REPOS)
        .bind(state)
        .fetch_one(pool)
        .await?;
    Ok(unsigned(total))
}

/// A count or a sum from SQLite, which is never negative here.
pub(crate) fn unsigned(value: i64) -> u64 {
    u64::try_from(value).unwrap_or_default()
}
