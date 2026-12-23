// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for the administration pages: the list of accounts, the administrator role
//! and the instance totals.

use kipu_core::EntityId;
use sqlx::{Connection, SqliteConnection, SqlitePool};

use crate::sqlite::account_from_row;
use crate::{Account, AdminChange, Result, SystemStats};

const BEGIN_IMMEDIATE: &str = "BEGIN IMMEDIATE";
const LIST_ACCOUNTS: &str = "SELECT id, handle, display_name, email, password_hash, \
     instance_admin, state, created_at FROM accounts ORDER BY handle LIMIT ?";
const ADMIN_FLAG: &str = "SELECT instance_admin FROM accounts WHERE id = ?";
// Only an account that can sign in counts: a suspended administrator is not a spare.
const COUNT_ADMINS: &str =
    "SELECT COUNT(*) FROM accounts WHERE instance_admin = 1 AND state = 'active'";
const SET_ADMIN: &str = "UPDATE accounts SET instance_admin = ? WHERE id = ?";
const COUNT_ACCOUNTS: &str = "SELECT COUNT(*) FROM accounts";
const COUNT_REPOS: &str = "SELECT COUNT(*) FROM repos WHERE state = ?";
const COUNT_REVISIONS: &str = "SELECT COUNT(*) FROM revisions";
const BLOB_TOTALS: &str =
    "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM blobs WHERE state = 'present'";

/// Every account, ordered by handle.
pub(crate) async fn list_accounts(pool: &SqlitePool, limit: u32) -> Result<Vec<Account>> {
    let rows = sqlx::query(LIST_ACCOUNTS)
        .bind(i64::from(limit))
        .fetch_all(pool)
        .await?;
    rows.iter().map(account_from_row).collect()
}

/// Grant or take away the administrator role, inside one write transaction so that two people
/// demoting two administrators at once cannot leave the instance with none.
pub(crate) async fn set_instance_admin(
    pool: &SqlitePool,
    id: EntityId,
    admin: bool,
) -> Result<AdminChange> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
    let change = apply_admin(&mut tx, id, admin).await?;
    tx.commit().await?;
    Ok(change)
}

async fn apply_admin(
    conn: &mut SqliteConnection,
    id: EntityId,
    admin: bool,
) -> Result<AdminChange> {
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
pub(crate) async fn system_stats(pool: &SqlitePool) -> Result<SystemStats> {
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

async fn count(pool: &SqlitePool, statement: &'static str) -> Result<u64> {
    let total: i64 = sqlx::query_scalar(statement).fetch_one(pool).await?;
    Ok(unsigned(total))
}

async fn count_repos(pool: &SqlitePool, state: &str) -> Result<u64> {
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

#[cfg(test)]
mod tests {
    use crate::conformance::new_account;
    use crate::sqlite::SqliteStore;
    use crate::{AdminChange, MetadataStore, NewAccount};

    async fn admin(store: &SqliteStore, handle: &str) -> kipu_core::EntityId {
        store
            .create_account(NewAccount {
                instance_admin: true,
                ..new_account(handle)
            })
            .await
            .expect("create admin")
            .id
    }

    /// Two administrators demoting each other at the same moment: one wins, the other is told
    /// it would leave nobody, and the instance keeps exactly one administrator.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_demotions_at_once_leave_one_administrator() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = SqliteStore::open(dir.path().join("race.db"))
            .await
            .expect("open");
        store.migrate().await.expect("migrate");
        let a = admin(&store, "race-a").await;
        let b = admin(&store, "race-b").await;
        for _ in 0..5 {
            store.set_instance_admin(a, true).await.expect("restore a");
            store.set_instance_admin(b, true).await.expect("restore b");
            let (first, second) = tokio::join!(
                store.set_instance_admin(a, false),
                store.set_instance_admin(b, false)
            );
            let results = [first.expect("first"), second.expect("second")];
            assert_eq!(
                results
                    .iter()
                    .filter(|r| **r == AdminChange::LastAdmin)
                    .count(),
                1,
                "{results:?}"
            );
            assert_eq!(store.system_stats().await.expect("stats").admins, 1);
        }
    }

    /// An administrator who cannot sign in is not a spare: the one who can keeps the role.
    #[tokio::test]
    async fn a_suspended_administrator_does_not_count() {
        let store = SqliteStore::open_memory().await.expect("open");
        store.migrate().await.expect("migrate");
        let active = admin(&store, "active-admin").await;
        let suspended = admin(&store, "suspended-admin").await;
        sqlx::query("UPDATE accounts SET state = 'suspended' WHERE id = ?")
            .bind(suspended.to_string())
            .execute(&store.pool)
            .await
            .expect("suspend");
        assert_eq!(store.system_stats().await.expect("stats").admins, 1);
        assert_eq!(
            store
                .set_instance_admin(active, false)
                .await
                .expect("demote"),
            AdminChange::LastAdmin
        );
    }
}
