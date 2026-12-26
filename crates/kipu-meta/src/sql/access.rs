// SPDX-License-Identifier: Apache-2.0
//! Statements that cut an account off, and those behind the checks with a sign-in service.

use async_trait::async_trait;
use kipu_core::{EntityId, IdKind};
use sqlx::Row;

use super::admin::COUNT_ADMINS;
use super::privacy::{not_erased, END_UPLOADS};
use super::store::stored_id;
use super::{begin_write, Conn, Store};
use crate::access::{AccessStore, HeldGrant, PasswordReset, SuspendedBy, Suspension};
use crate::{Account, AccountState, Result};

// An administrator's suspension replaces one of the service, and never the other way round.
const SUSPEND: &str = "UPDATE accounts SET state = 'suspended', suspended_by = $1 \
     WHERE id = $2 AND (state = 'active' OR (state = 'suspended' AND $1 = 'admin' \
     AND suspended_by = 'service'))";
const RESTORE: &str = "UPDATE accounts SET state = 'active', suspended_by = NULL \
     WHERE id = $1 AND state = 'suspended' AND ($2 = '' OR suspended_by = $2)";
const END_SESSIONS: &str = "DELETE FROM sessions WHERE account_id = $1";
const END_TOKENS: &str = "DELETE FROM tokens WHERE owner_id = $1";
const SET_PASSWORD: &str = "UPDATE accounts SET password_hash = $1 WHERE id = $2";
const COUNT_TOKENS: &str = "SELECT COUNT(*) FROM tokens WHERE owner_id = $1 AND expires_at > $2";
/// Statements that end what an account can reach now. Each takes the account id.
const END_ACCESS: [&str; 3] = [
    END_SESSIONS,
    END_TOKENS,
    "DELETE FROM refresh_grants WHERE EXISTS (SELECT 1 FROM identities i \
     WHERE i.account_id = $1 AND i.issuer = refresh_grants.issuer \
     AND i.subject = refresh_grants.subject)",
];
const HELD_GRANTS: &str = "SELECT i.subject, i.account_id, g.refresh_grant FROM identities i \
     JOIN refresh_grants g ON g.issuer = i.issuer AND g.subject = i.subject \
     JOIN accounts a ON a.id = i.account_id WHERE i.issuer = $1 AND a.state = 'active' \
     ORDER BY i.confirmed_at, i.subject";
const DROP_GRANT: &str = "DELETE FROM refresh_grants WHERE issuer = $1 AND subject = $2";
const ADD_GRANT: &str = "INSERT INTO refresh_grants (issuer, subject, refresh_grant) \
     SELECT i.issuer, i.subject, $3 FROM identities i JOIN accounts a ON a.id = i.account_id \
     WHERE i.issuer = $1 AND i.subject = $2 AND a.state = 'active'";
const RENEW_GRANT: &str = "UPDATE refresh_grants SET refresh_grant = $1 \
     WHERE issuer = $2 AND subject = $3 AND refresh_grant = $4";
const CONFIRM: &str = "UPDATE identities SET confirmed_at = $1 WHERE issuer = $2 AND subject = $3";
const IS_HELD: &str = "SELECT COUNT(*) FROM refresh_grants \
     WHERE issuer = $1 AND subject = $2 AND refresh_grant = $3";
const LAST_CONFIRMED: &str = "SELECT MAX(i.confirmed_at) FROM identities i \
     JOIN accounts a ON a.id = i.account_id WHERE i.account_id = $1 \
     AND (a.password_hash = '' OR (i.issuer = $2 AND a.instance_admin = 0))";

/// End the sessions, tokens, refresh tokens and uploads of an account.
async fn end_access(conn: &mut Conn, id: &str, at: &str) -> Result<()> {
    for statement in END_ACCESS {
        sqlx::query(statement).bind(id).execute(&mut *conn).await?;
    }
    sqlx::query(END_UPLOADS)
        .bind(at)
        .bind(id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Whether the account is the only administrator who can still sign in.
async fn is_last_admin(conn: &mut Conn, account: &Account) -> Result<bool> {
    if !account.instance_admin || account.state != AccountState::Active {
        return Ok(false);
    }
    let admins: i64 = sqlx::query_scalar(COUNT_ADMINS)
        .fetch_one(&mut *conn)
        .await?;
    Ok(admins <= 1)
}

async fn suspend(conn: &mut Conn, id: &str, by: SuspendedBy, at: &str) -> Result<Suspension> {
    let Some(account) = not_erased(conn, id).await? else {
        return Ok(Suspension::NotFound);
    };
    if is_last_admin(conn, &account).await? {
        if by == SuspendedBy::Service {
            end_access(conn, id, at).await?;
        }
        return Ok(Suspension::LastAdmin);
    }
    let done = sqlx::query(SUSPEND)
        .bind(by.as_str())
        .bind(id)
        .execute(&mut *conn)
        .await?;
    if done.rows_affected() == 0 {
        return Ok(Suspension::Unchanged);
    }
    end_access(conn, id, at).await?;
    Ok(Suspension::Suspended)
}

#[async_trait]
impl AccessStore for Store {
    async fn suspend_account(&self, id: EntityId, at: &str) -> Result<Suspension> {
        let mut tx = begin_write(&self.pool).await?;
        let outcome = suspend(&mut tx, &id.to_string(), SuspendedBy::Admin, at).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn reset_password(
        &self,
        id: EntityId,
        hash: &str,
        delete_tokens: bool,
        at: &str,
    ) -> Result<Option<PasswordReset>> {
        let id = id.to_string();
        let mut tx = begin_write(&self.pool).await?;
        if not_erased(&mut tx, &id).await?.is_none() {
            return Ok(None);
        }
        sqlx::query(SET_PASSWORD)
            .bind(hash)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        let sessions = sqlx::query(END_SESSIONS)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        let mut tokens = 0;
        if delete_tokens {
            let done = sqlx::query(END_TOKENS).bind(&id).execute(&mut *tx).await?;
            tokens = done.rows_affected();
        }
        let left: i64 = sqlx::query_scalar(COUNT_TOKENS)
            .bind(&id)
            .bind(at)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(PasswordReset {
            sessions: sessions.rows_affected(),
            tokens,
            tokens_left: u64::try_from(left).unwrap_or(0),
        }))
    }

    async fn restore_account(
        &self,
        id: EntityId,
        only: Option<SuspendedBy>,
        at: &str,
    ) -> Result<bool> {
        let id = id.to_string();
        let mut tx = begin_write(&self.pool).await?;
        let done = sqlx::query(RESTORE)
            .bind(&id)
            .bind(only.map_or("", SuspendedBy::as_str))
            .execute(&mut *tx)
            .await?;
        let lifted = done.rows_affected() > 0;
        if lifted {
            // A request under way during the suspension can have made a token after it.
            end_access(&mut tx, &id, at).await?;
        }
        tx.commit().await?;
        Ok(lifted)
    }

    async fn held_grants(&self, issuer: &str) -> Result<Vec<HeldGrant>> {
        let rows = sqlx::query(HELD_GRANTS)
            .bind(issuer)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| {
                let account: String = row.try_get("account_id")?;
                Ok(HeldGrant {
                    subject: row.try_get("subject")?,
                    account_id: stored_id(IdKind::Account, &account)?,
                    grant: row.try_get("refresh_grant")?,
                })
            })
            .collect()
    }

    async fn keep_grant(&self, issuer: &str, subject: &str, grant: Option<&str>) -> Result<()> {
        let mut tx = begin_write(&self.pool).await?;
        sqlx::query(DROP_GRANT)
            .bind(issuer)
            .bind(subject)
            .execute(&mut *tx)
            .await?;
        if let Some(grant) = grant {
            sqlx::query(ADD_GRANT)
                .bind(issuer)
                .bind(subject)
                .bind(grant)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn renew_grant(
        &self,
        issuer: &str,
        held: &HeldGrant,
        next: &str,
        at: &str,
    ) -> Result<bool> {
        let mut tx = begin_write(&self.pool).await?;
        let done = sqlx::query(RENEW_GRANT)
            .bind(next)
            .bind(issuer)
            .bind(&held.subject)
            .bind(&held.grant)
            .execute(&mut *tx)
            .await?;
        if done.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query(CONFIRM)
            .bind(at)
            .bind(issuer)
            .bind(&held.subject)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn end_grant(&self, issuer: &str, held: &HeldGrant, at: &str) -> Result<Suspension> {
        let mut tx = begin_write(&self.pool).await?;
        let current: i64 = sqlx::query_scalar(IS_HELD)
            .bind(issuer)
            .bind(&held.subject)
            .bind(&held.grant)
            .fetch_one(&mut *tx)
            .await?;
        if current == 0 {
            return Ok(Suspension::Unchanged);
        }
        let id = held.account_id.to_string();
        let outcome = suspend(&mut tx, &id, SuspendedBy::Service, at).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn access_lapsed(&self, id: EntityId, issuer: Option<&str>, since: &str) -> Result<bool> {
        let confirmed: Option<String> = sqlx::query_scalar(LAST_CONFIRMED)
            .bind(id.to_string())
            .bind(issuer.unwrap_or_default())
            .fetch_one(&self.pool)
            .await?;
        Ok(confirmed.is_some_and(|at| at.as_str() < since))
    }
}
