// SPDX-License-Identifier: Apache-2.0
//! Statements for the personal data tools.

use std::str::FromStr;

use async_trait::async_trait;
use kipu_core::EntityId;
use sqlx::Row;

use super::admin::COUNT_ADMINS;
use super::lifecycle::delete_repo_in;
use super::store::{account_from_row, audit_from_row, require_changed, stored, ACCOUNT_BY_ID};
use super::{begin_write, Conn, DbRow, Pool, Store};
use crate::privacy::{
    AuthoredRevision, EraseBlocker, EraseOutcome, OwnedRepo, PersonalData, PrivacyStore,
    SessionInfo, PSEUDONYM_PREFIX,
};
use crate::{Account, AccountState, IdentityStore, KeyOwner, MetadataStore, Result, SigningStore};

const SESSIONS: &str = "SELECT ip, user_agent, created_at, expires_at FROM sessions \
     WHERE account_id = $1 ORDER BY created_at DESC, id";
const ORGANIZATIONS: &str = "SELECT o.namespace AS name, m.role FROM memberships m \
     JOIN orgs o ON o.id = m.org_id WHERE m.account_id = $1 ORDER BY o.namespace";
const TEAMS: &str = "SELECT o.namespace, t.name FROM team_members m \
     JOIN teams t ON t.id = m.team_id JOIN orgs o ON o.id = t.org_id \
     WHERE m.account_id = $1 ORDER BY o.namespace, t.name";
const INVITATIONS: &str = "SELECT o.namespace AS name, i.role FROM org_invitations i \
     JOIN orgs o ON o.id = i.org_id WHERE i.account_id = $1 ORDER BY o.namespace";
const GRANTS: &str = "SELECT r.namespace || '/' || r.name AS name, g.role FROM repo_grants g \
     JOIN repos r ON r.id = g.repo_id WHERE g.subject_kind = 'account' AND g.subject_id = $1 \
     ORDER BY r.namespace, r.name";
const REPOS: &str = "SELECT id, namespace || '/' || name AS name, state FROM repos \
     WHERE namespace = (SELECT handle FROM accounts WHERE id = $1) ORDER BY repos.name";
const REVISIONS: &str = "SELECT r.namespace || '/' || r.name AS repo, v.id, v.created_at \
     FROM revisions v JOIN repos r ON r.id = v.repo_id WHERE v.author_id = $1 \
     ORDER BY v.created_at, v.id";
const AUDIT: &str = "SELECT at, actor, action, target, detail, ip FROM audit_events \
     WHERE actor = $1 OR target = 'account:' || $1 ORDER BY id";
// A suspended or erased owner cannot sign in, so it does not count as someone left in charge.
const ONLY_OWNED: &str = "SELECT o.namespace FROM memberships m JOIN orgs o ON o.id = m.org_id \
     WHERE m.account_id = $1 AND m.role = 'owner' AND NOT EXISTS (SELECT 1 FROM memberships n \
     JOIN accounts a ON a.id = n.account_id WHERE n.org_id = m.org_id AND n.role = 'owner' \
     AND a.state = 'active' AND n.account_id <> $1) ORDER BY o.namespace";
const COUNT_ERASED: &str = "SELECT COUNT(*) FROM accounts WHERE state = 'erased'";
const HANDLE_USED: &str = "SELECT COUNT(*) FROM namespaces WHERE handle = $1";
const NEW_NAMESPACE: &str =
    "INSERT INTO namespaces (handle, kind, owner_id) VALUES ($1, 'account', $2)";
const DELETE_NAMESPACE: &str = "DELETE FROM namespaces WHERE handle = $1";
const ERASE_ACCOUNT: &str = "UPDATE accounts SET handle = $1, display_name = $1, email = '', \
     password_hash = '', totp_secret = NULL, instance_admin = 0, state = 'erased', \
     suspended_by = NULL WHERE id = $2";
const REVOKE_KEYS: &str = "UPDATE signing_keys SET name = '', \
     revoked_at = COALESCE(revoked_at, $1) WHERE owner_kind = 'account' AND owner_id = $2";
const RENAME_IN_JOBS: &str = "UPDATE jobs SET started_by = $1 WHERE started_by = $2";
// The upload cleanup removes a session, and what was staged for it, once it has expired.
pub(super) const END_UPLOADS: &str =
    "UPDATE upload_sessions SET expires_at = $1 WHERE account_id = $2 AND state = 'open'";
// Tokens of other people can be limited to the old handle. They must neither keep the name nor
// apply to whoever takes the handle next. An emptied list would mean no limit at all.
const RENAME_IN_TOKENS: &str = "UPDATE tokens SET namespaces = \
     REPLACE(namespaces, '\"' || $2 || '\"', '\"' || $1 || '\"')";
const DELETE_REDIRECTS: &str = "DELETE FROM redirects WHERE old_namespace = $1";
/// Statements that remove what belongs to an account. Each takes the account id.
const ACCOUNT_CHILDREN: [&str; 7] = [
    "DELETE FROM identities WHERE account_id = $1",
    "DELETE FROM sessions WHERE account_id = $1",
    "DELETE FROM tokens WHERE owner_id = $1",
    "DELETE FROM team_members WHERE account_id = $1",
    "DELETE FROM memberships WHERE account_id = $1",
    "DELETE FROM org_invitations WHERE account_id = $1",
    "DELETE FROM repo_grants WHERE subject_kind = 'account' AND subject_id = $1",
];
const SET_CUTOFF: &str = "INSERT INTO settings (key, value) VALUES ('audit_delete_before', $1) \
     ON CONFLICT (key) DO UPDATE SET value = excluded.value";
const CLEAR_CUTOFF: &str = "DELETE FROM settings WHERE key = 'audit_delete_before'";
const DELETE_AUDIT: &str = "DELETE FROM audit_events WHERE at < $1";

/// Run a statement that takes the account id, and turn each row into a value.
async fn rows_of<T>(
    pool: &Pool,
    statement: &'static str,
    id: &str,
    convert: impl Fn(&DbRow) -> Result<T>,
) -> Result<Vec<T>> {
    let rows = sqlx::query(statement).bind(id).fetch_all(pool).await?;
    rows.iter().map(convert).collect()
}

/// A name with a role, as three of the statements give them.
fn named_role<R: FromStr>(row: &DbRow) -> Result<(String, R)> {
    let role: String = row.try_get("role")?;
    Ok((row.try_get("name")?, stored(&role, "role")?))
}

fn session_info(row: &DbRow) -> Result<SessionInfo> {
    Ok(SessionInfo {
        ip: row.try_get("ip")?,
        user_agent: row.try_get("user_agent")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

fn owned_repo(row: &DbRow) -> Result<OwnedRepo> {
    Ok(OwnedRepo {
        name: row.try_get("name")?,
        state: row.try_get("state")?,
    })
}

fn authored(row: &DbRow) -> Result<AuthoredRevision> {
    Ok(AuthoredRevision {
        repo: row.try_get("repo")?,
        revision: row.try_get("id")?,
        created_at: row.try_get("created_at")?,
    })
}

/// The account, unless it does not exist or was erased before.
pub(super) async fn not_erased(conn: &mut Conn, id: &str) -> Result<Option<Account>> {
    let row = sqlx::query(ACCOUNT_BY_ID)
        .bind(id)
        .fetch_optional(&mut *conn)
        .await?;
    let account = row.as_ref().map(account_from_row).transpose()?;
    Ok(account.filter(|account| account.state != AccountState::Erased))
}

/// What stands in the way of erasing `account`.
async fn blockers(conn: &mut Conn, account: &Account) -> Result<Vec<EraseBlocker>> {
    let id = account.id.to_string();
    let mut found = Vec::new();
    let rows = sqlx::query(REPOS).bind(&id).fetch_all(&mut *conn).await?;
    let repos: Vec<OwnedRepo> = rows.iter().map(owned_repo).collect::<Result<_>>()?;
    let models: Vec<String> = repos
        .into_iter()
        .filter(|repo| repo.state != "soft_deleted")
        .map(|repo| repo.name)
        .collect();
    if !models.is_empty() {
        found.push(EraseBlocker::OwnsModels(models));
    }
    let orgs: Vec<String> = sqlx::query_scalar(ONLY_OWNED)
        .bind(&id)
        .fetch_all(&mut *conn)
        .await?;
    if !orgs.is_empty() {
        found.push(EraseBlocker::LastOwner(orgs));
    }
    if account.instance_admin && account.state == AccountState::Active {
        let admins: i64 = sqlx::query_scalar(COUNT_ADMINS)
            .fetch_one(&mut *conn)
            .await?;
        if admins <= 1 {
            found.push(EraseBlocker::LastAdmin);
        }
    }
    Ok(found)
}

/// The first pseudonym that no namespace uses. Erased accounts are never removed, so counting them
/// gives a good place to start.
async fn free_pseudonym(conn: &mut Conn) -> Result<String> {
    let erased: i64 = sqlx::query_scalar(COUNT_ERASED)
        .fetch_one(&mut *conn)
        .await?;
    let mut number = erased + 1;
    loop {
        let handle = format!("{PSEUDONYM_PREFIX}{number}");
        let used: i64 = sqlx::query_scalar(HANDLE_USED)
            .bind(&handle)
            .fetch_one(&mut *conn)
            .await?;
        if used == 0 {
            return Ok(handle);
        }
        number += 1;
    }
}

/// Remove the models that were already deleted and could still be restored.
async fn drop_deleted_repos(conn: &mut Conn, account_id: &str) -> Result<()> {
    let rows = sqlx::query(REPOS)
        .bind(account_id)
        .fetch_all(&mut *conn)
        .await?;
    for row in &rows {
        let id: String = row.try_get("id")?;
        require_changed(delete_repo_in(conn, &id).await?)?;
    }
    Ok(())
}

/// Give the account its pseudonym and free the handle it had.
async fn rename(conn: &mut Conn, account: &Account, pseudonym: &str) -> Result<()> {
    let id = account.id.to_string();
    sqlx::query(NEW_NAMESPACE)
        .bind(pseudonym)
        .bind(&id)
        .execute(&mut *conn)
        .await?;
    sqlx::query(ERASE_ACCOUNT)
        .bind(pseudonym)
        .bind(&id)
        .execute(&mut *conn)
        .await?;
    for statement in [RENAME_IN_JOBS, RENAME_IN_TOKENS] {
        sqlx::query(statement)
            .bind(pseudonym)
            .bind(&account.handle)
            .execute(&mut *conn)
            .await?;
    }
    for statement in [DELETE_REDIRECTS, DELETE_NAMESPACE] {
        sqlx::query(statement)
            .bind(&account.handle)
            .execute(&mut *conn)
            .await?;
    }
    Ok(())
}

async fn erase(conn: &mut Conn, id: EntityId, at: &str) -> Result<EraseOutcome> {
    let text = id.to_string();
    let Some(account) = not_erased(conn, &text).await? else {
        return Ok(EraseOutcome::NotFound);
    };
    let blocked = blockers(conn, &account).await?;
    if !blocked.is_empty() {
        return Ok(EraseOutcome::Blocked(blocked));
    }
    drop_deleted_repos(conn, &text).await?;
    for statement in ACCOUNT_CHILDREN {
        sqlx::query(statement)
            .bind(&text)
            .execute(&mut *conn)
            .await?;
    }
    for statement in [REVOKE_KEYS, END_UPLOADS] {
        sqlx::query(statement)
            .bind(at)
            .bind(&text)
            .execute(&mut *conn)
            .await?;
    }
    let pseudonym = free_pseudonym(conn).await?;
    rename(conn, &account, &pseudonym).await?;
    Ok(EraseOutcome::Erased(pseudonym))
}

#[async_trait]
impl PrivacyStore for Store {
    async fn personal_data(&self, id: EntityId) -> Result<Option<PersonalData>> {
        let Some(account) = self.get_account(id).await? else {
            return Ok(None);
        };
        let (pool, text) = (&self.pool, id.to_string());
        Ok(Some(PersonalData {
            account,
            sessions: rows_of(pool, SESSIONS, &text, session_info).await?,
            tokens: self.list_tokens(&text).await?,
            keys: self.list_signing_keys(KeyOwner::Account(id)).await?,
            identities: self.list_identities(id).await?,
            organizations: rows_of(pool, ORGANIZATIONS, &text, named_role).await?,
            teams: rows_of(pool, TEAMS, &text, |row| {
                Ok((row.try_get("namespace")?, row.try_get("name")?))
            })
            .await?,
            invitations: rows_of(pool, INVITATIONS, &text, named_role).await?,
            grants: rows_of(pool, GRANTS, &text, named_role).await?,
            repos: rows_of(pool, REPOS, &text, owned_repo).await?,
            revisions: rows_of(pool, REVISIONS, &text, authored).await?,
            audit: rows_of(pool, AUDIT, &text, audit_from_row).await?,
        }))
    }

    async fn erase_blockers(&self, id: EntityId) -> Result<Vec<EraseBlocker>> {
        let mut conn = self.pool.acquire().await?;
        match not_erased(&mut conn, &id.to_string()).await? {
            Some(account) => blockers(&mut conn, &account).await,
            None => Ok(Vec::new()),
        }
    }

    async fn erase_account(&self, id: EntityId, at: &str) -> Result<EraseOutcome> {
        let mut tx = begin_write(&self.pool).await?;
        let outcome = erase(&mut tx, id, at).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn delete_audit_before(&self, cutoff: &str) -> Result<u64> {
        let mut tx = begin_write(&self.pool).await?;
        sqlx::query(SET_CUTOFF)
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        let done = sqlx::query(DELETE_AUDIT)
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        sqlx::query(CLEAR_CUTOFF).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(done.rows_affected())
    }
}
