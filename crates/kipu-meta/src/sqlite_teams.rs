// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for teams and repository grants.

use std::collections::BTreeMap;

use async_trait::async_trait;
use kipu_core::{EntityId, IdKind, OrgRole, RepoRole};
use sqlx::sqlite::SqliteRow;
use sqlx::{Connection, Row, SqlitePool};

use crate::sqlite::{classify, stored, stored_id};
use crate::teams::{AccountGrants, RepoGrant, Subject, Team, TeamStore};
use crate::{Result, SqliteStore};

const BEGIN_IMMEDIATE: &str = "BEGIN IMMEDIATE";
const INSERT_TEAM: &str = "INSERT INTO teams (id, org_id, name) VALUES (?, ?, ?)";
const LIST_TEAMS: &str = "SELECT t.id, t.name, \
     (SELECT COUNT(*) FROM team_members m WHERE m.team_id = t.id) AS members \
     FROM teams t WHERE t.org_id = ? ORDER BY t.name";
const GET_TEAM: &str = "SELECT t.id, t.name, \
     (SELECT COUNT(*) FROM team_members m WHERE m.team_id = t.id) AS members \
     FROM teams t WHERE t.org_id = ? AND t.name = ?";
const DELETE_TEAM_MEMBERS: &str = "DELETE FROM team_members WHERE team_id = ?";
const DELETE_TEAM_GRANTS: &str =
    "DELETE FROM repo_grants WHERE subject_kind = 'team' AND subject_id = ?";
const DELETE_TEAM: &str = "DELETE FROM teams WHERE id = ?";
const TEAM_ORG: &str = "SELECT org_id FROM teams WHERE id = ?";
const IS_ORG_MEMBER: &str = "SELECT 1 FROM memberships WHERE org_id = ? AND account_id = ?";
const INSERT_TEAM_MEMBER: &str = "INSERT INTO team_members (team_id, account_id) VALUES (?, ?) \
     ON CONFLICT (team_id, account_id) DO NOTHING";
const DELETE_TEAM_MEMBER: &str = "DELETE FROM team_members WHERE team_id = ? AND account_id = ?";
const LIST_TEAM_MEMBERS: &str = "SELECT a.handle, a.display_name FROM team_members m \
     JOIN accounts a ON a.id = m.account_id WHERE m.team_id = ? ORDER BY a.handle";
const ACCOUNT_GRANT_OK: &str = "SELECT 1 FROM repos r WHERE r.id = ? \
     AND EXISTS (SELECT 1 FROM accounts a WHERE a.id = ?)";
// A team may hold a role only on repositories of the organization's own namespace.
const TEAM_GRANT_OK: &str = "SELECT 1 FROM repos r JOIN orgs o ON o.namespace = r.namespace \
     JOIN teams t ON t.org_id = o.id WHERE r.id = ? AND t.id = ?";
const UPSERT_GRANT: &str = "INSERT INTO repo_grants (repo_id, subject_kind, subject_id, role) \
     VALUES (?, ?, ?, ?) ON CONFLICT (repo_id, subject_kind, subject_id) \
     DO UPDATE SET role = excluded.role";
const DELETE_GRANT: &str =
    "DELETE FROM repo_grants WHERE repo_id = ? AND subject_kind = ? AND subject_id = ?";
const LIST_GRANTS: &str = "SELECT g.subject_kind, g.subject_id, g.role, \
     COALESCE(a.handle, t.name, '') AS name FROM repo_grants g \
     LEFT JOIN accounts a ON g.subject_kind = 'account' AND a.id = g.subject_id \
     LEFT JOIN teams t ON g.subject_kind = 'team' AND t.id = g.subject_id \
     WHERE g.repo_id = ? \
     ORDER BY CASE g.subject_kind WHEN 'account' THEN 0 ELSE 1 END, name";
const ORG_ROLES: &str = "SELECT o.namespace, m.role FROM memberships m \
     JOIN orgs o ON o.id = m.org_id WHERE m.account_id = ?";
const REPO_ROLES: &str = "SELECT repo_id, role FROM repo_grants \
     WHERE subject_kind = 'account' AND subject_id = ? \
     UNION ALL \
     SELECT g.repo_id, g.role FROM repo_grants g \
     JOIN team_members m ON m.team_id = g.subject_id \
     WHERE g.subject_kind = 'team' AND m.account_id = ?";

/// A team row with its member count.
fn team_from_row(row: &SqliteRow) -> Result<Team> {
    let id: String = row.try_get("id")?;
    let members: i64 = row.try_get("members")?;
    Ok(Team {
        id: stored_id(IdKind::Team, &id)?,
        name: row.try_get("name")?,
        members: u64::try_from(members).unwrap_or_default(),
    })
}

/// Storage text of a subject: its kind and its identifier.
fn subject_parts(subject: Subject) -> (&'static str, EntityId) {
    match subject {
        Subject::Account(id) => ("account", id),
        Subject::Team(id) => ("team", id),
    }
}

/// Create a team in an organization. `NameTaken` when the name is in use there.
pub(crate) async fn create_team(pool: &SqlitePool, org_id: EntityId, name: &str) -> Result<Team> {
    let id = EntityId::generate(IdKind::Team);
    sqlx::query(INSERT_TEAM)
        .bind(id.to_string())
        .bind(org_id.to_string())
        .bind(name)
        .execute(pool)
        .await
        .map_err(classify)?;
    Ok(Team {
        id,
        name: name.to_owned(),
        members: 0,
    })
}

/// Teams of an organization, ordered by name.
pub(crate) async fn list_teams(pool: &SqlitePool, org_id: EntityId) -> Result<Vec<Team>> {
    let rows = sqlx::query(LIST_TEAMS)
        .bind(org_id.to_string())
        .fetch_all(pool)
        .await?;
    rows.iter().map(team_from_row).collect()
}

/// A team of an organization by name.
pub(crate) async fn get_team(
    pool: &SqlitePool,
    org_id: EntityId,
    name: &str,
) -> Result<Option<Team>> {
    let row = sqlx::query(GET_TEAM)
        .bind(org_id.to_string())
        .bind(name)
        .fetch_optional(pool)
        .await?;
    row.as_ref().map(team_from_row).transpose()
}

/// Delete a team with its members and the grants it held, in one transaction.
pub(crate) async fn delete_team(pool: &SqlitePool, team_id: EntityId) -> Result<bool> {
    let id = team_id.to_string();
    let mut tx = pool.begin().await?;
    sqlx::query(DELETE_TEAM_MEMBERS)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(DELETE_TEAM_GRANTS)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    let done = sqlx::query(DELETE_TEAM).bind(&id).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(done.rows_affected() == 1)
}

/// Add an account to a team. The check that the account belongs to the team's organization
/// and the insert share one immediate transaction, so a membership removed in between is seen.
pub(crate) async fn add_team_member(
    pool: &SqlitePool,
    team_id: EntityId,
    account_id: EntityId,
) -> Result<bool> {
    let mut conn = pool.acquire().await?;
    let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
    let org: Option<String> = sqlx::query_scalar(TEAM_ORG)
        .bind(team_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
    let Some(org) = org else {
        return Ok(false);
    };
    let member: Option<i64> = sqlx::query_scalar(IS_ORG_MEMBER)
        .bind(org)
        .bind(account_id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
    if member.is_none() {
        return Ok(false);
    }
    sqlx::query(INSERT_TEAM_MEMBER)
        .bind(team_id.to_string())
        .bind(account_id.to_string())
        .execute(&mut *tx)
        .await
        .map_err(classify)?;
    tx.commit().await?;
    Ok(true)
}

/// Take an account out of a team; `false` when it was not in it.
pub(crate) async fn remove_team_member(
    pool: &SqlitePool,
    team_id: EntityId,
    account_id: EntityId,
) -> Result<bool> {
    let done = sqlx::query(DELETE_TEAM_MEMBER)
        .bind(team_id.to_string())
        .bind(account_id.to_string())
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// `(handle, display name)` of a team's members, ordered by handle.
pub(crate) async fn list_team_members(
    pool: &SqlitePool,
    team_id: EntityId,
) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query(LIST_TEAM_MEMBERS)
        .bind(team_id.to_string())
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|row| Ok((row.try_get("handle")?, row.try_get("display_name")?)))
        .collect()
}

/// Whether the subject exists and may hold a role on the repository: an account always may, a
/// team only when its organization owns the repository's namespace.
async fn subject_may_hold(pool: &SqlitePool, repo_id: EntityId, subject: Subject) -> Result<bool> {
    let found: Option<i64> = match subject {
        Subject::Account(account) => {
            sqlx::query_scalar(ACCOUNT_GRANT_OK)
                .bind(repo_id.to_string())
                .bind(account.to_string())
                .fetch_optional(pool)
                .await?
        }
        Subject::Team(team) => {
            sqlx::query_scalar(TEAM_GRANT_OK)
                .bind(repo_id.to_string())
                .bind(team.to_string())
                .fetch_optional(pool)
                .await?
        }
    };
    Ok(found.is_some())
}

/// Give a subject a role on a repository, replacing the role it had.
pub(crate) async fn set_grant(
    pool: &SqlitePool,
    repo_id: EntityId,
    subject: Subject,
    role: RepoRole,
) -> Result<bool> {
    if !subject_may_hold(pool, repo_id, subject).await? {
        return Ok(false);
    }
    let (kind, id) = subject_parts(subject);
    sqlx::query(UPSERT_GRANT)
        .bind(repo_id.to_string())
        .bind(kind)
        .bind(id.to_string())
        .bind(role.as_str())
        .execute(pool)
        .await
        .map_err(classify)?;
    Ok(true)
}

/// Take a subject's role on a repository away; `false` when it had none.
pub(crate) async fn remove_grant(
    pool: &SqlitePool,
    repo_id: EntityId,
    subject: Subject,
) -> Result<bool> {
    let (kind, id) = subject_parts(subject);
    let done = sqlx::query(DELETE_GRANT)
        .bind(repo_id.to_string())
        .bind(kind)
        .bind(id.to_string())
        .execute(pool)
        .await?;
    Ok(done.rows_affected() == 1)
}

/// A grant row with the holder's handle or team name.
fn grant_from_row(row: &SqliteRow) -> Result<RepoGrant> {
    let kind: String = row.try_get("subject_kind")?;
    let id: String = row.try_get("subject_id")?;
    let subject = if kind == "account" {
        Subject::Account(stored_id(IdKind::Account, &id)?)
    } else {
        Subject::Team(stored_id(IdKind::Team, &id)?)
    };
    let role: String = row.try_get("role")?;
    Ok(RepoGrant {
        subject,
        name: row.try_get("name")?,
        role: stored(&role, "repository role")?,
    })
}

/// Roles held on a repository: accounts by handle, then teams by name.
pub(crate) async fn list_grants(pool: &SqlitePool, repo_id: EntityId) -> Result<Vec<RepoGrant>> {
    let rows = sqlx::query(LIST_GRANTS)
        .bind(repo_id.to_string())
        .fetch_all(pool)
        .await?;
    rows.iter().map(grant_from_row).collect()
}

/// Organization roles of an account, by organization handle.
async fn org_roles(pool: &SqlitePool, account: &str) -> Result<BTreeMap<String, OrgRole>> {
    let rows = sqlx::query(ORG_ROLES).bind(account).fetch_all(pool).await?;
    let mut orgs = BTreeMap::new();
    for row in &rows {
        let handle: String = row.try_get("namespace")?;
        let role: String = row.try_get("role")?;
        orgs.insert(handle, stored(&role, "organization role")?);
    }
    Ok(orgs)
}

/// Highest repository role of an account per repository id, from direct grants and grants
/// through its teams. The roles are compared with `RepoRole` ordering.
async fn repo_roles(pool: &SqlitePool, account: &str) -> Result<BTreeMap<String, RepoRole>> {
    let rows = sqlx::query(REPO_ROLES)
        .bind(account)
        .bind(account)
        .fetch_all(pool)
        .await?;
    let mut repos: BTreeMap<String, RepoRole> = BTreeMap::new();
    for row in &rows {
        let repo: String = row.try_get("repo_id")?;
        let role: String = row.try_get("role")?;
        let role: RepoRole = stored(&role, "repository role")?;
        repos
            .entry(repo)
            .and_modify(|held| *held = (*held).max(role))
            .or_insert(role);
    }
    Ok(repos)
}

/// Every organization role and repository role of an account.
pub(crate) async fn account_grants(
    pool: &SqlitePool,
    account_id: EntityId,
) -> Result<AccountGrants> {
    let account = account_id.to_string();
    Ok(AccountGrants {
        orgs: org_roles(pool, &account).await?,
        repos: repo_roles(pool, &account).await?,
    })
}

#[async_trait]
impl TeamStore for SqliteStore {
    async fn create_team(&self, org_id: EntityId, name: &str) -> Result<Team> {
        create_team(&self.pool, org_id, name).await
    }
    async fn list_teams(&self, org_id: EntityId) -> Result<Vec<Team>> {
        list_teams(&self.pool, org_id).await
    }
    async fn get_team(&self, org_id: EntityId, name: &str) -> Result<Option<Team>> {
        get_team(&self.pool, org_id, name).await
    }
    async fn delete_team(&self, team_id: EntityId) -> Result<bool> {
        delete_team(&self.pool, team_id).await
    }
    async fn add_team_member(&self, team_id: EntityId, account_id: EntityId) -> Result<bool> {
        add_team_member(&self.pool, team_id, account_id).await
    }
    async fn remove_team_member(&self, team_id: EntityId, account_id: EntityId) -> Result<bool> {
        remove_team_member(&self.pool, team_id, account_id).await
    }
    async fn list_team_members(&self, team_id: EntityId) -> Result<Vec<(String, String)>> {
        list_team_members(&self.pool, team_id).await
    }
    async fn set_grant(&self, repo_id: EntityId, subject: Subject, role: RepoRole) -> Result<bool> {
        set_grant(&self.pool, repo_id, subject, role).await
    }
    async fn remove_grant(&self, repo_id: EntityId, subject: Subject) -> Result<bool> {
        remove_grant(&self.pool, repo_id, subject).await
    }
    async fn list_grants(&self, repo_id: EntityId) -> Result<Vec<RepoGrant>> {
        list_grants(&self.pool, repo_id).await
    }
    async fn account_grants(&self, account_id: EntityId) -> Result<AccountGrants> {
        account_grants(&self.pool, account_id).await
    }
}
