// SPDX-License-Identifier: Apache-2.0
//! Statements for external identities and the memberships that follow a sign-in service.

use std::collections::BTreeSet;

use async_trait::async_trait;
use kipu_core::{EntityId, IdKind};
use sqlx::Row;

use super::orgs::{apply_remove, DELETE_INVITATION, MEMBER_ROLE};
use super::store::{account_from_new, classify, insert_account, stored_id};
use super::{begin_write, write_one, Conn, DbRow, Store};
use crate::identities::{Identity, IdentityStore, MappedTeam, NewIdentity, TeamSync, Unlinked};
use crate::validate::fold_handle;
use crate::{Account, MemberChange, NewAccount, Result};

const GET_IDENTITY: &str = "SELECT issuer, subject, account_id, label, linked_at, last_used_at \
     FROM identities WHERE issuer = $1 AND subject = $2";
const LIST_IDENTITIES: &str = "SELECT issuer, subject, account_id, label, linked_at, last_used_at \
     FROM identities WHERE account_id = $1 ORDER BY issuer";
const INSERT_IDENTITY: &str = "INSERT INTO identities \
     (issuer, subject, account_id, label, linked_at, confirmed_at) VALUES ($1, $2, $3, $4, $5, $5)";
const LINK_IDENTITY: &str = "INSERT INTO identities \
     (issuer, subject, account_id, label, linked_at, confirmed_at) \
     SELECT $1, $2, a.id, $4, $5, $5 FROM accounts a WHERE a.id = $3 AND a.state = 'active' \
     ON CONFLICT DO NOTHING";
const UNLINK_IDENTITY: &str = "DELETE FROM identities WHERE account_id = $1 AND issuer = $2 \
     AND EXISTS (SELECT 1 FROM accounts a WHERE a.id = $1 AND a.password_hash <> '')";
const TOUCH_IDENTITY: &str = "UPDATE identities SET label = $1, last_used_at = $2, \
     confirmed_at = $2 WHERE issuer = $3 AND subject = $4";
const FIND_TEAM: &str = "SELECT o.id AS org_id, t.id AS team_id FROM orgs o \
     JOIN teams t ON t.org_id = o.id WHERE o.namespace = $1 AND t.name = $2";
const JOIN_ORG: &str =
    "INSERT INTO memberships (org_id, account_id, role, managed) VALUES ($1, $2, 'member', 1)";
const JOIN_TEAM: &str = "INSERT INTO team_members (team_id, account_id, managed) \
     VALUES ($1, $2, 1) ON CONFLICT (team_id, account_id) DO NOTHING";
const LEAVE_TEAM: &str =
    "DELETE FROM team_members WHERE team_id = $1 AND account_id = $2 AND managed = 1";
const MANAGED_TEAMS: &str = "SELECT o.namespace AS org, t.name AS team, t.id AS team_id \
     FROM team_members m JOIN teams t ON t.id = m.team_id JOIN orgs o ON o.id = t.org_id \
     WHERE m.account_id = $1 AND m.managed = 1 ORDER BY o.namespace, t.name";
const MANAGED_ORGS: &str = "SELECT o.namespace AS org, o.id AS org_id FROM memberships m \
     JOIN orgs o ON o.id = m.org_id WHERE m.account_id = $1 AND m.managed = 1 \
     AND NOT EXISTS (SELECT 1 FROM team_members tm JOIN teams t ON t.id = tm.team_id \
         WHERE t.org_id = m.org_id AND tm.account_id = m.account_id AND tm.managed = 0) \
     ORDER BY o.namespace";

fn identity_from_row(row: &DbRow) -> Result<Identity> {
    let account: String = row.try_get("account_id")?;
    Ok(Identity {
        issuer: row.try_get("issuer")?,
        subject: row.try_get("subject")?,
        account_id: stored_id(IdKind::Account, &account)?,
        label: row.try_get("label")?,
        linked_at: row.try_get("linked_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

/// Join a wanted team, and its organization first when the account is not in it.
async fn join(
    conn: &mut Conn,
    account: &str,
    wanted: &MappedTeam,
    sync: &mut TeamSync,
) -> Result<()> {
    let row = sqlx::query(FIND_TEAM)
        .bind(&wanted.org)
        .bind(&wanted.team)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(row) = row else {
        sync.unknown.push(wanted.clone());
        return Ok(());
    };
    let (org_id, team_id): (String, String) = (row.try_get("org_id")?, row.try_get("team_id")?);
    let role: Option<String> = sqlx::query_scalar(MEMBER_ROLE)
        .bind(&org_id)
        .bind(account)
        .fetch_optional(&mut *conn)
        .await?;
    if role.is_none() {
        for statement in [DELETE_INVITATION, JOIN_ORG] {
            sqlx::query(statement)
                .bind(&org_id)
                .bind(account)
                .execute(&mut *conn)
                .await?;
        }
        sync.joined_orgs.push(wanted.org.clone());
    }
    let joined = sqlx::query(JOIN_TEAM)
        .bind(&team_id)
        .bind(account)
        .execute(&mut *conn)
        .await?;
    if joined.rows_affected() > 0 {
        sync.joined.push(wanted.clone());
    }
    Ok(())
}

/// Leave the teams that an earlier call joined and that are not wanted any more.
async fn leave_teams(
    conn: &mut Conn,
    account: &str,
    wanted: &BTreeSet<MappedTeam>,
    sync: &mut TeamSync,
) -> Result<()> {
    let rows = sqlx::query(MANAGED_TEAMS)
        .bind(account)
        .fetch_all(&mut *conn)
        .await?;
    for row in &rows {
        let team = MappedTeam {
            org: row.try_get("org")?,
            team: row.try_get("team")?,
        };
        if wanted.contains(&team) {
            continue;
        }
        sqlx::query(LEAVE_TEAM)
            .bind(row.try_get::<String, _>("team_id")?)
            .bind(account)
            .execute(&mut *conn)
            .await?;
        sync.left.push(team);
    }
    Ok(())
}

/// Leave the organizations that an earlier call joined and of which no team is wanted any more. An
/// organization stays while the account is in one of its teams that somebody added it to by hand.
async fn leave_orgs(
    conn: &mut Conn,
    account_id: EntityId,
    wanted: &BTreeSet<MappedTeam>,
    sync: &mut TeamSync,
) -> Result<()> {
    let rows = sqlx::query(MANAGED_ORGS)
        .bind(account_id.to_string())
        .fetch_all(&mut *conn)
        .await?;
    for row in &rows {
        let org: String = row.try_get("org")?;
        if wanted.iter().any(|team| team.org == org) {
            continue;
        }
        let org_id = stored_id(IdKind::Org, &row.try_get::<String, _>("org_id")?)?;
        if apply_remove(conn, org_id, account_id).await? == MemberChange::Changed {
            sync.left_orgs.push(org);
        }
    }
    Ok(())
}

/// The wanted teams, once each, with the organization handles as they are stored.
fn folded(wanted: &[MappedTeam]) -> Result<BTreeSet<MappedTeam>> {
    wanted
        .iter()
        .map(|team| {
            Ok(MappedTeam {
                org: fold_handle(&team.org)?,
                team: team.team.clone(),
            })
        })
        .collect()
}

#[async_trait]
impl IdentityStore for Store {
    async fn get_identity(&self, issuer: &str, subject: &str) -> Result<Option<Identity>> {
        let row = sqlx::query(GET_IDENTITY)
            .bind(issuer)
            .bind(subject)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(identity_from_row).transpose()
    }

    async fn list_identities(&self, account_id: EntityId) -> Result<Vec<Identity>> {
        let rows = sqlx::query(LIST_IDENTITIES)
            .bind(account_id.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(identity_from_row).collect()
    }

    async fn link_identity(
        &self,
        account_id: EntityId,
        identity: NewIdentity,
        at: &str,
    ) -> Result<bool> {
        let statement = sqlx::query(LINK_IDENTITY)
            .bind(identity.issuer)
            .bind(identity.subject)
            .bind(account_id.to_string())
            .bind(identity.label)
            .bind(at);
        Ok(write_one(&self.pool, statement).await? == 1)
    }

    async fn create_linked_account(
        &self,
        account: NewAccount,
        identity: NewIdentity,
        at: &str,
    ) -> Result<Account> {
        let account = account_from_new(account)?;
        let mut tx = begin_write(&self.pool).await?;
        insert_account(&mut tx, &account).await?;
        sqlx::query(INSERT_IDENTITY)
            .bind(identity.issuer)
            .bind(identity.subject)
            .bind(account.id.to_string())
            .bind(identity.label)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(classify)?;
        tx.commit().await?;
        Ok(account)
    }

    async fn unlink_identity(&self, account_id: EntityId, issuer: &str) -> Result<Unlinked> {
        let statement = sqlx::query(UNLINK_IDENTITY)
            .bind(account_id.to_string())
            .bind(issuer);
        if write_one(&self.pool, statement).await? == 1 {
            return Ok(Unlinked::Removed);
        }
        let left = self.list_identities(account_id).await?;
        let linked = left.iter().any(|identity| identity.issuer == issuer);
        Ok(if linked {
            Unlinked::OnlySignIn
        } else {
            Unlinked::NotLinked
        })
    }

    async fn touch_identity(
        &self,
        issuer: &str,
        subject: &str,
        label: &str,
        at: &str,
    ) -> Result<()> {
        let statement = sqlx::query(TOUCH_IDENTITY)
            .bind(label)
            .bind(at)
            .bind(issuer)
            .bind(subject);
        write_one(&self.pool, statement).await?;
        Ok(())
    }

    async fn sync_teams(&self, account_id: EntityId, wanted: &[MappedTeam]) -> Result<TeamSync> {
        let wanted = folded(wanted)?;
        let account = account_id.to_string();
        let mut sync = TeamSync::default();
        let mut tx = begin_write(&self.pool).await?;
        leave_teams(&mut tx, &account, &wanted, &mut sync).await?;
        leave_orgs(&mut tx, account_id, &wanted, &mut sync).await?;
        for team in &wanted {
            join(&mut tx, &account, team, &mut sync).await?;
        }
        tx.commit().await?;
        Ok(sync)
    }
}
