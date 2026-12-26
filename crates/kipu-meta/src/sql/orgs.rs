// SPDX-License-Identifier: Apache-2.0
//! Statements for organizations, members and invitations.
//!
//! Every change that depends on a read, such as the last-owner check or accepting an invitation,
//! runs inside one write transaction, so concurrent callers queue on the write lock.

use async_trait::async_trait;
use kipu_core::{EntityId, IdKind, OrgRole};
use sqlx::query::Query;
use sqlx::Row;

use super::store::{classify, stored};
use super::{begin_write, write_one, Conn, Db, DbArguments, DbRow, Store};
use crate::orgs::{
    FieldVisibility, Invitation, InviteOutcome, Member, MemberChange, Org, OrgDeletion, OrgProfile,
    OrgStore,
};
use crate::validate::fold_handle;
use crate::Result;

const ORG_COLUMNS: &str = "o.id, o.namespace, o.display_name, o.display_name_visibility, \
     o.description, o.description_visibility, o.website, o.website_visibility, \
     o.members_visibility, o.allow_member_repo_create, o.require_signatures, \
     o.created_at";
const INSERT_NAMESPACE: &str =
    "INSERT INTO namespaces (handle, kind, owner_id) VALUES ($1, 'org', $2)";
const INSERT_ORG: &str = "INSERT INTO orgs \
     (id, namespace, display_name, display_name_visibility, description, description_visibility, \
     website, website_visibility, members_visibility, allow_member_repo_create, require_signatures, \
     created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)";
const UPDATE_ORG: &str = "UPDATE orgs SET display_name = $1, display_name_visibility = $2, \
     description = $3, description_visibility = $4, website = $5, website_visibility = $6, \
     members_visibility = $7, allow_member_repo_create = $8, require_signatures = $9 WHERE id = $10";
const ORG_HANDLE_OF_ID: &str = "SELECT namespace FROM orgs WHERE id = $1";
const COUNT_REPOS_IN: &str = "SELECT COUNT(*) FROM repos WHERE namespace = $1";
pub(super) const MEMBER_ROLE: &str =
    "SELECT role FROM memberships WHERE org_id = $1 AND account_id = $2";
// A suspended or erased owner cannot sign in, so it does not count as someone left in charge.
const COUNT_OTHER_OWNERS: &str = "SELECT COUNT(*) FROM memberships m \
     JOIN accounts a ON a.id = m.account_id WHERE m.org_id = $1 AND m.role = 'owner' \
     AND a.state = 'active' AND m.account_id <> $2";
const INSERT_MEMBERSHIP: &str =
    "INSERT INTO memberships (org_id, account_id, role) VALUES ($1, $2, $3)";
// A role that somebody gives here no longer follows the sign-in service.
const SET_MEMBER_ROLE: &str =
    "UPDATE memberships SET role = $1, managed = 0 WHERE org_id = $2 AND account_id = $3";
const DELETE_MEMBERSHIP: &str = "DELETE FROM memberships WHERE org_id = $1 AND account_id = $2";
const LIST_MEMBERS: &str = "SELECT a.id, a.handle, a.display_name, m.role FROM memberships m \
     JOIN accounts a ON a.id = m.account_id WHERE m.org_id = $1 ORDER BY a.handle";
const REMOVE_TEAM_MEMBERSHIPS: &str = "DELETE FROM team_members WHERE account_id = $1 \
     AND team_id IN (SELECT id FROM teams WHERE org_id = $2)";
const REMOVE_ACCOUNT_GRANTS: &str = "DELETE FROM repo_grants WHERE subject_kind = 'account' \
     AND subject_id = $1 AND repo_id IN (SELECT r.id FROM repos r \
     WHERE r.namespace = (SELECT namespace FROM orgs WHERE id = $2))";
const INVITE: &str =
    "INSERT INTO org_invitations (org_id, account_id, role, invited_by, created_at) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (org_id, account_id) DO UPDATE SET \
     role = excluded.role, invited_by = excluded.invited_by, created_at = excluded.created_at";
const INVITATION_SELECT: &str = "SELECT i.org_id AS org_id, o.namespace AS org_handle, \
     i.account_id AS account_id, a.handle AS handle, i.role AS role, \
     b.handle AS invited_by, i.created_at AS created_at FROM org_invitations i \
     JOIN orgs o ON o.id = i.org_id JOIN accounts a ON a.id = i.account_id \
     JOIN accounts b ON b.id = i.invited_by";
const INVITATION_ROLE: &str =
    "SELECT role FROM org_invitations WHERE org_id = $1 AND account_id = $2";
pub(super) const DELETE_INVITATION: &str =
    "DELETE FROM org_invitations WHERE org_id = $1 AND account_id = $2";
const DELETE_TEAM_GRANTS_OF_ORG: &str = "DELETE FROM repo_grants WHERE subject_kind = 'team' \
     AND subject_id IN (SELECT id FROM teams WHERE org_id = $1)";
const DELETE_TEAM_MEMBERS_OF_ORG: &str = "DELETE FROM team_members WHERE team_id IN \
     (SELECT id FROM teams WHERE org_id = $1)";
const DELETE_TEAMS_OF_ORG: &str = "DELETE FROM teams WHERE org_id = $1";
const DELETE_INVITATIONS_OF_ORG: &str = "DELETE FROM org_invitations WHERE org_id = $1";
const DELETE_MEMBERSHIPS_OF_ORG: &str = "DELETE FROM memberships WHERE org_id = $1";
const DELETE_KEYS_OF_ORG: &str = "DELETE FROM signing_keys WHERE owner_id = $1";
const DELETE_ORG: &str = "DELETE FROM orgs WHERE id = $1";
const DELETE_NAMESPACE: &str = "DELETE FROM namespaces WHERE handle = $1";

/// Statements that clear an organization's rows, in the order that satisfies the foreign keys.
const ORG_CHILDREN: [&str; 6] = [
    DELETE_TEAM_GRANTS_OF_ORG,
    DELETE_TEAM_MEMBERS_OF_ORG,
    DELETE_TEAMS_OF_ORG,
    DELETE_INVITATIONS_OF_ORG,
    DELETE_MEMBERSHIPS_OF_ORG,
    DELETE_KEYS_OF_ORG,
];

/// `SELECT` of an organization's columns, followed by `tail`.
fn org_select(tail: &str) -> String {
    format!("SELECT {ORG_COLUMNS} FROM orgs o {tail}")
}

/// Bind the nine profile values in the order the organization statements name them.
fn bind_profile<'q>(
    query: Query<'q, Db, DbArguments>,
    profile: &'q OrgProfile,
) -> Query<'q, Db, DbArguments> {
    query
        .bind(&profile.display_name)
        .bind(profile.display_name_visibility.as_str())
        .bind(&profile.description)
        .bind(profile.description_visibility.as_str())
        .bind(&profile.website)
        .bind(profile.website_visibility.as_str())
        .bind(profile.members_visibility.as_str())
        .bind(i64::from(profile.allow_member_repo_create))
        .bind(i64::from(profile.require_signatures))
}

fn visibility(text: &str) -> Result<FieldVisibility> {
    stored(text, "field visibility")
}

fn org_from_row(row: &DbRow) -> Result<Org> {
    let id: String = row.try_get("id")?;
    let allow: i64 = row.try_get("allow_member_repo_create")?;
    let signed: i64 = row.try_get("require_signatures")?;
    Ok(Org {
        id: stored(&id, "organization id")?,
        handle: row.try_get("namespace")?,
        profile: OrgProfile {
            display_name: row.try_get("display_name")?,
            display_name_visibility: visibility(
                &row.try_get::<String, _>("display_name_visibility")?,
            )?,
            description: row.try_get("description")?,
            description_visibility: visibility(
                &row.try_get::<String, _>("description_visibility")?,
            )?,
            website: row.try_get("website")?,
            website_visibility: visibility(&row.try_get::<String, _>("website_visibility")?)?,
            members_visibility: visibility(&row.try_get::<String, _>("members_visibility")?)?,
            allow_member_repo_create: allow != 0,
            require_signatures: signed != 0,
        },
        created_at: row.try_get("created_at")?,
    })
}

fn role_of(row: &DbRow) -> Result<OrgRole> {
    let text: String = row.try_get("role")?;
    stored(&text, "membership role")
}

fn member_from_row(row: &DbRow) -> Result<Member> {
    let id: String = row.try_get("id")?;
    Ok(Member {
        account_id: stored(&id, "account id")?,
        handle: row.try_get("handle")?,
        display_name: row.try_get("display_name")?,
        role: role_of(row)?,
    })
}

fn invitation_from_row(row: &DbRow) -> Result<Invitation> {
    let org_id: String = row.try_get("org_id")?;
    let account_id: String = row.try_get("account_id")?;
    Ok(Invitation {
        org_id: stored(&org_id, "organization id")?,
        org_handle: row.try_get("org_handle")?,
        account_id: stored(&account_id, "account id")?,
        handle: row.try_get("handle")?,
        role: role_of(row)?,
        invited_by: row.try_get("invited_by")?,
        created_at: row.try_get("created_at")?,
    })
}

/// The role an account holds in an organization, if it is a member.
async fn current_role(
    conn: &mut Conn,
    org_id: EntityId,
    account_id: EntityId,
) -> Result<Option<OrgRole>> {
    let text: Option<String> = sqlx::query_scalar(MEMBER_ROLE)
        .bind(org_id.to_string())
        .bind(account_id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    text.map(|t| stored(&t, "membership role")).transpose()
}

/// Whether the organization has no other active owner than `owner`, who then has to stay one.
async fn is_last_owner(conn: &mut Conn, org_id: EntityId, owner: EntityId) -> Result<bool> {
    let others: i64 = sqlx::query_scalar(COUNT_OTHER_OWNERS)
        .bind(org_id.to_string())
        .bind(owner.to_string())
        .fetch_one(&mut *conn)
        .await?;
    Ok(others == 0)
}

/// Insert the organization, its namespace and its owner's membership.
async fn insert_org(conn: &mut Conn, org: &Org, owner: EntityId) -> Result<()> {
    let id = org.id.to_string();
    sqlx::query(INSERT_NAMESPACE)
        .bind(&org.handle)
        .bind(&id)
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    let insert = sqlx::query(INSERT_ORG).bind(&id).bind(&org.handle);
    bind_profile(insert, &org.profile)
        .bind(&org.created_at)
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    sqlx::query(INSERT_MEMBERSHIP)
        .bind(&id)
        .bind(owner.to_string())
        .bind(OrgRole::Owner.as_str())
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    Ok(())
}

async fn apply_set_role(
    conn: &mut Conn,
    org_id: EntityId,
    account_id: EntityId,
    role: OrgRole,
) -> Result<MemberChange> {
    let Some(current) = current_role(conn, org_id, account_id).await? else {
        return Ok(MemberChange::NotFound);
    };
    if current == role {
        return Ok(MemberChange::Unchanged);
    }
    if current == OrgRole::Owner && is_last_owner(conn, org_id, account_id).await? {
        return Ok(MemberChange::LastOwner);
    }
    sqlx::query(SET_MEMBER_ROLE)
        .bind(role.as_str())
        .bind(org_id.to_string())
        .bind(account_id.to_string())
        .execute(&mut *conn)
        .await?;
    Ok(MemberChange::Changed)
}

pub(super) async fn apply_remove(
    conn: &mut Conn,
    org_id: EntityId,
    account_id: EntityId,
) -> Result<MemberChange> {
    let Some(current) = current_role(conn, org_id, account_id).await? else {
        return Ok(MemberChange::NotFound);
    };
    if current == OrgRole::Owner && is_last_owner(conn, org_id, account_id).await? {
        return Ok(MemberChange::LastOwner);
    }
    let (org, account) = (org_id.to_string(), account_id.to_string());
    sqlx::query(DELETE_MEMBERSHIP)
        .bind(&org)
        .bind(&account)
        .execute(&mut *conn)
        .await?;
    sqlx::query(REMOVE_TEAM_MEMBERSHIPS)
        .bind(&account)
        .bind(&org)
        .execute(&mut *conn)
        .await?;
    sqlx::query(REMOVE_ACCOUNT_GRANTS)
        .bind(&account)
        .bind(&org)
        .execute(&mut *conn)
        .await?;
    Ok(MemberChange::Changed)
}

async fn apply_invite(
    conn: &mut Conn,
    org_id: EntityId,
    account_id: EntityId,
    role: OrgRole,
    invited_by: EntityId,
    at: &str,
) -> Result<InviteOutcome> {
    if current_role(conn, org_id, account_id).await?.is_some() {
        return Ok(InviteOutcome::AlreadyMember);
    }
    sqlx::query(INVITE)
        .bind(org_id.to_string())
        .bind(account_id.to_string())
        .bind(role.as_str())
        .bind(invited_by.to_string())
        .bind(at)
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    Ok(InviteOutcome::Invited)
}

async fn apply_accept(
    conn: &mut Conn,
    org_id: EntityId,
    account_id: EntityId,
) -> Result<Option<OrgRole>> {
    let (org, account) = (org_id.to_string(), account_id.to_string());
    let text: Option<String> = sqlx::query_scalar(INVITATION_ROLE)
        .bind(&org)
        .bind(&account)
        .fetch_optional(&mut *conn)
        .await?;
    let Some(text) = text else {
        return Ok(None);
    };
    let role: OrgRole = stored(&text, "invitation role")?;
    sqlx::query(DELETE_INVITATION)
        .bind(&org)
        .bind(&account)
        .execute(&mut *conn)
        .await?;
    sqlx::query(INSERT_MEMBERSHIP)
        .bind(&org)
        .bind(&account)
        .bind(role.as_str())
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    Ok(Some(role))
}

async fn apply_delete_org(conn: &mut Conn, org_id: EntityId) -> Result<OrgDeletion> {
    let handle: Option<String> = sqlx::query_scalar(ORG_HANDLE_OF_ID)
        .bind(org_id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    let Some(handle) = handle else {
        return Ok(OrgDeletion::NotFound);
    };
    let repos: i64 = sqlx::query_scalar(COUNT_REPOS_IN)
        .bind(&handle)
        .fetch_one(&mut *conn)
        .await?;
    if repos > 0 {
        return Ok(OrgDeletion::HasRepos);
    }
    let org = org_id.to_string();
    for statement in ORG_CHILDREN.iter().copied().chain([DELETE_ORG]) {
        sqlx::query(statement)
            .bind(&org)
            .execute(&mut *conn)
            .await?;
    }
    sqlx::query(DELETE_NAMESPACE)
        .bind(&handle)
        .execute(&mut *conn)
        .await?;
    Ok(OrgDeletion::Deleted)
}

#[async_trait]
impl OrgStore for Store {
    async fn create_org(&self, handle: &str, profile: OrgProfile, owner: EntityId) -> Result<Org> {
        let org = Org {
            id: EntityId::generate(IdKind::Org),
            handle: fold_handle(handle)?,
            profile,
            created_at: kipu_core::timestamp::now_rfc3339(),
        };
        let mut tx = begin_write(&self.pool).await?;
        insert_org(&mut tx, &org, owner).await?;
        tx.commit().await?;
        Ok(org)
    }

    async fn get_org(&self, handle: &str) -> Result<Option<Org>> {
        let folded = fold_handle(handle)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(org_select("WHERE o.namespace = $1")))
            .bind(folded)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(org_from_row).transpose()
    }

    async fn list_orgs_of(&self, account_id: EntityId) -> Result<Vec<(Org, OrgRole)>> {
        let sql = format!(
            "SELECT {ORG_COLUMNS}, m.role AS role FROM memberships m \
             JOIN orgs o ON o.id = m.org_id WHERE m.account_id = $1 ORDER BY o.namespace"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account_id.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|row| -> Result<(Org, OrgRole)> { Ok((org_from_row(row)?, role_of(row)?)) })
            .collect()
    }

    async fn update_org(&self, org_id: EntityId, profile: OrgProfile) -> Result<bool> {
        let query = bind_profile(sqlx::query(UPDATE_ORG), &profile).bind(org_id.to_string());
        Ok(write_one(&self.pool, query).await? > 0)
    }

    async fn delete_org(&self, org_id: EntityId) -> Result<OrgDeletion> {
        let mut tx = begin_write(&self.pool).await?;
        let outcome = apply_delete_org(&mut tx, org_id).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn list_members(&self, org_id: EntityId) -> Result<Vec<Member>> {
        let rows = sqlx::query(LIST_MEMBERS)
            .bind(org_id.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(member_from_row).collect()
    }

    async fn set_member_role(
        &self,
        org_id: EntityId,
        account_id: EntityId,
        role: OrgRole,
    ) -> Result<MemberChange> {
        let mut tx = begin_write(&self.pool).await?;
        let change = apply_set_role(&mut tx, org_id, account_id, role).await?;
        tx.commit().await?;
        Ok(change)
    }

    async fn remove_member(&self, org_id: EntityId, account_id: EntityId) -> Result<MemberChange> {
        let mut tx = begin_write(&self.pool).await?;
        let change = apply_remove(&mut tx, org_id, account_id).await?;
        tx.commit().await?;
        Ok(change)
    }

    async fn invite(
        &self,
        org_id: EntityId,
        account_id: EntityId,
        role: OrgRole,
        invited_by: EntityId,
        at: &str,
    ) -> Result<InviteOutcome> {
        let mut tx = begin_write(&self.pool).await?;
        let outcome = apply_invite(&mut tx, org_id, account_id, role, invited_by, at).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn list_invitations(&self, org_id: EntityId) -> Result<Vec<Invitation>> {
        let sql = format!("{INVITATION_SELECT} WHERE i.org_id = $1 ORDER BY a.handle");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(org_id.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(invitation_from_row).collect()
    }

    async fn invitations_of(&self, account_id: EntityId) -> Result<Vec<Invitation>> {
        let sql = format!("{INVITATION_SELECT} WHERE i.account_id = $1 ORDER BY o.namespace");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(account_id.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(invitation_from_row).collect()
    }

    async fn accept_invitation(
        &self,
        org_id: EntityId,
        account_id: EntityId,
    ) -> Result<Option<OrgRole>> {
        let mut tx = begin_write(&self.pool).await?;
        let role = apply_accept(&mut tx, org_id, account_id).await?;
        tx.commit().await?;
        Ok(role)
    }

    async fn delete_invitation(&self, org_id: EntityId, account_id: EntityId) -> Result<bool> {
        let statement = sqlx::query(DELETE_INVITATION)
            .bind(org_id.to_string())
            .bind(account_id.to_string());
        Ok(write_one(&self.pool, statement).await? > 0)
    }
}
