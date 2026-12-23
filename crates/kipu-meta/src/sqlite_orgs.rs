// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for organizations, members and invitations.
//!
//! Every change that depends on a read, such as the last-owner check or accepting an invitation,
//! runs inside one `BEGIN IMMEDIATE` transaction, so concurrent callers queue on the write lock.

use async_trait::async_trait;
use kipu_core::{EntityId, IdKind, OrgRole};
use sqlx::query::Query;
use sqlx::sqlite::{SqliteArguments, SqliteRow};
use sqlx::{Connection, Row, Sqlite, SqliteConnection};

use crate::orgs::{
    FieldVisibility, Invitation, InviteOutcome, Member, MemberChange, Org, OrgDeletion, OrgProfile,
    OrgStore,
};
use crate::sqlite::{classify, stored};
use crate::validate::fold_handle;
use crate::{Result, SqliteStore};

const BEGIN_IMMEDIATE: &str = "BEGIN IMMEDIATE";
const ORG_COLUMNS: &str = "o.id, o.namespace, o.display_name, o.display_name_visibility, \
     o.description, o.description_visibility, o.website, o.website_visibility, \
     o.members_visibility, o.allow_member_repo_create, o.created_at";
const INSERT_NAMESPACE: &str =
    "INSERT INTO namespaces (handle, kind, owner_id) VALUES (?, 'org', ?)";
const INSERT_ORG: &str = "INSERT INTO orgs \
     (id, namespace, display_name, display_name_visibility, description, description_visibility, \
     website, website_visibility, members_visibility, allow_member_repo_create, created_at) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
const UPDATE_ORG: &str = "UPDATE orgs SET display_name = ?, display_name_visibility = ?, \
     description = ?, description_visibility = ?, website = ?, website_visibility = ?, \
     members_visibility = ?, allow_member_repo_create = ? WHERE id = ?";
const ORG_HANDLE_OF_ID: &str = "SELECT namespace FROM orgs WHERE id = ?";
const COUNT_REPOS_IN: &str = "SELECT COUNT(*) FROM repos WHERE namespace = ?";
const MEMBER_ROLE: &str = "SELECT role FROM memberships WHERE org_id = ? AND account_id = ?";
// A suspended or erased owner cannot sign in, so it does not count as someone left in charge.
const COUNT_OTHER_OWNERS: &str = "SELECT COUNT(*) FROM memberships m \
     JOIN accounts a ON a.id = m.account_id WHERE m.org_id = ? AND m.role = 'owner' \
     AND a.state = 'active' AND m.account_id <> ?";
const INSERT_MEMBERSHIP: &str =
    "INSERT INTO memberships (org_id, account_id, role) VALUES (?, ?, ?)";
const SET_MEMBER_ROLE: &str = "UPDATE memberships SET role = ? WHERE org_id = ? AND account_id = ?";
const DELETE_MEMBERSHIP: &str = "DELETE FROM memberships WHERE org_id = ? AND account_id = ?";
const LIST_MEMBERS: &str = "SELECT a.id, a.handle, a.display_name, m.role FROM memberships m \
     JOIN accounts a ON a.id = m.account_id WHERE m.org_id = ? ORDER BY a.handle";
const REMOVE_TEAM_MEMBERSHIPS: &str = "DELETE FROM team_members WHERE account_id = ? \
     AND team_id IN (SELECT id FROM teams WHERE org_id = ?)";
const REMOVE_ACCOUNT_GRANTS: &str = "DELETE FROM repo_grants WHERE subject_kind = 'account' \
     AND subject_id = ? AND repo_id IN (SELECT r.id FROM repos r \
     WHERE r.namespace = (SELECT namespace FROM orgs WHERE id = ?))";
const INVITE: &str =
    "INSERT INTO org_invitations (org_id, account_id, role, invited_by, created_at) \
     VALUES (?, ?, ?, ?, ?) ON CONFLICT (org_id, account_id) DO UPDATE SET \
     role = excluded.role, invited_by = excluded.invited_by, created_at = excluded.created_at";
const INVITATION_SELECT: &str = "SELECT i.org_id AS org_id, o.namespace AS org_handle, \
     i.account_id AS account_id, a.handle AS handle, i.role AS role, \
     b.handle AS invited_by, i.created_at AS created_at FROM org_invitations i \
     JOIN orgs o ON o.id = i.org_id JOIN accounts a ON a.id = i.account_id \
     JOIN accounts b ON b.id = i.invited_by";
const INVITATION_ROLE: &str =
    "SELECT role FROM org_invitations WHERE org_id = ? AND account_id = ?";
const DELETE_INVITATION: &str = "DELETE FROM org_invitations WHERE org_id = ? AND account_id = ?";
const DELETE_TEAM_GRANTS_OF_ORG: &str = "DELETE FROM repo_grants WHERE subject_kind = 'team' \
     AND subject_id IN (SELECT id FROM teams WHERE org_id = ?)";
const DELETE_TEAM_MEMBERS_OF_ORG: &str = "DELETE FROM team_members WHERE team_id IN \
     (SELECT id FROM teams WHERE org_id = ?)";
const DELETE_TEAMS_OF_ORG: &str = "DELETE FROM teams WHERE org_id = ?";
const DELETE_INVITATIONS_OF_ORG: &str = "DELETE FROM org_invitations WHERE org_id = ?";
const DELETE_MEMBERSHIPS_OF_ORG: &str = "DELETE FROM memberships WHERE org_id = ?";
const DELETE_ORG: &str = "DELETE FROM orgs WHERE id = ?";
const DELETE_NAMESPACE: &str = "DELETE FROM namespaces WHERE handle = ?";

/// Statements that clear an organization's rows, in the order that satisfies the foreign keys.
const ORG_CHILDREN: [&str; 5] = [
    DELETE_TEAM_GRANTS_OF_ORG,
    DELETE_TEAM_MEMBERS_OF_ORG,
    DELETE_TEAMS_OF_ORG,
    DELETE_INVITATIONS_OF_ORG,
    DELETE_MEMBERSHIPS_OF_ORG,
];

/// `SELECT` of an organization's columns, followed by `tail`.
fn org_select(tail: &str) -> String {
    format!("SELECT {ORG_COLUMNS} FROM orgs o {tail}")
}

/// Bind the eight profile values in the order the organization statements name them.
fn bind_profile<'q>(
    query: Query<'q, Sqlite, SqliteArguments>,
    profile: &'q OrgProfile,
) -> Query<'q, Sqlite, SqliteArguments> {
    query
        .bind(&profile.display_name)
        .bind(profile.display_name_visibility.as_str())
        .bind(&profile.description)
        .bind(profile.description_visibility.as_str())
        .bind(&profile.website)
        .bind(profile.website_visibility.as_str())
        .bind(profile.members_visibility.as_str())
        .bind(profile.allow_member_repo_create)
}

fn visibility(text: &str) -> Result<FieldVisibility> {
    stored(text, "field visibility")
}

fn org_from_row(row: &SqliteRow) -> Result<Org> {
    let id: String = row.try_get("id")?;
    let allow: bool = row.try_get("allow_member_repo_create")?;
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
            allow_member_repo_create: allow,
        },
        created_at: row.try_get("created_at")?,
    })
}

fn role_of(row: &SqliteRow) -> Result<OrgRole> {
    let text: String = row.try_get("role")?;
    stored(&text, "membership role")
}

fn member_from_row(row: &SqliteRow) -> Result<Member> {
    let id: String = row.try_get("id")?;
    Ok(Member {
        account_id: stored(&id, "account id")?,
        handle: row.try_get("handle")?,
        display_name: row.try_get("display_name")?,
        role: role_of(row)?,
    })
}

fn invitation_from_row(row: &SqliteRow) -> Result<Invitation> {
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
    conn: &mut SqliteConnection,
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
async fn is_last_owner(
    conn: &mut SqliteConnection,
    org_id: EntityId,
    owner: EntityId,
) -> Result<bool> {
    let others: i64 = sqlx::query_scalar(COUNT_OTHER_OWNERS)
        .bind(org_id.to_string())
        .bind(owner.to_string())
        .fetch_one(&mut *conn)
        .await?;
    Ok(others == 0)
}

/// Insert the organization, its namespace and its owner's membership.
async fn insert_org(conn: &mut SqliteConnection, org: &Org, owner: EntityId) -> Result<()> {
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
    conn: &mut SqliteConnection,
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

async fn apply_remove(
    conn: &mut SqliteConnection,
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
    conn: &mut SqliteConnection,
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
    conn: &mut SqliteConnection,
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

async fn apply_delete_org(conn: &mut SqliteConnection, org_id: EntityId) -> Result<OrgDeletion> {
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
impl OrgStore for SqliteStore {
    async fn create_org(&self, handle: &str, profile: OrgProfile, owner: EntityId) -> Result<Org> {
        let org = Org {
            id: EntityId::generate(IdKind::Org),
            handle: fold_handle(handle)?,
            profile,
            created_at: kipu_core::timestamp::now_rfc3339(),
        };
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
        insert_org(&mut tx, &org, owner).await?;
        tx.commit().await?;
        Ok(org)
    }

    async fn get_org(&self, handle: &str) -> Result<Option<Org>> {
        let folded = fold_handle(handle)?;
        let row = sqlx::query(sqlx::AssertSqlSafe(org_select("WHERE o.namespace = ?")))
            .bind(folded)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(org_from_row).transpose()
    }

    async fn list_orgs_of(&self, account_id: EntityId) -> Result<Vec<(Org, OrgRole)>> {
        let sql = format!(
            "SELECT {ORG_COLUMNS}, m.role AS role FROM memberships m \
             JOIN orgs o ON o.id = m.org_id WHERE m.account_id = ? ORDER BY o.namespace"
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
        let done = query.execute(&self.pool).await?;
        Ok(done.rows_affected() > 0)
    }

    async fn delete_org(&self, org_id: EntityId) -> Result<OrgDeletion> {
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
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
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
        let change = apply_set_role(&mut tx, org_id, account_id, role).await?;
        tx.commit().await?;
        Ok(change)
    }

    async fn remove_member(&self, org_id: EntityId, account_id: EntityId) -> Result<MemberChange> {
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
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
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
        let outcome = apply_invite(&mut tx, org_id, account_id, role, invited_by, at).await?;
        tx.commit().await?;
        Ok(outcome)
    }

    async fn list_invitations(&self, org_id: EntityId) -> Result<Vec<Invitation>> {
        let sql = format!("{INVITATION_SELECT} WHERE i.org_id = ? ORDER BY a.handle");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(org_id.to_string())
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(invitation_from_row).collect()
    }

    async fn invitations_of(&self, account_id: EntityId) -> Result<Vec<Invitation>> {
        let sql = format!("{INVITATION_SELECT} WHERE i.account_id = ? ORDER BY o.namespace");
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
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
        let role = apply_accept(&mut tx, org_id, account_id).await?;
        tx.commit().await?;
        Ok(role)
    }

    async fn delete_invitation(&self, org_id: EntityId, account_id: EntityId) -> Result<bool> {
        let done = sqlx::query(DELETE_INVITATION)
            .bind(org_id.to_string())
            .bind(account_id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use kipu_core::{EntityId, OrgRole};

    use crate::conformance::new_account;
    use crate::sqlite::SqliteStore;
    use crate::{MemberChange, MetadataStore, OrgProfile, OrgStore};

    const AT: &str = "2026-12-16T10:00:00Z";

    async fn account(store: &SqliteStore, handle: &str) -> EntityId {
        store
            .create_account(new_account(handle))
            .await
            .expect("create account")
            .id
    }

    /// Two owners demoting each other at the same moment: one wins, the other is refused as the
    /// last owner, and the organization keeps exactly one owner.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_owners_demoting_each_other_leave_one() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = SqliteStore::open(dir.path().join("orgs-race.db"))
            .await
            .expect("open");
        store.migrate().await.expect("migrate");
        let a = account(&store, "race-owner-a").await;
        let b = account(&store, "race-owner-b").await;
        let org = store
            .create_org("race-org", OrgProfile::named("Race"), a)
            .await
            .expect("create org");
        store
            .invite(org.id, b, OrgRole::Owner, a, AT)
            .await
            .expect("invite");
        store
            .accept_invitation(org.id, b)
            .await
            .expect("accept invitation");
        for _ in 0..5 {
            store
                .set_member_role(org.id, a, OrgRole::Owner)
                .await
                .expect("restore a");
            store
                .set_member_role(org.id, b, OrgRole::Owner)
                .await
                .expect("restore b");
            let (first, second) = tokio::join!(
                store.set_member_role(org.id, a, OrgRole::Member),
                store.set_member_role(org.id, b, OrgRole::Member)
            );
            let results = [first.expect("first"), second.expect("second")];
            assert_eq!(
                results
                    .iter()
                    .filter(|r| **r == MemberChange::LastOwner)
                    .count(),
                1,
                "{results:?}"
            );
            let owners = store
                .list_members(org.id)
                .await
                .expect("members")
                .iter()
                .filter(|m| m.role == OrgRole::Owner)
                .count();
            assert_eq!(owners, 1);
        }
    }

    /// An owner whose account is suspended cannot run the organization, so the active one stays.
    #[tokio::test]
    async fn a_suspended_owner_is_not_a_spare_owner() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = SqliteStore::open(dir.path().join("orgs-suspended.db"))
            .await
            .expect("open");
        store.migrate().await.expect("migrate");
        let active = account(&store, "active-owner").await;
        let suspended = account(&store, "suspended-owner").await;
        let org = store
            .create_org("half-org", OrgProfile::named("Half"), active)
            .await
            .expect("create org");
        store
            .invite(org.id, suspended, OrgRole::Owner, active, AT)
            .await
            .expect("invite");
        store
            .accept_invitation(org.id, suspended)
            .await
            .expect("accept invitation");
        sqlx::query("UPDATE accounts SET state = 'suspended' WHERE id = ?")
            .bind(suspended.to_string())
            .execute(&store.pool)
            .await
            .expect("suspend");
        let leaving = store.remove_member(org.id, active).await.expect("leave");
        assert_eq!(leaving, MemberChange::LastOwner);
        let removed = store
            .remove_member(org.id, suspended)
            .await
            .expect("remove");
        assert_eq!(removed, MemberChange::Changed);
    }
}
