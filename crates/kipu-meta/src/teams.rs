// SPDX-License-Identifier: Apache-2.0
//! Teams of an organization, and the roles that accounts and teams hold on repositories.

use std::collections::BTreeMap;

use async_trait::async_trait;
use kipu_core::{EntityId, OrgRole, RepoRole};

use crate::Result;

/// A team with its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Team {
    /// Identifier with the `team_` prefix.
    pub id: EntityId,
    /// Name, unique in the organization.
    pub name: String,
    /// How many members it has.
    pub members: u64,
}

/// Who holds a role on a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subject {
    /// One account.
    Account(EntityId),
    /// Every member of a team.
    Team(EntityId),
}

/// A role on a repository, with the name to show for its holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoGrant {
    /// Who holds it.
    pub subject: Subject,
    /// The account's handle or the team's name.
    pub name: String,
    /// The role.
    pub role: RepoRole,
}

/// Everything an account was given beyond its own namespace, read once per request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountGrants {
    /// Role by organization handle.
    pub orgs: BTreeMap<String, OrgRole>,
    /// Highest role by repository id text, from direct grants and through teams.
    pub repos: BTreeMap<String, RepoRole>,
}

/// Teams and repository grants.
#[async_trait]
pub trait TeamStore: Send + Sync {
    /// Create a team. `NameTaken` when the organization has one with that name.
    async fn create_team(&self, org_id: EntityId, name: &str) -> Result<Team>;
    /// Teams of an organization, ordered by name.
    async fn list_teams(&self, org_id: EntityId) -> Result<Vec<Team>>;
    /// A team by its name.
    async fn get_team(&self, org_id: EntityId, name: &str) -> Result<Option<Team>>;
    /// Delete a team with its members and grants. False when there is none.
    async fn delete_team(&self, team_id: EntityId) -> Result<bool>;
    /// Add a member of the organization to a team; adding twice is a no-op. False when the
    /// account is not a member of the team's organization.
    async fn add_team_member(&self, team_id: EntityId, account_id: EntityId) -> Result<bool>;
    /// Take an account out of a team. False when it was not in it.
    async fn remove_team_member(&self, team_id: EntityId, account_id: EntityId) -> Result<bool>;
    /// `(handle, display name)` of a team's members, ordered by handle.
    async fn list_team_members(&self, team_id: EntityId) -> Result<Vec<(String, String)>>;
    /// Give `subject` a role on a repository, replacing the one it had. False when the subject
    /// does not exist, or is a team of an organization that does not own the repository.
    async fn set_grant(&self, repo_id: EntityId, subject: Subject, role: RepoRole) -> Result<bool>;
    /// Take a subject's role away. False when it had none.
    async fn remove_grant(&self, repo_id: EntityId, subject: Subject) -> Result<bool>;
    /// Roles held on a repository: accounts by handle, then teams by name.
    async fn list_grants(&self, repo_id: EntityId) -> Result<Vec<RepoGrant>>;
    /// Every organization role and repository role of an account.
    async fn account_grants(&self, account_id: EntityId) -> Result<AccountGrants>;
}
