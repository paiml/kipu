// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for teams and repository grants.

use async_trait::async_trait;
use kipu_core::{EntityId, OrgRole, RepoRole};

use crate::teams::*;
use crate::{Result, SqliteStore};

#[async_trait]
impl TeamStore for SqliteStore {
    async fn create_team(&self, _org_id: EntityId, _name: &str) -> Result<Team> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn list_teams(&self, _org_id: EntityId) -> Result<Vec<Team>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn get_team(&self, _org_id: EntityId, _name: &str) -> Result<Option<Team>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn delete_team(&self, _team_id: EntityId) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn add_team_member(&self, _team_id: EntityId, _account_id: EntityId) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn remove_team_member(&self, _team_id: EntityId, _account_id: EntityId) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn list_team_members(&self, _team_id: EntityId) -> Result<Vec<(String, String)>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn set_grant(
        &self,
        _repo_id: EntityId,
        _subject: Subject,
        _role: RepoRole,
    ) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn remove_grant(&self, _repo_id: EntityId, _subject: Subject) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn list_grants(&self, _repo_id: EntityId) -> Result<Vec<RepoGrant>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn account_grants(&self, _account_id: EntityId) -> Result<AccountGrants> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
}
