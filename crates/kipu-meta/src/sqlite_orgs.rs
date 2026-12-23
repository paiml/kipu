// SPDX-License-Identifier: Apache-2.0
//! SQLite statements for organizations, members and invitations.

use async_trait::async_trait;
use kipu_core::{EntityId, OrgRole, RepoRole};

use crate::orgs::*;
use crate::{Result, SqliteStore};

#[async_trait]
impl OrgStore for SqliteStore {
    async fn create_org(
        &self,
        _handle: &str,
        _profile: OrgProfile,
        _owner: EntityId,
    ) -> Result<Org> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn get_org(&self, _handle: &str) -> Result<Option<Org>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn list_orgs_of(&self, _account_id: EntityId) -> Result<Vec<(Org, OrgRole)>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn update_org(&self, _org_id: EntityId, _profile: OrgProfile) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn delete_org(&self, _org_id: EntityId) -> Result<OrgDeletion> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn list_members(&self, _org_id: EntityId) -> Result<Vec<Member>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn set_member_role(
        &self,
        _org_id: EntityId,
        _account_id: EntityId,
        _role: OrgRole,
    ) -> Result<MemberChange> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn remove_member(
        &self,
        _org_id: EntityId,
        _account_id: EntityId,
    ) -> Result<MemberChange> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn invite(
        &self,
        _org_id: EntityId,
        _account_id: EntityId,
        _role: OrgRole,
        _invited_by: EntityId,
        _at: &str,
    ) -> Result<InviteOutcome> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn list_invitations(&self, _org_id: EntityId) -> Result<Vec<Invitation>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn invitations_of(&self, _account_id: EntityId) -> Result<Vec<Invitation>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn accept_invitation(
        &self,
        _org_id: EntityId,
        _account_id: EntityId,
    ) -> Result<Option<OrgRole>> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
    async fn delete_invitation(&self, _org_id: EntityId, _account_id: EntityId) -> Result<bool> {
        Err(crate::MetaError::Invalid("not built".to_owned()))
    }
}
