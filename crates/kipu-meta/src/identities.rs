// SPDX-License-Identifier: Apache-2.0
//! Identities of an external sign-in service: which account each one opens, and the memberships
//! that follow the groups of that service.

use async_trait::async_trait;
use kipu_core::EntityId;

use crate::{Account, NewAccount, Result};

/// An identity of a sign-in service, and the account that it opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The service, as the address it calls itself by.
    pub issuer: String,
    /// The person at that service. Never reused for somebody else there.
    pub subject: String,
    /// The account that the identity opens.
    pub account_id: EntityId,
    /// The name or address the service gave for the person. Only shown, never compared.
    pub label: String,
    /// RFC 3339 UTC timestamp.
    pub linked_at: String,
    /// When the identity last signed in.
    pub last_used_at: Option<String>,
}

/// An identity that is about to be linked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewIdentity {
    /// The service, as the address it calls itself by.
    pub issuer: String,
    /// The person at that service.
    pub subject: String,
    /// The name or address the service gave for the person.
    pub label: String,
}

/// What [`IdentityStore::unlink_identity`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlinked {
    /// The identity no longer opens the account.
    Removed,
    /// The account has no identity of that issuer.
    NotLinked,
    /// Refused: the account has no password, so nothing else opens it.
    OnlySignIn,
}

/// A team that a group of the sign-in service stands for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MappedTeam {
    /// Handle of the organization.
    pub org: String,
    /// Name of the team.
    pub team: String,
}

/// What [`IdentityStore::sync_teams`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeamSync {
    /// Teams the account joined.
    pub joined: Vec<MappedTeam>,
    /// Teams the account left.
    pub left: Vec<MappedTeam>,
    /// Organizations the account became a member of.
    pub joined_orgs: Vec<String>,
    /// Organizations the account is no longer a member of.
    pub left_orgs: Vec<String>,
    /// Wanted teams that do not exist here.
    pub unknown: Vec<MappedTeam>,
}

impl TeamSync {
    /// Whether any membership changed.
    #[must_use]
    pub fn changed(&self) -> bool {
        !(self.joined.is_empty()
            && self.left.is_empty()
            && self.joined_orgs.is_empty()
            && self.left_orgs.is_empty())
    }
}

/// Storage side of external sign-in.
#[async_trait]
pub trait IdentityStore: Send + Sync {
    /// The identity that a person at a service has here.
    async fn get_identity(&self, issuer: &str, subject: &str) -> Result<Option<Identity>>;
    /// The identities that open an account, ordered by issuer.
    async fn list_identities(&self, account_id: EntityId) -> Result<Vec<Identity>>;
    /// Let an identity open an account that is active. False when the identity already opens an
    /// account, when the account already has an identity of that issuer, or when it is not active.
    async fn link_identity(
        &self,
        account_id: EntityId,
        identity: NewIdentity,
        at: &str,
    ) -> Result<bool>;
    /// Create an account together with the identity that opens it. `NameTaken` when the handle is
    /// in use or the identity already opens an account.
    async fn create_linked_account(
        &self,
        account: NewAccount,
        identity: NewIdentity,
        at: &str,
    ) -> Result<Account>;
    /// Stop an identity from opening an account.
    async fn unlink_identity(&self, account_id: EntityId, issuer: &str) -> Result<Unlinked>;
    /// Record that an identity signed in at `at`, and the label it has now.
    async fn touch_identity(
        &self,
        issuer: &str,
        subject: &str,
        label: &str,
        at: &str,
    ) -> Result<()>;
    /// Make the memberships that follow the sign-in service equal to `wanted`, in one transaction.
    /// The account joins the wanted teams that it is not in, and their organizations as a member.
    /// Of the memberships made by earlier calls it leaves those that are no longer wanted: a team
    /// alone, or the organization with everything it brought. A membership that somebody made or
    /// changed here stays as it is.
    async fn sync_teams(&self, account_id: EntityId, wanted: &[MappedTeam]) -> Result<TeamSync>;
}
