// SPDX-License-Identifier: Apache-2.0
//! Personal data: everything stored about one account, erasing it, and ending the retention of
//! audit events.

use async_trait::async_trait;
use kipu_core::{EntityId, OrgRole, RepoRole};

use crate::{Account, AuditEvent, Identity, Result, SigningKey, Token};

/// Start of the handle that an erased account gets; a number follows.
pub const PSEUDONYM_PREFIX: &str = "deleted-user-";

/// A web session, without the hash that identifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Client address, when it was recorded.
    pub ip: Option<String>,
    /// Client `User-Agent`, when it was recorded.
    pub user_agent: Option<String>,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
    /// RFC 3339 UTC timestamp.
    pub expires_at: String,
}

/// A repository in the account's own namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedRepo {
    /// `namespace/name`.
    pub name: String,
    /// `active`, `soft_deleted` or `taken_down`.
    pub state: String,
}

/// A revision that the account made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoredRevision {
    /// `namespace/name` of the repository.
    pub repo: String,
    /// Revision id.
    pub revision: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// Everything the instance stores about one account, without secrets and their hashes.
#[derive(Clone, PartialEq, Eq)]
pub struct PersonalData {
    /// The account record.
    pub account: Account,
    /// Web sessions, newest first.
    pub sessions: Vec<SessionInfo>,
    /// API tokens, newest first.
    pub tokens: Vec<Token>,
    /// Signing keys, newest first.
    pub keys: Vec<SigningKey>,
    /// Identities of sign-in services that open the account.
    pub identities: Vec<Identity>,
    /// Organizations by handle, with the role held there.
    pub organizations: Vec<(String, OrgRole)>,
    /// `(organization handle, team name)`.
    pub teams: Vec<(String, String)>,
    /// Open invitations: organization handle and the offered role.
    pub invitations: Vec<(String, OrgRole)>,
    /// Roles given to the account itself, by `namespace/name`.
    pub grants: Vec<(String, RepoRole)>,
    /// Repositories in the account's namespace.
    pub repos: Vec<OwnedRepo>,
    /// Revisions the account made, oldest first.
    pub revisions: Vec<AuthoredRevision>,
    /// Audit events that the account caused or that are about it, oldest first.
    pub audit: Vec<AuditEvent>,
}

impl std::fmt::Debug for PersonalData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersonalData")
            .field("account", &self.account.id)
            .finish_non_exhaustive()
    }
}

/// Something that has to be settled before an account can be erased.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EraseBlocker {
    /// The account's namespace holds these models, by `namespace/name`.
    OwnsModels(Vec<String>),
    /// The account is the last owner of these organizations, by handle.
    LastOwner(Vec<String>),
    /// The account is the last instance administrator.
    LastAdmin,
}

/// What [`PrivacyStore::erase_account`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EraseOutcome {
    /// The personal data is gone, and the account now has this handle.
    Erased(String),
    /// Nothing changed.
    Blocked(Vec<EraseBlocker>),
    /// No such account, or it was erased before.
    NotFound,
}

/// Storage side of the personal data tools.
#[async_trait]
pub trait PrivacyStore: Send + Sync {
    /// Everything stored about an account; `None` when there is no such account.
    async fn personal_data(&self, id: EntityId) -> Result<Option<PersonalData>>;
    /// What stands in the way of erasing the account; empty when nothing does.
    async fn erase_blockers(&self, id: EntityId) -> Result<Vec<EraseBlocker>>;
    /// Erase an account in one transaction. The handle and the display name become a pseudonym;
    /// the email, the password, linked identities, sessions, tokens, memberships, invitations and roles are deleted;
    /// signing keys lose their name and are revoked at `at`; and models that were already deleted
    /// but could still be restored are removed for good. The account id stays, because revisions
    /// name their author by it.
    async fn erase_account(&self, id: EntityId, at: &str) -> Result<EraseOutcome>;
    /// Delete the audit events from before `cutoff` and return how many there were.
    async fn delete_audit_before(&self, cutoff: &str) -> Result<u64>;
}
