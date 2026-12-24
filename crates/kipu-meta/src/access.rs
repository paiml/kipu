// SPDX-License-Identifier: Apache-2.0
//! Cutting an account off, and the checks with a sign-in service that decide whether its people
//! still have access.

use async_trait::async_trait;
use kipu_core::EntityId;

use crate::Result;

/// Who suspended an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuspendedBy {
    /// An instance administrator. Only an administrator lifts it.
    Admin,
    /// The sign-in service, which no longer vouches for the person. A new sign-in with the
    /// service lifts it.
    Service,
}

impl SuspendedBy {
    /// Stable lowercase name used in storage.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Service => "service",
        }
    }
}

/// What a suspension did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspension {
    /// The account is suspended, and its sessions and tokens are gone.
    Suspended,
    /// Nothing was left to do, or a check was overtaken by a newer sign-in.
    Unchanged,
    /// The account is the last active administrator and stays active. An administrator's request
    /// changed nothing. A cut by the service still ended its sessions and tokens.
    LastAdmin,
    /// No such account, or it was erased.
    NotFound,
}

/// What setting a new password for an account ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordReset {
    /// Sessions that were deleted.
    pub sessions: u64,
    /// API tokens that were deleted.
    pub tokens: u64,
    /// API tokens that still open the account.
    pub tokens_left: u64,
}

/// A person whom the service has to vouch for again.
#[derive(Clone, PartialEq, Eq)]
pub struct HeldGrant {
    /// The person at the service.
    pub subject: String,
    /// The account that the person opens.
    pub account_id: EntityId,
    /// The sealed refresh token.
    pub grant: String,
}

/// The grant stays out of logs.
impl std::fmt::Debug for HeldGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldGrant")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

/// Storage side of cutting accounts off.
#[async_trait]
pub trait AccessStore: Send + Sync {
    /// Suspend an account for an administrator. In one transaction its sessions, its tokens and
    /// its refresh tokens are deleted and its open uploads end.
    async fn suspend_account(&self, id: EntityId, at: &str) -> Result<Suspension>;
    /// Set the password hash of an account and delete its sessions and, with `delete_tokens`, its
    /// API tokens, in one transaction. `None` when there is no such account or it was erased.
    /// Tokens that ended before `at` are not counted as left.
    async fn reset_password(
        &self,
        id: EntityId,
        hash: &str,
        delete_tokens: bool,
        at: &str,
    ) -> Result<Option<PasswordReset>>;
    /// Let a suspended account sign in again. With `only`, a suspension by somebody else stays.
    /// The deleted sessions and tokens do not come back. False when nothing was lifted.
    async fn restore_account(
        &self,
        id: EntityId,
        only: Option<SuspendedBy>,
        at: &str,
    ) -> Result<bool>;
    /// The people of `issuer` whose account is active and whose refresh token is known.
    async fn held_grants(&self, issuer: &str) -> Result<Vec<HeldGrant>>;
    /// Keep the sealed refresh token of a sign-in, or forget the one from before.
    async fn keep_grant(&self, issuer: &str, subject: &str, grant: Option<&str>) -> Result<()>;
    /// Record that the service vouched for a person at `at` when asked with the grant `held`, and
    /// the grant to use next. False, without a change, when a newer sign-in replaced `held`.
    async fn renew_grant(
        &self,
        issuer: &str,
        held: &HeldGrant,
        next: &str,
        at: &str,
    ) -> Result<bool>;
    /// Cut the account off because the service refused the grant `held`. Nothing happens when a
    /// newer sign-in replaced it.
    async fn end_grant(&self, issuer: &str, held: &HeldGrant, at: &str) -> Result<Suspension>;
    /// Whether nobody has vouched for the person behind an account since `since`. It concerns
    /// accounts without a password, and accounts linked to `issuer` except administrators with a
    /// password, who must get in while the service is away.
    async fn access_lapsed(&self, id: EntityId, issuer: Option<&str>, since: &str) -> Result<bool>;
}
