// SPDX-License-Identifier: Apache-2.0
//! Operator actions that work on the database directly, without a browser: minting an API token
//! for an account (`kipu admin token`) and setting a new password (`kipu admin reset-password`).
//! Continuous integration and a first deployment use the token to get access before anyone has
//! signed in; the reset is the way back in when a password is lost.

use kipu_core::timestamp;
use kipu_meta::{AccountState, AuditEvent, MetaError, MetadataStore, NewToken};
use serde_json::json;
use thiserror::Error;

use crate::csrf;
use crate::password::hash_password;
use crate::session::plus_seconds;
use crate::tokens::{secret_hash, SECRET_BYTES};
use crate::validate::validate_password_policy;

const SECONDS_PER_DAY: i64 = 86_400;
/// Most days an operator-issued token may live.
pub const MAX_TOKEN_DAYS: u32 = 365;
/// Audit action recorded when an operator resets a password.
pub const PASSWORD_RESET_ACTION: &str = "account.reset_password";
/// Actor recorded on the audit event of an operator action.
pub const OPERATOR_ACTOR: &str = "operator";

/// Why a token could not be issued.
#[derive(Debug, Error)]
pub enum IssueError {
    /// No active account has that handle.
    #[error("no active account with handle {0}")]
    NoSuchAccount(String),
    /// A token with that name exists already.
    #[error("the account already has a token with that name")]
    NameTaken,
    /// The lifetime is zero or longer than allowed.
    #[error("days must be 1 to {MAX_TOKEN_DAYS}")]
    BadDays,
    /// The store failed.
    #[error("store error: {0}")]
    Store(String),
}

impl From<MetaError> for IssueError {
    fn from(err: MetaError) -> Self {
        match err {
            MetaError::NameTaken => Self::NameTaken,
            other => Self::Store(other.to_string()),
        }
    }
}

/// Create a token named `name` for the account `handle`, with `scopes`, valid for `days` days, and
/// return its secret. The secret is shown here once and only its hash is stored.
pub async fn issue_token(
    meta: &dyn MetadataStore,
    handle: &str,
    name: &str,
    scopes: &[String],
    days: u32,
) -> Result<String, IssueError> {
    if days == 0 || days > MAX_TOKEN_DAYS {
        return Err(IssueError::BadDays);
    }
    let account = meta
        .get_account_by_handle(handle)
        .await?
        .filter(|account| account.state == AccountState::Active)
        .ok_or_else(|| IssueError::NoSuchAccount(handle.to_owned()))?;
    let expires_at = plus_seconds(&timestamp::now_rfc3339(), i64::from(days) * SECONDS_PER_DAY)
        .ok_or_else(|| IssueError::Store("the expiry could not be computed".to_owned()))?;
    let secret = format!(
        "{}{}",
        crate::auth::TOKEN_PREFIX,
        csrf::random_token(SECRET_BYTES)
    );
    meta.create_token(NewToken {
        owner_id: account.id.to_string(),
        name: name.to_owned(),
        token_hash: secret_hash(&secret),
        scopes: scopes.to_vec(),
        namespaces: Vec::new(),
        expires_at,
    })
    .await?;
    Ok(secret)
}

/// Why a password could not be reset. Nothing is changed when any of these is returned.
#[derive(Debug, Error)]
pub enum ResetError {
    /// No account has that handle.
    #[error("no account with handle {0}")]
    NoSuchAccount(String),
    /// The personal data of the account was erased, so its password cannot be set.
    #[error("the account was erased and its password cannot be reset")]
    Erased,
    /// The new password breaks the length rules of the settings page.
    #[error("the new password is refused: {0}")]
    Policy(String),
    /// The password could not be hashed.
    #[error("the password could not be hashed")]
    Hash,
    /// The database failed. The details are in the log.
    #[error("the database could not be updated")]
    Store,
}

impl From<MetaError> for ResetError {
    fn from(err: MetaError) -> Self {
        tracing::error!(error = %err, "password reset: store call failed");
        Self::Store
    }
}

/// What a password reset changed, for the operator's report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetSummary {
    /// Sessions of the account that ended.
    pub sessions_ended: u64,
    /// API tokens of the account that still exist.
    pub tokens_kept: u64,
    /// API tokens of the account that were deleted.
    pub tokens_revoked: u64,
    /// Whether the account is suspended. A reset does not lift a suspension.
    pub suspended: bool,
}

/// Set a new password for the account `handle`, end every session of the account and, with
/// `revoke_tokens`, delete its API tokens. Otherwise the tokens are kept and counted in the
/// summary. Writes the audit event `account.reset_password`.
///
/// The password, the sessions and the tokens change in one transaction. The command can be repeated
/// with the same password.
pub async fn reset_password(
    meta: &dyn MetadataStore,
    handle: &str,
    password: &str,
    revoke_tokens: bool,
) -> Result<ResetSummary, ResetError> {
    let account = meta
        .get_account_by_handle(handle)
        .await?
        .ok_or_else(|| ResetError::NoSuchAccount(handle.to_owned()))?;
    if account.state == AccountState::Erased {
        return Err(ResetError::Erased);
    }
    validate_password_policy(password).map_err(|err| ResetError::Policy(err.message.to_owned()))?;
    let hash = hash_off_thread(password.to_owned()).await?;
    let done = meta
        .reset_password(account.id, &hash, revoke_tokens, &timestamp::now_rfc3339())
        .await?
        .ok_or(ResetError::Erased)?;
    let summary = ResetSummary {
        sessions_ended: done.sessions,
        tokens_kept: done.tokens_left,
        tokens_revoked: done.tokens,
        suspended: account.state == AccountState::Suspended,
    };
    meta.append_audit(reset_audit(&account.id.to_string(), &summary))
        .await?;
    Ok(summary)
}

/// Hash on a blocking thread, because Argon2 is deliberately slow.
async fn hash_off_thread(password: String) -> Result<String, ResetError> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| ResetError::Hash)?
        .map_err(|_| ResetError::Hash)
}

/// The audit record of a reset. It holds counts only, never the password.
fn reset_audit(account_id: &str, summary: &ResetSummary) -> AuditEvent {
    let detail = json!({
        "sessions_ended": summary.sessions_ended,
        "tokens_kept": summary.tokens_kept,
        "tokens_revoked": summary.tokens_revoked,
        "suspended": summary.suspended,
    });
    AuditEvent {
        at: timestamp::now_rfc3339(),
        actor: OPERATOR_ACTOR.to_owned(),
        action: PASSWORD_RESET_ACTION.to_owned(),
        target: format!("account:{account_id}"),
        detail: detail.to_string(),
        ip: None,
    }
}
