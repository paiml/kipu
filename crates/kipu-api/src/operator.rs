// SPDX-License-Identifier: Apache-2.0
//! Operator actions that work on the database directly, without a browser: today, minting an API
//! token for an account (`kipu admin token`). Continuous integration and a first deployment use it
//! to get a token before anyone has signed in.

use kipu_core::timestamp;
use kipu_meta::{AccountState, MetaError, MetadataStore, NewToken};
use thiserror::Error;

use crate::csrf;
use crate::session::plus_seconds;
use crate::tokens::{secret_hash, SECRET_BYTES};

const SECONDS_PER_DAY: i64 = 86_400;
/// Most days an operator-issued token may live.
pub const MAX_TOKEN_DAYS: u32 = 365;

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
