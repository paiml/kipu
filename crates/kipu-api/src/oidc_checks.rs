// SPDX-License-Identifier: Apache-2.0
//! Asking the sign-in service, again and again, whether the people it let in still have access.
//!
//! A service does not say when somebody is removed. It refuses that person's refresh token, so
//! the server tries every refresh token at a fixed interval. A refusal cuts the account off: it is
//! suspended, and its sessions and API tokens are deleted. A service that cannot be asked cuts
//! nobody off at once, but an account that nobody has vouched for in a day is refused until its
//! person signs in with the service again.

use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use kipu_core::timestamp;
use kipu_meta::{Account, HeldGrant, MetaError, Suspension};
use serde_json::json;

use crate::oidc_accounts;
use crate::oidc_pages::ExternalSignIn;
use crate::oidc_person::Person;
use crate::oidc_provider::{ProviderFault, Renewed};
use crate::session::plus_seconds;
use crate::settings::audit;
use crate::state::AppState;

/// Who the audit log names for a cut that no person made.
const SYSTEM: &str = "system";
/// How long access lasts without a confirmation of the service, in seconds.
const LAPSE_SECONDS: i64 = 24 * 60 * 60;
/// How many people are asked about at the same time.
const AT_ONCE: usize = 8;

/// Whether the person behind `account` has not been vouched for in a day. Always false for an
/// account that is not linked to a service.
pub(crate) async fn has_lapsed(state: &AppState, account: &Account) -> Result<bool, MetaError> {
    let now = timestamp::now_rfc3339();
    let Some(since) = plus_seconds(&now, -LAPSE_SECONDS) else {
        return Ok(true);
    };
    let issuer = state.config.oidc.as_ref().map(|oidc| oidc.issuer.as_str());
    state.meta.access_lapsed(account.id, issuer, &since).await
}

/// Keep the refresh token of a sign-in, sealed, for the checks to come. A sign-in without one
/// drops the token from before, and the access then lasts a day.
pub(crate) async fn keep(
    state: &AppState,
    external: &ExternalSignIn,
    person: &Person,
    grant: Option<&str>,
) -> Result<(), MetaError> {
    let sealed = grant.and_then(|grant| external.grants.seal(&person.subject, grant));
    if sealed.is_none() {
        tracing::warn!("the sign-in service gave no refresh token, so access lasts one day");
    }
    state
        .meta
        .keep_grant(&person.issuer, &person.subject, sealed.as_deref())
        .await
}

/// Check everybody at the configured interval, for as long as the server runs.
pub(crate) async fn run(state: AppState) {
    let (Some(external), Some(config)) = (state.external.clone(), state.config.oidc.clone()) else {
        return;
    };
    let pause = Duration::from_secs(u64::from(config.check_minutes) * 60);
    loop {
        check_all(&state, &external).await;
        tokio::time::sleep(pause).await;
    }
}

/// Ask the service about every person whose refresh token is known.
pub(crate) async fn check_all(state: &AppState, external: &Arc<ExternalSignIn>) {
    let held = match state.meta.held_grants(external.issuer()).await {
        Ok(held) => held,
        Err(err) => {
            tracing::error!(error = %err, "could not list the people to check with the sign-in service");
            return;
        }
    };
    futures::stream::iter(held)
        .for_each_concurrent(AT_ONCE, |held| async move {
            if let Err(err) = check(state, external, &held).await {
                tracing::error!(error = %err, account = %held.account_id, "an access check failed");
            }
        })
        .await;
}

/// Ask the service about one person and act on the answer.
async fn check(
    state: &AppState,
    external: &ExternalSignIn,
    held: &HeldGrant,
) -> Result<(), MetaError> {
    let Some(grant) = external.grants.open(&held.subject, &held.grant) else {
        tracing::warn!(account = %held.account_id, "a refresh token cannot be opened; the person has to sign in again");
        return Ok(());
    };
    match external.provider.renew(&grant, &held.subject).await {
        Ok(renewed) => confirm(state, external, held, &grant, renewed).await,
        Err(ProviderFault::GrantEnded) => cut_off(state, external, held).await,
        // The fault is logged where it happened. Without a later confirmation the access lapses.
        Err(_) => Ok(()),
    }
}

/// Record that the service vouched for the person, and follow the groups when it named them.
async fn confirm(
    state: &AppState,
    external: &ExternalSignIn,
    held: &HeldGrant,
    grant: &str,
    renewed: Renewed,
) -> Result<(), MetaError> {
    let next = renewed.grant.as_deref().unwrap_or(grant);
    let Some(sealed) = external.grants.seal(&held.subject, next) else {
        return Ok(());
    };
    let now = timestamp::now_rfc3339();
    let current = state
        .meta
        .renew_grant(external.issuer(), held, &sealed, &now)
        .await?;
    match renewed.person {
        Some(person) if current => {
            oidc_accounts::follow_groups(state, &person, held.account_id).await?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Cut the account off, because the service refused the person.
async fn cut_off(
    state: &AppState,
    external: &ExternalSignIn,
    held: &HeldGrant,
) -> Result<(), MetaError> {
    let now = timestamp::now_rfc3339();
    let outcome = state.meta.end_grant(external.issuer(), held, &now).await?;
    let account_active = match outcome {
        Suspension::Suspended => false,
        Suspension::LastAdmin => {
            tracing::error!(account = %held.account_id, "the sign-in service refused the last administrator; the sessions and tokens are deleted, but the account stays active");
            true
        }
        Suspension::Unchanged | Suspension::NotFound => return Ok(()),
    };
    let detail = json!({"by": "sign-in service", "account_active": account_active}).to_string();
    let target = format!("account:{}", held.account_id);
    audit(state, SYSTEM, "account.cut_off", target, detail).await
}
