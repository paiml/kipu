// SPDX-License-Identifier: Apache-2.0
//! From a person of the external sign-in service to an account: the account that an identity
//! opens, the account made for a new identity, and the teams that follow the groups of the service.

use std::collections::BTreeSet;

use kipu_core::{timestamp, EntityId};
use kipu_meta::{
    Account, AccountState, MappedTeam, MetaError, NewAccount, NewIdentity, SuspendedBy, TeamSync,
    Unlinked,
};
use serde_json::json;

use crate::oidc_person::Person;
use crate::oidc_settings::{NewPeople, OidcConfig};
use crate::settings::audit;
use crate::state::AppState;
use crate::validate::{is_pseudonym_handle, validate_handle};

/// Most characters in a handle.
const HANDLE_MAX: usize = 39;
/// Highest number tried after a handle that is taken: `name-2` to `name-50`.
const LAST_SUFFIX: u32 = 50;
/// Handle for a person whose name gives no usable handle.
const FALLBACK_HANDLE: &str = "user";

/// What a sign-in of a person of the service opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Entry {
    /// The account that the person signs in to.
    Account(Account),
    /// No account is linked to the identity, and new people get none.
    NoAccount,
    /// The account exists but may not sign in.
    Closed,
}

/// Find the account of a person who signed in to the service, or make one when the configuration
/// allows it. An existing account is never found by its email or handle.
pub(crate) async fn enter(state: &AppState, person: &Person) -> Result<Entry, MetaError> {
    let Some(config) = state.config.oidc.as_ref() else {
        return Ok(Entry::NoAccount);
    };
    if let Some(identity) = state
        .meta
        .get_identity(&person.issuer, &person.subject)
        .await?
    {
        return open(state, person, identity.account_id).await;
    }
    if config.accounts == NewPeople::Existing {
        return Ok(Entry::NoAccount);
    }
    create(state, person).await
}

/// Let the identity of `person` open `account`. Linked only when that identity opens no account
/// yet, the account is active and it has no identity of the same service. Returns whether it was
/// linked.
pub(crate) async fn link(
    state: &AppState,
    account: &Account,
    person: &Person,
) -> Result<bool, MetaError> {
    let now = timestamp::now_rfc3339();
    let linked = state
        .meta
        .link_identity(account.id, identity(person), &now)
        .await?;
    if linked {
        let actor = account.id.to_string();
        let detail = json!({ "issuer": person.issuer }).to_string();
        audit(state, &actor, "identity.link", actor.clone(), detail).await?;
    }
    Ok(linked)
}

/// Stop the identity of `issuer` from opening `account`. An account without a password keeps
/// its only sign-in, and the store refuses that.
pub(crate) async fn unlink(
    state: &AppState,
    account: &Account,
    issuer: &str,
) -> Result<Unlinked, MetaError> {
    let outcome = state.meta.unlink_identity(account.id, issuer).await?;
    if outcome == Unlinked::Removed {
        let actor = account.id.to_string();
        let detail = json!({ "issuer": issuer }).to_string();
        audit(state, &actor, "identity.unlink", actor.clone(), detail).await?;
    }
    Ok(outcome)
}

/// The entry of an identity that already opens the account `account_id`.
async fn open(state: &AppState, person: &Person, account_id: EntityId) -> Result<Entry, MetaError> {
    let Some(account) = state.meta.get_account(account_id).await? else {
        return Ok(Entry::Closed);
    };
    match entry_for(readmit(state, account).await?) {
        Entry::Account(account) => admit(state, person, account).await,
        closed => Ok(closed),
    }
}

/// The account, active again when only the service had cut it off: the service vouches for the
/// person now. A suspension by an administrator stays.
async fn readmit(state: &AppState, account: Account) -> Result<Account, MetaError> {
    if account.state != AccountState::Suspended {
        return Ok(account);
    }
    let now = timestamp::now_rfc3339();
    let lifted = state
        .meta
        .restore_account(account.id, Some(SuspendedBy::Service), &now)
        .await?;
    if !lifted {
        return Ok(account);
    }
    let actor = account.id.to_string();
    let detail = json!({"by": "sign-in service"}).to_string();
    audit(state, &actor, "account.readmit", actor.clone(), detail).await?;
    Ok(Account {
        state: AccountState::Active,
        ..account
    })
}

/// The account when it may sign in, otherwise `Closed`.
pub(crate) fn entry_for(account: Account) -> Entry {
    if account.state == AccountState::Active {
        Entry::Account(account)
    } else {
        Entry::Closed
    }
}

/// Make an account for a new identity, trying the handles in turn. When another request linked
/// the identity meanwhile, its account is the answer.
async fn create(state: &AppState, person: &Person) -> Result<Entry, MetaError> {
    let handles = candidates(&base_handle(person));
    for handle in handles.iter().filter_map(|name| validate_handle(name).ok()) {
        match create_as(state, person, handle).await {
            Err(MetaError::NameTaken) => {}
            made => return made,
        }
        let meta = &state.meta;
        let linked = meta.get_identity(&person.issuer, &person.subject).await?;
        if let Some(linked) = linked {
            return open(state, person, linked.account_id).await;
        }
    }
    Err(MetaError::Invalid(
        "no free handle is left for this sign-in".to_owned(),
    ))
}

/// Make the account under one handle. `NameTaken` when the handle or the identity is in use.
async fn create_as(state: &AppState, person: &Person, handle: String) -> Result<Entry, MetaError> {
    let new = NewAccount {
        display_name: person.name.clone().unwrap_or_else(|| handle.clone()),
        email: person.email.clone().unwrap_or_default(),
        handle,
        password_hash: String::new(),
        instance_admin: false,
    };
    let at = timestamp::now_rfc3339();
    let account = state
        .meta
        .create_linked_account(new, identity(person), &at)
        .await?;
    record_creation(state, &account).await?;
    admit(state, person, account).await
}

/// Record that an account was made by a sign-in of the service. The record holds no personal data.
async fn record_creation(state: &AppState, account: &Account) -> Result<(), MetaError> {
    let actor = account.id.to_string();
    let detail = json!({ "source": "oidc" }).to_string();
    audit(state, &actor, "account.create", actor.clone(), detail).await
}

/// Record the sign-in of the identity and bring the teams up to date. A failed sync refuses the
/// sign-in, because the memberships would be stale.
async fn admit(state: &AppState, person: &Person, account: Account) -> Result<Entry, MetaError> {
    let now = timestamp::now_rfc3339();
    state
        .meta
        .touch_identity(&person.issuer, &person.subject, &label(person), &now)
        .await?;
    for team in follow_groups(state, person, account.id).await? {
        tracing::warn!(
            org = %team.org,
            team = %team.team,
            "a group of the sign-in service maps to a team that does not exist"
        );
    }
    Ok(Entry::Account(account))
}

/// Bring the teams of `account` up to date with the groups of `person`, when groups are configured.
/// The answer lists the wanted teams that do not exist.
pub(crate) async fn follow_groups(
    state: &AppState,
    person: &Person,
    account: EntityId,
) -> Result<Vec<MappedTeam>, MetaError> {
    match state.config.oidc.as_ref() {
        Some(config) if config.groups_claim.is_some() => {
            sync_groups(state, config, person, account).await
        }
        _ => Ok(Vec::new()),
    }
}

/// Make the teams of `account` follow the groups of `person`, and audit the change when there is one.
async fn sync_groups(
    state: &AppState,
    config: &OidcConfig,
    person: &Person,
    account: EntityId,
) -> Result<Vec<MappedTeam>, MetaError> {
    let wanted = wanted_teams(config, &person.groups);
    let sync = state.meta.sync_teams(account, &wanted).await?;
    if sync.changed() {
        let actor = account.to_string();
        let detail = teams_detail(&sync);
        audit(state, &actor, "teams.sync", actor.clone(), detail).await?;
    }
    Ok(sync.unknown)
}

/// The identity of `person` as the store records it.
fn identity(person: &Person) -> NewIdentity {
    NewIdentity {
        issuer: person.issuer.clone(),
        subject: person.subject.clone(),
        label: label(person),
    }
}

/// The name or address that the service gave for `person`, shown next to the identity.
fn label(person: &Person) -> String {
    person
        .preferred_username
        .clone()
        .or_else(|| person.email.clone())
        .or_else(|| person.name.clone())
        .unwrap_or_default()
}

/// The handle that a new account for `person` asks for, before any number is added. The first
/// usable part of the user name or of the email address is taken, and `user` when neither gives one.
pub(crate) fn base_handle(person: &Person) -> String {
    [
        person.preferred_username.as_deref(),
        person.email.as_deref(),
    ]
    .into_iter()
    .flatten()
    .map(|text| fold(text.split('@').next().unwrap_or_default()))
    .find(|folded| !folded.is_empty())
    .filter(|folded| !is_pseudonym_handle(folded))
    .map_or_else(
        || FALLBACK_HANDLE.to_owned(),
        |folded| cut(&folded, HANDLE_MAX),
    )
}

/// Lower-case ASCII letters and digits are kept, every other character becomes a hyphen, runs of
/// hyphens collapse, and hyphens at both ends are removed.
fn fold(text: &str) -> String {
    let mapped: String = text
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    mapped
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

/// The first `max` characters of `text` (ASCII), without a hyphen at the end.
fn cut(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .collect::<String>()
        .trim_end_matches('-')
        .to_owned()
}

/// The handles to try in order: `base`, then `base-2` to `base-50`, each within the length limit.
pub(crate) fn candidates(base: &str) -> Vec<String> {
    let mut handles = vec![cut(base, HANDLE_MAX)];
    for number in 2..=LAST_SUFFIX {
        let suffix = format!("-{number}");
        handles.push(format!("{}{suffix}", cut(base, HANDLE_MAX - suffix.len())));
    }
    handles
}

/// The teams that the groups of a person stand for, each team once.
fn wanted_teams(config: &OidcConfig, groups: &[String]) -> Vec<MappedTeam> {
    let wanted: BTreeSet<MappedTeam> = config
        .groups
        .iter()
        .filter(|(group, _)| groups.iter().any(|mine| mine == *group))
        .map(|(_, team)| team.clone())
        .collect();
    wanted.into_iter().collect()
}

/// The change of memberships as audit detail: team and organization names, never a person.
fn teams_detail(sync: &TeamSync) -> String {
    json!({
        "joined": team_names(&sync.joined),
        "left": team_names(&sync.left),
        "joined_orgs": sync.joined_orgs,
        "left_orgs": sync.left_orgs,
    })
    .to_string()
}

/// `organization/team` for each team.
fn team_names(teams: &[MappedTeam]) -> Vec<String> {
    teams
        .iter()
        .map(|team| format!("{}/{}", team.org, team.team))
        .collect()
}
