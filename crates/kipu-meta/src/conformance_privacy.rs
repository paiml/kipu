// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for the personal data tools. Called from `run_conformance`.

use kipu_core::signing::SecretKey;
use kipu_core::{EntityId, OrgRole, RepoRole};

use crate::conformance::{
    check, ctx, new_account, new_repo, request, stage, CREATED_AT, FAR_FUTURE, MAIN,
};
use crate::{
    AccountState, AuditEvent, EraseBlocker, EraseOutcome, KeyOwner, MetadataStore, NewSession,
    NewToken, OrgProfile, RepoState, Subject,
};

const AT: &str = "2026-12-20T08:00:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let account = populated_account(store).await?;
    everything_is_exported(store, account).await?;
    blockers_stop_an_erasure(store, account).await?;
    erasure_leaves_only_a_pseudonym(store, account).await?;
    audit_retention_deletes_only_older_events(store).await
}

/// An account that has something in every place that holds personal data.
async fn populated_account<S: MetadataStore>(store: &S) -> Result<EntityId, String> {
    let id = store
        .create_account(new_account("leaver"))
        .await
        .map_err(ctx("create the leaver"))?
        .id;
    store
        .create_session(NewSession {
            id_hash: "leaver-session".to_owned(),
            account_id: id,
            ip: Some("203.0.113.9".to_owned()),
            user_agent: None,
            expires_at: FAR_FUTURE.to_owned(),
        })
        .await
        .map_err(ctx("create a session"))?;
    store
        .create_token(NewToken {
            owner_id: id.to_string(),
            name: "leaver-token".to_owned(),
            token_hash: "ab".repeat(32),
            scopes: vec!["models:read".to_owned()],
            namespaces: Vec::new(),
            expires_at: FAR_FUTURE.to_owned(),
        })
        .await
        .map_err(ctx("create a token"))?;
    let key = SecretKey::from_seed(&[9; 32]).public();
    store
        .add_signing_key(KeyOwner::Account(id), "leaver laptop", key, CREATED_AT)
        .await
        .map_err(ctx("add a key"))?;
    store
        .create_org("leaver-org", OrgProfile::named("Leaver org"), id)
        .await
        .map_err(ctx("create an organization"))?;
    models_of(store, id).await?;
    store
        .append_audit(event(&id.to_string(), "leaver.acted", CREATED_AT))
        .await
        .map_err(ctx("append an audit event"))?;
    Ok(id)
}

/// A model of the leaver's own, and a revision and a role in a model of someone else.
async fn models_of<S: MetadataStore>(store: &S, id: EntityId) -> Result<(), String> {
    store
        .create_account(new_account("stayer"))
        .await
        .map_err(ctx("create the stayer"))?;
    store
        .create_repo(new_repo("leaver", "own"))
        .await
        .map_err(ctx("create the own model"))?;
    let shared = store
        .create_repo(new_repo("stayer", "shared"))
        .await
        .map_err(ctx("create the shared model"))?
        .id;
    store
        .set_grant(shared, Subject::Account(id), RepoRole::Write)
        .await
        .map_err(ctx("grant write"))?;
    let entry = stage(store, "w.bin", b"leaver bytes").await?;
    store
        .commit_revision(request(shared, MAIN, None, "by leaver", id, vec![entry]))
        .await
        .map_err(ctx("commit as the leaver"))?;
    Ok(())
}

fn event(actor: &str, action: &str, at: &str) -> AuditEvent {
    AuditEvent {
        at: at.to_owned(),
        actor: actor.to_owned(),
        action: action.to_owned(),
        target: String::new(),
        detail: "{}".to_owned(),
        ip: None,
    }
}

async fn everything_is_exported<S: MetadataStore>(store: &S, id: EntityId) -> Result<(), String> {
    let data = store
        .personal_data(id)
        .await
        .map_err(ctx("export"))?
        .ok_or("the account has personal data")?;
    check(
        data.sessions.len() == 1 && data.tokens.len() == 1 && data.keys.len() == 1,
        "sessions, tokens and keys are exported",
    )?;
    check(
        data.organizations == [("leaver-org".to_owned(), OrgRole::Owner)]
            && data.grants == [("stayer/shared".to_owned(), RepoRole::Write)],
        "memberships and roles are exported",
    )?;
    check(
        data.repos.len() == 1 && data.revisions.len() == 1 && data.audit.len() == 1,
        "models, revisions and audit events are exported",
    )
}

async fn blockers_stop_an_erasure<S: MetadataStore>(store: &S, id: EntityId) -> Result<(), String> {
    let expected = vec![
        EraseBlocker::OwnsModels(vec!["leaver/own".to_owned()]),
        EraseBlocker::LastOwner(vec!["leaver-org".to_owned()]),
    ];
    let listed = store.erase_blockers(id).await.map_err(ctx("blockers"))?;
    check(listed == expected, "the blockers are named")?;
    let outcome = store
        .erase_account(id, AT)
        .await
        .map_err(ctx("blocked erasure"))?;
    check(
        outcome == EraseOutcome::Blocked(expected),
        "a blocked erasure is refused",
    )?;
    let kept = store.get_account(id).await.map_err(ctx("get account"))?;
    check(
        kept.is_some_and(|account| account.handle == "leaver"),
        "a refused erasure changes nothing",
    )
}

/// Settle what blocks the erasure: the model is deleted but could still be restored, and the
/// organization is gone.
async fn settle<S: MetadataStore>(store: &S) -> Result<(), String> {
    let own = store
        .get_repo("leaver", "own")
        .await
        .map_err(ctx("get the own model"))?
        .ok_or("the own model exists")?;
    store
        .transition_repo(own.id, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .map_err(ctx("delete the own model"))?;
    let org = store
        .get_org("leaver-org")
        .await
        .map_err(ctx("get the organization"))?
        .ok_or("the organization exists")?;
    store
        .delete_org(org.id)
        .await
        .map_err(ctx("delete the organization"))?;
    Ok(())
}

async fn erasure_leaves_only_a_pseudonym<S: MetadataStore>(
    store: &S,
    id: EntityId,
) -> Result<(), String> {
    settle(store).await?;
    store
        .create_account(new_account("deleted-user-1"))
        .await
        .map_err(ctx("take the first pseudonym"))?;
    let outcome = store.erase_account(id, AT).await.map_err(ctx("erase"))?;
    check(
        outcome == EraseOutcome::Erased("deleted-user-2".to_owned()),
        "a pseudonym that is in use is skipped",
    )?;
    let data = store
        .personal_data(id)
        .await
        .map_err(ctx("export after erasure"))?
        .ok_or("the account row stays")?;
    let account = &data.account;
    check(
        account.state == AccountState::Erased
            && account.display_name == "deleted-user-2"
            && account.email.is_empty()
            && account.password_hash.is_empty(),
        "the account keeps no name, address or password",
    )?;
    check(
        data.sessions.is_empty() && data.tokens.is_empty() && data.grants.is_empty(),
        "sessions, tokens and roles are gone",
    )?;
    check(
        data.keys.len() == 1 && data.keys[0].name.is_empty() && data.keys[0].revoked_at.is_some(),
        "keys are revoked and lose their name",
    )?;
    check(
        data.revisions.len() == 1 && data.repos.is_empty(),
        "revisions stay and deleted models are gone",
    )?;
    let again = store
        .erase_account(id, AT)
        .await
        .map_err(ctx("erase again"))?;
    check(again == EraseOutcome::NotFound, "an account is erased once")?;
    store
        .create_account(new_account("leaver"))
        .await
        .map_err(ctx("the handle is free again"))?;
    Ok(())
}

async fn audit_retention_deletes_only_older_events<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    for (action, at) in [
        ("old", "2020-01-01T00:00:00Z"),
        ("edge", "2020-02-01T00:00:00Z"),
    ] {
        store
            .append_audit(event("system", action, at))
            .await
            .map_err(ctx("append an old event"))?;
    }
    let prune = || store.delete_audit_before("2020-02-01T00:00:00Z");
    check(
        prune().await.map_err(ctx("prune"))? == 1,
        "events from before the cutoff are deleted",
    )?;
    check(
        prune().await.map_err(ctx("prune again"))? == 0,
        "nothing else is deleted",
    )?;
    let cutoff = store
        .get_setting("audit_delete_before")
        .await
        .map_err(ctx("read the cutoff"))?;
    check(cutoff.is_none(), "the cutoff does not stay behind")
}
