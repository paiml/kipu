// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for cutting accounts off and for the checks with a sign-in service. Called
//! from `run_conformance`, which leaves one active administrator behind for these checks to add to.

use kipu_core::{Digest, EntityId};

use crate::conformance::{check, ctx, new_account};
use crate::{
    AccountState, HeldGrant, MetadataStore, NewIdentity, NewSession, NewToken, PasswordReset,
    SuspendedBy, Suspension,
};

const ISSUER: &str = "https://access.example.org";
const AT: &str = "2026-12-20T10:00:00Z";
const LATER: &str = "2026-12-21T10:00:00Z";
const FAR: &str = "2099-01-01T00:00:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    an_administrator_cuts_an_account_off(store).await?;
    the_service_cuts_an_account_off(store).await?;
    a_newer_sign_in_overtakes_a_check(store).await?;
    access_lapses_without_a_confirmation(store).await?;
    a_password_reset_ends_sessions_and_keeps_tokens_unless_asked(store).await
}

/// The stored hash of a made-up session or token of an account.
fn secret(kind: &str, handle: &str) -> String {
    Digest::sha256_of(format!("{kind} of {handle}").as_bytes()).hex()
}

/// An account linked to the service with a session, a token and the grant `g-1`.
async fn linked<S: MetadataStore>(
    store: &S,
    handle: &str,
    password: &str,
) -> Result<EntityId, String> {
    let mut new = new_account(handle);
    password.clone_into(&mut new.password_hash);
    let identity = NewIdentity {
        issuer: ISSUER.to_owned(),
        subject: handle.to_owned(),
        label: handle.to_owned(),
    };
    let id = store
        .create_linked_account(new, identity, AT)
        .await
        .map_err(ctx("create a linked account"))?
        .id;
    give_access(store, id, handle).await?;
    store
        .keep_grant(ISSUER, handle, Some("g-1"))
        .await
        .map_err(ctx("keep a grant"))?;
    Ok(id)
}

async fn give_access<S: MetadataStore>(
    store: &S,
    id: EntityId,
    handle: &str,
) -> Result<(), String> {
    let session = NewSession {
        id_hash: secret("session", handle),
        account_id: id,
        ip: None,
        user_agent: None,
        expires_at: FAR.to_owned(),
    };
    store
        .create_session(session)
        .await
        .map_err(ctx("create a session"))?;
    let token = NewToken {
        owner_id: id.to_string(),
        name: "ci".to_owned(),
        token_hash: secret("token", handle),
        scopes: vec!["models:read".to_owned()],
        namespaces: Vec::new(),
        expires_at: FAR.to_owned(),
    };
    store
        .create_token(token)
        .await
        .map_err(ctx("create a token"))?;
    Ok(())
}

/// The state of an account and whether its session and its token still open it.
async fn access_of<S: MetadataStore>(
    store: &S,
    id: EntityId,
    handle: &str,
) -> Result<(AccountState, bool, bool), String> {
    let account = store
        .get_account(id)
        .await
        .map_err(ctx("get the account"))?;
    let session = store
        .get_live_session(&secret("session", handle), AT)
        .await
        .map_err(ctx("get the session"))?;
    let token = store
        .get_live_token(&secret("token", handle), AT)
        .await
        .map_err(ctx("get the token"))?;
    let state = account.ok_or("the account is gone")?.state;
    Ok((state, session.is_some(), token.is_some()))
}

async fn held<S: MetadataStore>(store: &S, subject: &str) -> Result<Option<HeldGrant>, String> {
    let all = store
        .held_grants(ISSUER)
        .await
        .map_err(ctx("list the grants"))?;
    Ok(all.into_iter().find(|grant| grant.subject == subject))
}

async fn an_administrator_cuts_an_account_off<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = linked(store, "cut-by-admin", "").await?;
    let cut = || store.suspend_account(id, AT);
    let lift = |only| store.restore_account(id, only, LATER);
    check(
        cut().await.map_err(ctx("suspend"))? == Suspension::Suspended,
        "an account is suspended",
    )?;
    check(
        access_of(store, id, "cut-by-admin").await? == (AccountState::Suspended, false, false),
        "a suspension deletes the sessions and the tokens",
    )?;
    check(
        held(store, "cut-by-admin").await?.is_none(),
        "a suspended account is not checked any more",
    )?;
    check(
        cut().await.map_err(ctx("suspend again"))? == Suspension::Unchanged
            && !lift(Some(SuspendedBy::Service))
                .await
                .map_err(ctx("restore for the service"))?,
        "a sign-in does not lift what an administrator did",
    )?;
    // A request that was under way can still write a token.
    give_access(store, id, "cut-by-admin").await?;
    check(
        lift(None).await.map_err(ctx("restore"))?
            && access_of(store, id, "cut-by-admin").await? == (AccountState::Active, false, false),
        "a restored account starts without sessions and tokens",
    )
}

async fn the_service_cuts_an_account_off<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = linked(store, "cut-by-service", "hash").await?;
    let grant = held(store, "cut-by-service").await?.ok_or("no grant")?;
    let ended = store
        .end_grant(ISSUER, &grant, AT)
        .await
        .map_err(ctx("end the grant"))?;
    check(
        ended == Suspension::Suspended
            && access_of(store, id, "cut-by-service").await?
                == (AccountState::Suspended, false, false),
        "a refused grant suspends the account and deletes its access",
    )?;
    let by_service = Some(SuspendedBy::Service);
    check(
        store
            .restore_account(id, by_service, LATER)
            .await
            .map_err(ctx("restore after a sign-in"))?,
        "a sign-in lifts what the service did",
    )?;
    store
        .keep_grant(ISSUER, "cut-by-service", Some("g-2"))
        .await
        .map_err(ctx("keep a new grant"))?;
    let grant = held(store, "cut-by-service").await?.ok_or("no grant")?;
    store
        .end_grant(ISSUER, &grant, AT)
        .await
        .map_err(ctx("end the second grant"))?;
    store
        .suspend_account(id, AT)
        .await
        .map_err(ctx("suspend on top"))?;
    check(
        !store
            .restore_account(id, by_service, LATER)
            .await
            .map_err(ctx("restore after both"))?,
        "an administrator's suspension replaces the one of the service",
    )
}

async fn a_password_reset_ends_sessions_and_keeps_tokens_unless_asked<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let handle = "reset-one";
    let id = linked(store, handle, "old-hash").await?;
    let first = store
        .reset_password(id, "new-hash", false, AT)
        .await
        .map_err(ctx("reset a password"))?;
    let kept = PasswordReset {
        sessions: 1,
        tokens: 0,
        tokens_left: 1,
    };
    let stored = store.get_account(id).await.map_err(ctx("get"))?;
    check(
        first == Some(kept)
            && stored.is_some_and(|account| account.password_hash == "new-hash")
            && access_of(store, id, handle).await? == (AccountState::Active, false, true),
        "a reset ends the sessions and keeps the tokens",
    )?;
    let second = store
        .reset_password(id, "new-hash", true, AT)
        .await
        .map_err(ctx("reset again"))?;
    let gone = PasswordReset {
        sessions: 0,
        tokens: 1,
        tokens_left: 0,
    };
    check(
        second == Some(gone)
            && access_of(store, id, handle).await? == (AccountState::Active, false, false),
        "a reset deletes the tokens when asked",
    )?;
    let nobody = EntityId::generate(kipu_core::IdKind::Account);
    let missing = store.reset_password(nobody, "hash", true, AT).await;
    check(
        missing.map_err(ctx("reset nobody"))?.is_none(),
        "an unknown account cannot be reset",
    )
}

async fn a_newer_sign_in_overtakes_a_check<S: MetadataStore>(store: &S) -> Result<(), String> {
    let id = linked(store, "overtaken", "").await?;
    let old = held(store, "overtaken").await?.ok_or("no grant")?;
    let renewed = store
        .renew_grant(ISSUER, &old, "g-2", LATER)
        .await
        .map_err(ctx("renew"))?;
    let again = store
        .renew_grant(ISSUER, &old, "g-3", LATER)
        .await
        .map_err(ctx("renew with an old grant"))?;
    let ended = store
        .end_grant(ISSUER, &old, LATER)
        .await
        .map_err(ctx("end an old grant"))?;
    check(
        renewed && !again && ended == Suspension::Unchanged,
        "a grant that was replaced changes nothing",
    )?;
    check(
        access_of(store, id, "overtaken").await? == (AccountState::Active, true, true),
        "a check that was overtaken leaves the access alone",
    )
}

async fn access_lapses_without_a_confirmation<S: MetadataStore>(store: &S) -> Result<(), String> {
    let lapsed = |id, issuer, since| store.access_lapsed(id, issuer, since);
    let person = linked(store, "lapsing", "").await?;
    let with_password = linked(store, "lapsing-two", "hash").await?;
    let plain = store
        .create_account(new_account("never-linked"))
        .await
        .map_err(ctx("create a plain account"))?
        .id;
    for (id, issuer, since, expected) in [
        (person, Some(ISSUER), AT, false),
        (person, Some(ISSUER), LATER, true),
        (person, None, LATER, true),
        (with_password, Some(ISSUER), LATER, true),
        (with_password, None, LATER, false),
        (plain, Some(ISSUER), LATER, false),
    ] {
        let found = lapsed(id, issuer, since).await.map_err(ctx("lapse"))?;
        check(found == expected, "access lapses for linked people only")?;
    }
    store
        .set_instance_admin(with_password, true)
        .await
        .map_err(ctx("make an administrator"))?;
    check(
        !lapsed(with_password, Some(ISSUER), LATER)
            .await
            .map_err(ctx("lapse of an administrator"))?,
        "an administrator with a password gets in while the service is away",
    )
}
