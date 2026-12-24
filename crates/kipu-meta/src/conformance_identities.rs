// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for external identities and the memberships that follow them. Called from
//! `run_conformance`.

use kipu_core::{EntityId, OrgRole};

use crate::conformance::{check, ctx, new_account};
use crate::{MappedTeam, MetaError, MetadataStore, NewIdentity, OrgProfile, TeamSync, Unlinked};

const ISSUER: &str = "https://id.example.org";
const AT: &str = "2026-12-20T10:00:00Z";
const LATER: &str = "2026-12-21T10:00:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let person = store
        .create_account(new_account("linked"))
        .await
        .map_err(ctx("create the linked account"))?
        .id;
    one_identity_opens_one_account(store, person).await?;
    new_accounts_come_with_their_identity(store).await?;
    teams_follow_the_groups(store, person).await?;
    changes_made_here_stay(store, person).await
}

fn identity(subject: &str) -> NewIdentity {
    NewIdentity {
        issuer: ISSUER.to_owned(),
        subject: subject.to_owned(),
        label: format!("{subject}@example.org"),
    }
}

fn team(org: &str, team: &str) -> MappedTeam {
    MappedTeam {
        org: org.to_owned(),
        team: team.to_owned(),
    }
}

async fn one_identity_opens_one_account<S: MetadataStore>(
    store: &S,
    person: EntityId,
) -> Result<(), String> {
    let link = |id, subject| store.link_identity(id, identity(subject), AT);
    let other = store
        .create_account(new_account("linked-two"))
        .await
        .map_err(ctx("create the other account"))?
        .id;
    check(
        link(person, "s-1").await.map_err(ctx("link"))?,
        "an identity is linked",
    )?;
    check(
        !link(other, "s-1").await.map_err(ctx("link to another"))?,
        "an identity opens one account",
    )?;
    check(
        !link(person, "s-2").await.map_err(ctx("link a second"))?,
        "an account has one identity of an issuer",
    )?;
    store
        .touch_identity(ISSUER, "s-1", "new label", LATER)
        .await
        .map_err(ctx("touch"))?;
    let found = store
        .get_identity(ISSUER, "s-1")
        .await
        .map_err(ctx("get the identity"))?;
    let listed = store
        .list_identities(person)
        .await
        .map_err(ctx("list identities"))?;
    check(
        found.as_ref().is_some_and(|identity| {
            identity.account_id == person
                && identity.label == "new label"
                && identity.linked_at == AT
                && identity.last_used_at.as_deref() == Some(LATER)
        }) && listed.first() == found.as_ref(),
        "an identity reads back as written",
    )?;
    let unlink = || store.unlink_identity(person, ISSUER);
    check(
        unlink().await.map_err(ctx("unlink"))? == Unlinked::Removed
            && unlink().await.map_err(ctx("unlink again"))? == Unlinked::NotLinked,
        "an identity is unlinked once",
    )
}

async fn new_accounts_come_with_their_identity<S: MetadataStore>(store: &S) -> Result<(), String> {
    let new = |handle: &str| {
        let mut account = new_account(handle);
        account.password_hash = String::new();
        account
    };
    let made = store
        .create_linked_account(new("from-service"), identity("s-3"), AT)
        .await
        .map_err(ctx("create a linked account"))?;
    let kept = store
        .unlink_identity(made.id, ISSUER)
        .await
        .map_err(ctx("unlink the only sign-in"))?;
    check(
        kept == Unlinked::OnlySignIn,
        "an account without a password keeps its identity",
    )?;
    for (handle, subject) in [("from-service", "s-4"), ("from-service-two", "s-3")] {
        let refused = store
            .create_linked_account(new(handle), identity(subject), AT)
            .await;
        check(
            matches!(refused, Err(MetaError::NameTaken)),
            "a handle and an identity are used once",
        )?;
    }
    let half = store
        .get_account_by_handle("from-service-two")
        .await
        .map_err(ctx("look for half an account"))?;
    check(half.is_none(), "a refused account leaves nothing behind")
}

/// The organization `name` of `owner` with the team `readers`.
async fn org_with_team<S: MetadataStore>(
    store: &S,
    name: &str,
    owner: EntityId,
) -> Result<EntityId, String> {
    let org = store
        .create_org(name, OrgProfile::named(name), owner)
        .await
        .map_err(ctx("create an organization"))?;
    store
        .create_team(org.id, "readers")
        .await
        .map_err(ctx("create a team"))?;
    Ok(org.id)
}

async fn sync<S: MetadataStore>(
    store: &S,
    person: EntityId,
    wanted: &[MappedTeam],
) -> Result<TeamSync, String> {
    store
        .sync_teams(person, wanted)
        .await
        .map_err(ctx("synchronize teams"))
}

async fn teams_follow_the_groups<S: MetadataStore>(
    store: &S,
    person: EntityId,
) -> Result<(), String> {
    let boss = store
        .create_account(new_account("linked-boss"))
        .await
        .map_err(ctx("create the owner"))?
        .id;
    let org = org_with_team(store, "sync-a", boss).await?;
    org_with_team(store, "sync-b", boss).await?;
    store
        .invite(org, person, OrgRole::Maintainer, boss, AT)
        .await
        .map_err(ctx("invite"))?;
    let wanted = [team("SYNC-a", "readers"), team("sync-a", "nobody")];
    let first = sync(store, person, &wanted).await?;
    check(
        first.joined == [team("sync-a", "readers")]
            && first.joined_orgs == ["sync-a"]
            && first.unknown == [team("sync-a", "nobody")],
        "a wanted team and its organization are joined, an unknown one is reported",
    )?;
    let invitations = store
        .list_invitations(org)
        .await
        .map_err(ctx("list invitations"))?;
    check(invitations.is_empty(), "joining settles an open invitation")?;
    check(
        !sync(store, person, &wanted).await?.changed(),
        "the same groups change nothing",
    )?;
    let moved = sync(store, person, &[team("sync-b", "readers")]).await?;
    check(
        moved.left == [team("sync-a", "readers")]
            && moved.left_orgs == ["sync-a"]
            && moved.joined_orgs == ["sync-b"],
        "other groups replace the memberships",
    )?;
    let none = sync(store, person, &[]).await?;
    let orgs = store
        .list_orgs_of(person)
        .await
        .map_err(ctx("list organizations"))?;
    check(
        none.left_orgs == ["sync-b"] && orgs.is_empty(),
        "without groups nothing is left",
    )
}

async fn changes_made_here_stay<S: MetadataStore>(
    store: &S,
    person: EntityId,
) -> Result<(), String> {
    let org = store
        .get_org("sync-a")
        .await
        .map_err(ctx("get the organization"))?
        .ok_or("the organization is missing")?
        .id;
    sync(store, person, &[team("sync-a", "readers")]).await?;
    let by_hand = store
        .create_team(org, "by-hand")
        .await
        .map_err(ctx("create a team"))?
        .id;
    store
        .add_team_member(by_hand, person)
        .await
        .map_err(ctx("add to a team"))?;
    let kept = sync(store, person, &[]).await?;
    check(
        kept.left == [team("sync-a", "readers")] && kept.left_orgs.is_empty(),
        "a team joined by hand keeps its organization",
    )?;
    store
        .remove_team_member(by_hand, person)
        .await
        .map_err(ctx("remove from a team"))?;
    check(
        sync(store, person, &[]).await?.left_orgs == ["sync-a"],
        "the organization is left once that team is",
    )?;
    sync(store, person, &[team("sync-a", "readers")]).await?;
    store
        .set_member_role(org, person, OrgRole::Maintainer)
        .await
        .map_err(ctx("change the role"))?;
    let after = sync(store, person, &[]).await?;
    let orgs = store
        .list_orgs_of(person)
        .await
        .map_err(ctx("list organizations"))?;
    check(
        after.left == [team("sync-a", "readers")]
            && after.left_orgs.is_empty()
            && orgs.len() == 1
            && orgs[0].1 == OrgRole::Maintainer,
        "a role given here is not taken away by a sign-in",
    )
}
