// SPDX-License-Identifier: Apache-2.0
//! Checks for teams and repository grants that every metadata store must pass. Called from
//! `run_conformance`.

use kipu_core::{EntityId, IdKind, OrgRole, RepoRole};

use crate::conformance::{check, ctx, new_account, new_repo};
use crate::orgs::{InviteOutcome, OrgProfile};
use crate::teams::{AccountGrants, Subject};
use crate::{MetaError, MetadataStore};

const AT: &str = "2026-12-16T11:00:00Z";

/// The accounts, organizations and repositories that the checks share.
struct World {
    owner: EntityId,
    member: EntityId,
    outsider: EntityId,
    org: EntityId,
    other_org: EntityId,
    repo: EntityId,
    other_repo: EntityId,
}

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let world = world(store).await?;
    names_are_unique_per_organization(store, &world).await?;
    members_join_and_leave(store, &world).await?;
    foreign_teams_are_refused(store, &world).await?;
    grants_replace_the_role_of_a_subject(store, &world).await?;
    deleting_a_team_drops_its_grants(store, &world).await?;
    highest_role_wins(store, &world).await?;
    accounts_without_grants_get_empty_maps(store).await
}

async fn account<S: MetadataStore>(store: &S, handle: &str) -> Result<EntityId, String> {
    let made = store
        .create_account(new_account(handle))
        .await
        .map_err(ctx("create account"))?;
    Ok(made.id)
}

/// Two organizations, one of them with an owner and a second member, and two repositories, one
/// in each namespace.
async fn world<S: MetadataStore>(store: &S) -> Result<World, String> {
    let owner = account(store, "team-owner").await?;
    let member = account(store, "team-member").await?;
    let outsider = account(store, "team-outsider").await?;
    let org = store
        .create_org("team-org", OrgProfile::named("Team org"), owner)
        .await
        .map_err(ctx("create organization"))?
        .id;
    let other_org = store
        .create_org("team-other", OrgProfile::named("Other org"), owner)
        .await
        .map_err(ctx("create other organization"))?
        .id;
    let invited = store
        .invite(org, member, OrgRole::Member, owner, AT)
        .await
        .map_err(ctx("invite member"))?;
    check(invited == InviteOutcome::Invited, "an invitation is stored")?;
    let accepted = store
        .accept_invitation(org, member)
        .await
        .map_err(ctx("accept invitation"))?;
    check(
        accepted == Some(OrgRole::Member),
        "accepting makes a member",
    )?;
    let repo = store
        .create_repo(new_repo("team-org", "models"))
        .await
        .map_err(ctx("create repository"))?
        .id;
    let other_repo = store
        .create_repo(new_repo("team-other", "models"))
        .await
        .map_err(ctx("create other repository"))?
        .id;
    Ok(World {
        owner,
        member,
        outsider,
        org,
        other_org,
        repo,
        other_repo,
    })
}

/// The id of a team that the check has already created.
async fn team_id<S: MetadataStore>(
    store: &S,
    org: EntityId,
    name: &str,
) -> Result<EntityId, String> {
    let found = store.get_team(org, name).await.map_err(ctx("get team"))?;
    found
        .map(|team| team.id)
        .ok_or_else(|| format!("check failed: team {name} exists"))
}

async fn add_member<S: MetadataStore>(
    store: &S,
    team: EntityId,
    account: EntityId,
) -> Result<bool, String> {
    store
        .add_team_member(team, account)
        .await
        .map_err(ctx("add team member"))
}

async fn set_role<S: MetadataStore>(
    store: &S,
    repo: EntityId,
    subject: Subject,
    role: RepoRole,
) -> Result<bool, String> {
    store
        .set_grant(repo, subject, role)
        .await
        .map_err(ctx("set grant"))
}

async fn names_are_unique_per_organization<S: MetadataStore>(
    store: &S,
    world: &World,
) -> Result<(), String> {
    let core = store
        .create_team(world.org, "core")
        .await
        .map_err(ctx("create team"))?;
    check(core.members == 0, "a new team has no members")?;
    let again = store.create_team(world.org, "core").await;
    check(
        matches!(again, Err(MetaError::NameTaken)),
        "a team name is used once per organization",
    )?;
    let elsewhere = store
        .create_team(world.other_org, "core")
        .await
        .map_err(ctx("same name in another organization"))?;
    check(
        elsewhere.id != core.id,
        "the same name is allowed in another organization",
    )?;
    store
        .create_team(world.org, "docs")
        .await
        .map_err(ctx("create second team"))?;
    let found = store
        .get_team(world.org, "core")
        .await
        .map_err(ctx("get team"))?;
    check(found == Some(core), "a team is found by its name")?;
    let missing = store
        .get_team(world.org, "nobody")
        .await
        .map_err(ctx("get missing team"))?;
    check(missing.is_none(), "an unknown name finds no team")?;
    let listed = store
        .list_teams(world.org)
        .await
        .map_err(ctx("list teams"))?;
    let names: Vec<String> = listed.into_iter().map(|team| team.name).collect();
    check(names == ["core", "docs"], "teams are listed by name")
}

async fn members_join_and_leave<S: MetadataStore>(store: &S, world: &World) -> Result<(), String> {
    let core = team_id(store, world.org, "core").await?;
    check(
        add_member(store, core, world.owner).await?,
        "an organization member joins a team",
    )?;
    check(
        add_member(store, core, world.member).await?,
        "a second organization member joins",
    )?;
    check(
        add_member(store, core, world.member).await?,
        "adding a member twice is a no-op, not a refusal",
    )?;
    let counted = store
        .get_team(world.org, "core")
        .await
        .map_err(ctx("count members"))?;
    check(
        counted.is_some_and(|team| team.members == 2),
        "each member is counted once",
    )?;
    let listed = store
        .list_team_members(core)
        .await
        .map_err(ctx("list members"))?;
    let handles: Vec<&str> = listed.iter().map(|(handle, _)| handle.as_str()).collect();
    check(
        handles == ["team-member", "team-owner"],
        "team members are listed by handle",
    )?;
    let outsider = store
        .add_team_member(core, world.outsider)
        .await
        .map_err(ctx("add outsider"))?;
    check(!outsider, "an account outside the organization is refused")?;
    let unknown = EntityId::generate(IdKind::Team);
    let no_team = store
        .add_team_member(unknown, world.owner)
        .await
        .map_err(ctx("add to unknown team"))?;
    check(!no_team, "an unknown team takes no members")?;
    let left = store
        .remove_team_member(core, world.member)
        .await
        .map_err(ctx("remove member"))?;
    check(left, "a member leaves the team")?;
    let again = store
        .remove_team_member(core, world.member)
        .await
        .map_err(ctx("remove member again"))?;
    check(!again, "removing a non-member reports false")
}

async fn foreign_teams_are_refused<S: MetadataStore>(
    store: &S,
    world: &World,
) -> Result<(), String> {
    let core = team_id(store, world.org, "core").await?;
    let other = team_id(store, world.other_org, "core").await?;
    check(
        !add_member(store, other, world.member).await?,
        "a member of one organization cannot join the other's team",
    )?;
    check(
        !set_role(store, world.repo, Subject::Team(other), RepoRole::Read).await?,
        "a team of another organization cannot hold a role on this namespace",
    )?;
    check(
        !set_role(store, world.other_repo, Subject::Team(core), RepoRole::Read).await?,
        "a team cannot hold a role on a repository of another namespace",
    )
}

async fn grants_replace_the_role_of_a_subject<S: MetadataStore>(
    store: &S,
    world: &World,
) -> Result<(), String> {
    let core = team_id(store, world.org, "core").await?;
    check(
        set_role(store, world.repo, Subject::Team(core), RepoRole::Read).await?,
        "a team of the namespace's organization takes a role",
    )?;
    check(
        set_role(
            store,
            world.repo,
            Subject::Account(world.member),
            RepoRole::Write,
        )
        .await?,
        "an account takes a role",
    )?;
    check(
        set_role(
            store,
            world.repo,
            Subject::Account(world.member),
            RepoRole::Read,
        )
        .await?,
        "a second grant for the same subject is accepted",
    )?;
    let grants = store
        .list_grants(world.repo)
        .await
        .map_err(ctx("list grants"))?;
    let [account, team] = grants.as_slice() else {
        return Err(format!("check failed: two grants, got {}", grants.len()));
    };
    check(
        account.subject == Subject::Account(world.member)
            && account.role == RepoRole::Read
            && account.name == "team-member",
        "the account's grant is replaced, not duplicated, and listed first",
    )?;
    check(
        team.subject == Subject::Team(core) && team.name == "core" && team.role == RepoRole::Read,
        "the team's grant follows the accounts",
    )?;
    let unknown = EntityId::generate(IdKind::Account);
    check(
        !set_role(store, world.repo, Subject::Account(unknown), RepoRole::Read).await?,
        "an unknown account cannot be granted a role",
    )?;
    let removed = store
        .remove_grant(world.repo, Subject::Account(world.member))
        .await
        .map_err(ctx("remove grant"))?;
    check(removed, "a granted role is taken away")?;
    let gone = store
        .remove_grant(world.repo, Subject::Account(world.member))
        .await
        .map_err(ctx("remove grant again"))?;
    check(!gone, "taking away a role that is not held reports false")
}

async fn deleting_a_team_drops_its_grants<S: MetadataStore>(
    store: &S,
    world: &World,
) -> Result<(), String> {
    let temp = store
        .create_team(world.org, "temp")
        .await
        .map_err(ctx("create temp team"))?
        .id;
    check(
        add_member(store, temp, world.owner).await?,
        "a member joins the temporary team",
    )?;
    let models = store
        .create_repo(new_repo("team-org", "temp-models"))
        .await
        .map_err(ctx("create temp repository"))?
        .id;
    check(
        set_role(store, models, Subject::Team(temp), RepoRole::Admin).await?,
        "the temporary team takes a role",
    )?;
    let deleted = store.delete_team(temp).await.map_err(ctx("delete team"))?;
    check(deleted, "a team is deleted")?;
    let found = store
        .get_team(world.org, "temp")
        .await
        .map_err(ctx("get deleted team"))?;
    check(found.is_none(), "a deleted team is not found")?;
    let grants = store
        .list_grants(models)
        .await
        .map_err(ctx("list grants after delete"))?;
    check(grants.is_empty(), "deleting a team drops its grants")?;
    let held = store
        .account_grants(world.owner)
        .await
        .map_err(ctx("grants after delete"))?;
    check(
        !held.repos.contains_key(&models.to_string()),
        "its members lose the role it gave",
    )?;
    let again = store
        .delete_team(temp)
        .await
        .map_err(ctx("delete team again"))?;
    check(!again, "a deleted team cannot be deleted again")
}

/// Give the member and its team overlapping roles on three repositories: `world.repo`, then the
/// two given ones.
async fn overlapping_grants<S: MetadataStore>(
    store: &S,
    world: &World,
    core: EntityId,
    [second, third]: [EntityId; 2],
) -> Result<(), String> {
    // Read by the account and write by the team: the team's write wins.
    set_role(
        store,
        world.repo,
        Subject::Account(world.member),
        RepoRole::Read,
    )
    .await?;
    set_role(store, world.repo, Subject::Team(core), RepoRole::Write).await?;
    // Write by the account and read by the team: the account's write wins.
    set_role(
        store,
        second,
        Subject::Account(world.member),
        RepoRole::Write,
    )
    .await?;
    set_role(store, second, Subject::Team(core), RepoRole::Read).await?;
    // Admin by the account and read by the team: the account's admin wins.
    set_role(
        store,
        third,
        Subject::Account(world.member),
        RepoRole::Admin,
    )
    .await?;
    set_role(store, third, Subject::Team(core), RepoRole::Read).await?;
    Ok(())
}

async fn highest_role_wins<S: MetadataStore>(store: &S, world: &World) -> Result<(), String> {
    let core = team_id(store, world.org, "core").await?;
    check(
        add_member(store, core, world.member).await?,
        "the member rejoins the team",
    )?;
    let second = store
        .create_repo(new_repo("team-org", "models-2"))
        .await
        .map_err(ctx("create second repository"))?
        .id;
    let third = store
        .create_repo(new_repo("team-org", "models-3"))
        .await
        .map_err(ctx("create third repository"))?
        .id;
    overlapping_grants(store, world, core, [second, third]).await?;
    let held = store
        .account_grants(world.member)
        .await
        .map_err(ctx("account grants"))?;
    check(
        held.repos.get(&world.repo.to_string()) == Some(&RepoRole::Write),
        "a team's write beats the account's read",
    )?;
    check(
        held.repos.get(&second.to_string()) == Some(&RepoRole::Write),
        "the account's write beats the team's read",
    )?;
    check(
        held.repos.get(&third.to_string()) == Some(&RepoRole::Admin),
        "the account's admin beats the team's read",
    )?;
    let owner = store
        .account_grants(world.owner)
        .await
        .map_err(ctx("owner grants"))?;
    check(
        owner.orgs.get("team-org") == Some(&OrgRole::Owner),
        "organization roles are listed by handle",
    )?;
    check(
        held.orgs.get("team-org") == Some(&OrgRole::Member),
        "a member's organization role is listed",
    )
}

async fn accounts_without_grants_get_empty_maps<S: MetadataStore>(store: &S) -> Result<(), String> {
    let empty = account(store, "team-empty").await?;
    let held = store
        .account_grants(empty)
        .await
        .map_err(ctx("grants of an empty account"))?;
    check(
        held == AccountGrants::default(),
        "an account with nothing gets empty maps",
    )
}
