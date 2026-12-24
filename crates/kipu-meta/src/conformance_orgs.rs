// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for organizations, members, invitations, teams and grants. Called from
//! `run_conformance`.

use kipu_core::{EntityId, IdKind, OrgRole, RepoRole};

use crate::conformance::{check, ctx, new_account, new_repo};
use crate::{
    FieldVisibility, InviteOutcome, MemberChange, MetaError, MetadataStore, Org, OrgDeletion,
    OrgProfile, Repo, RepoState, Subject,
};

const AT: &str = "2026-12-16T10:00:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    handles_are_shared_with_accounts(store).await?;
    handles_fold_case(store).await?;
    roles_and_the_last_owner(store).await?;
    second_owner_may_step_down(store).await?;
    invitations_are_replaced_accepted_and_declined(store).await?;
    removal_clears_teams_and_grants(store).await?;
    deletion_refuses_repositories(store).await?;
    deleted_handle_is_reusable(store).await?;
    profile_round_trip(store).await
}

/// An account with the given handle, and its id.
async fn account<S: MetadataStore>(store: &S, handle: &str) -> Result<EntityId, String> {
    let made = store
        .create_account(new_account(handle))
        .await
        .map_err(ctx("organization test account"))?;
    Ok(made.id)
}

/// An organization with the given handle, owned by `owner`.
async fn org<S: MetadataStore>(store: &S, handle: &str, owner: EntityId) -> Result<Org, String> {
    store
        .create_org(handle, OrgProfile::named(handle), owner)
        .await
        .map_err(ctx("create organization"))
}

/// Invite `who` with `role` and accept on their behalf, returning the role they got.
async fn join<S: MetadataStore>(
    store: &S,
    org: &Org,
    who: EntityId,
    role: OrgRole,
    invited_by: EntityId,
) -> Result<Option<OrgRole>, String> {
    let outcome = store
        .invite(org.id, who, role, invited_by, AT)
        .await
        .map_err(ctx("invite"))?;
    check(outcome == InviteOutcome::Invited, "an invitation is stored")?;
    store
        .accept_invitation(org.id, who)
        .await
        .map_err(ctx("accept"))
}

async fn handles_are_shared_with_accounts<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "shared-owner").await?;
    account(store, "shared-account").await?;
    let clash = store
        .create_org("Shared-Account", OrgProfile::named("Clash"), owner)
        .await;
    check(
        matches!(clash, Err(MetaError::NameTaken)),
        "an organization cannot take an account's handle, whatever its case",
    )?;
    org(store, "shared-lab", owner).await?;
    let taken = store.create_account(new_account("Shared-Lab")).await;
    check(
        matches!(taken, Err(MetaError::NameTaken)),
        "an account cannot take an organization's handle",
    )
}

async fn handles_fold_case<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "fold-owner").await?;
    let made = org(store, "Fold-Lab", owner).await?;
    check(
        made.handle == "fold-lab",
        "the handle is stored case-folded",
    )?;
    let found = store
        .get_org("FOLD-lab")
        .await
        .map_err(ctx("get organization"))?;
    check(
        found.is_some_and(|o| o.id == made.id),
        "an organization is found by its handle in any case",
    )?;
    let missing = store
        .get_org("fold-missing")
        .await
        .map_err(ctx("get missing"))?;
    check(missing.is_none(), "an unknown handle is not found")
}

async fn roles_and_the_last_owner<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "roles-owner").await?;
    let made = org(store, "roles-org", owner).await?;
    let members = store.list_members(made.id).await.map_err(ctx("members"))?;
    check(
        members.len() == 1 && members[0].role == OrgRole::Owner,
        "the creator is the only member, as owner",
    )?;
    let maintainer = account(store, "roles-maintainer").await?;
    let joined = join(store, &made, maintainer, OrgRole::Maintainer, owner).await?;
    check(
        joined == Some(OrgRole::Maintainer),
        "an accepted invitation gives its role",
    )?;
    let demoted = store
        .set_member_role(made.id, maintainer, OrgRole::Member)
        .await
        .map_err(ctx("demote maintainer"))?;
    check(
        demoted == MemberChange::Changed,
        "a member's role is changed",
    )?;
    let same = store
        .set_member_role(made.id, maintainer, OrgRole::Member)
        .await
        .map_err(ctx("same role"))?;
    check(
        same == MemberChange::Unchanged,
        "keeping a role changes nothing",
    )?;
    last_owner_is_kept(store, &made, owner).await?;
    let stranger = account(store, "roles-stranger").await?;
    let outside = store
        .set_member_role(made.id, stranger, OrgRole::Member)
        .await
        .map_err(ctx("role of a stranger"))?;
    check(
        outside == MemberChange::NotFound,
        "a non-member has no role to change",
    )?;
    let mine = store
        .list_orgs_of(owner)
        .await
        .map_err(ctx("orgs of owner"))?;
    check(
        mine.len() == 1 && mine[0].1 == OrgRole::Owner && mine[0].0.id == made.id,
        "the organizations of an account list its role in each",
    )
}

/// The only owner can neither step down nor leave, and keeps the role.
async fn last_owner_is_kept<S: MetadataStore>(
    store: &S,
    made: &Org,
    owner: EntityId,
) -> Result<(), String> {
    let stepped = store
        .set_member_role(made.id, owner, OrgRole::Maintainer)
        .await
        .map_err(ctx("last owner demoted"))?;
    check(
        stepped == MemberChange::LastOwner,
        "the last owner cannot be demoted",
    )?;
    let left = store
        .remove_member(made.id, owner)
        .await
        .map_err(ctx("last owner removed"))?;
    check(
        left == MemberChange::LastOwner,
        "the last owner cannot be removed",
    )?;
    let still = store
        .set_member_role(made.id, owner, OrgRole::Owner)
        .await
        .map_err(ctx("owner keeps role"))?;
    check(
        still == MemberChange::Unchanged,
        "the last owner keeps the owner role",
    )
}

async fn second_owner_may_step_down<S: MetadataStore>(store: &S) -> Result<(), String> {
    let first = account(store, "second-first").await?;
    let made = org(store, "second-org", first).await?;
    let second = account(store, "second-owner").await?;
    let joined = join(store, &made, second, OrgRole::Owner, first).await?;
    check(
        joined == Some(OrgRole::Owner),
        "a second owner can be invited",
    )?;
    let stepped = store
        .set_member_role(made.id, first, OrgRole::Member)
        .await
        .map_err(ctx("first steps down"))?;
    check(
        stepped == MemberChange::Changed,
        "with another owner, an owner may step down",
    )?;
    let last = store
        .set_member_role(made.id, second, OrgRole::Member)
        .await
        .map_err(ctx("last owner steps down"))?;
    check(
        last == MemberChange::LastOwner,
        "the remaining owner cannot step down",
    )
}

async fn invitations_are_replaced_accepted_and_declined<S: MetadataStore>(
    store: &S,
) -> Result<(), String> {
    let owner = account(store, "invite-owner").await?;
    let made = org(store, "invite-org", owner).await?;
    let invitee = account(store, "invitee").await?;
    invite_twice_keeps_one(store, &made, invitee, owner).await?;
    let accepted = store
        .accept_invitation(made.id, invitee)
        .await
        .map_err(ctx("accept"))?;
    check(
        accepted == Some(OrgRole::Maintainer),
        "accepting gives the invited role",
    )?;
    let again = store
        .accept_invitation(made.id, invitee)
        .await
        .map_err(ctx("accept again"))?;
    check(again.is_none(), "an invitation is accepted once")?;
    let members = store.list_members(made.id).await.map_err(ctx("members"))?;
    check(
        members
            .iter()
            .any(|m| m.handle == "invitee" && m.role == OrgRole::Maintainer),
        "the accepted account is a member with its role",
    )?;
    let twice = store
        .invite(made.id, invitee, OrgRole::Member, owner, AT)
        .await
        .map_err(ctx("invite member"))?;
    check(
        twice == InviteOutcome::AlreadyMember,
        "a member cannot be invited",
    )?;
    declined_invitation_is_removed(store, &made, owner).await
}

/// Two invitations to one account leave one open invitation with the later role.
async fn invite_twice_keeps_one<S: MetadataStore>(
    store: &S,
    made: &Org,
    invitee: EntityId,
    owner: EntityId,
) -> Result<(), String> {
    for role in [OrgRole::Member, OrgRole::Maintainer] {
        let outcome = store
            .invite(made.id, invitee, role, owner, AT)
            .await
            .map_err(ctx("invite"))?;
        check(outcome == InviteOutcome::Invited, "an invitation is stored")?;
    }
    let open = store
        .list_invitations(made.id)
        .await
        .map_err(ctx("list invitations"))?;
    check(
        open.len() == 1 && open[0].role == OrgRole::Maintainer && open[0].handle == "invitee",
        "a new invitation replaces the open one",
    )?;
    let mine = store
        .invitations_of(invitee)
        .await
        .map_err(ctx("invitations of invitee"))?;
    check(
        mine.len() == 1
            && mine[0].org_handle == "invite-org"
            && mine[0].invited_by == "invite-owner",
        "the invited account sees the invitation with its organization",
    )
}

async fn declined_invitation_is_removed<S: MetadataStore>(
    store: &S,
    made: &Org,
    owner: EntityId,
) -> Result<(), String> {
    let decliner = account(store, "decliner").await?;
    join_pending(store, made, decliner, owner).await?;
    let declined_once = store
        .delete_invitation(made.id, decliner)
        .await
        .map_err(ctx("decline"))?;
    check(declined_once, "a declined invitation is removed")?;
    let again = store
        .delete_invitation(made.id, decliner)
        .await
        .map_err(ctx("decline again"))?;
    check(!again, "declining twice reports nothing to remove")?;
    let accepted = store
        .accept_invitation(made.id, decliner)
        .await
        .map_err(ctx("accept declined"))?;
    check(
        accepted.is_none(),
        "a declined invitation cannot be accepted",
    )
}

/// Store an open invitation for `who` as a member.
async fn join_pending<S: MetadataStore>(
    store: &S,
    made: &Org,
    who: EntityId,
    owner: EntityId,
) -> Result<(), String> {
    let outcome = store
        .invite(made.id, who, OrgRole::Member, owner, AT)
        .await
        .map_err(ctx("invite"))?;
    check(outcome == InviteOutcome::Invited, "an invitation is stored")
}

async fn removal_clears_teams_and_grants<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "removal-owner").await?;
    let made = org(store, "removal-org", owner).await?;
    let member = account(store, "removal-member").await?;
    join(store, &made, member, OrgRole::Member, owner).await?;
    let repo = store
        .create_repo(new_repo("removal-org", "model"))
        .await
        .map_err(ctx("create repository"))?;
    let team = store
        .create_team(made.id, "core")
        .await
        .map_err(ctx("create team"))?;
    let placed = store
        .add_team_member(team.id, member)
        .await
        .map_err(ctx("add to team"))?;
    check(placed, "a member joins a team")?;
    grant_both(store, &repo, member, team.id).await?;
    let removed = store
        .remove_member(made.id, member)
        .await
        .map_err(ctx("remove member"))?;
    check(removed == MemberChange::Changed, "a member is removed")?;
    check_left_behind(store, &repo, member, team.id).await
}

/// Give the account and the team a role on the repository.
async fn grant_both<S: MetadataStore>(
    store: &S,
    repo: &Repo,
    member: EntityId,
    team: EntityId,
) -> Result<(), String> {
    let by_account = store
        .set_grant(repo.id, Subject::Account(member), RepoRole::Write)
        .await
        .map_err(ctx("grant account"))?;
    let by_team = store
        .set_grant(repo.id, Subject::Team(team), RepoRole::Read)
        .await
        .map_err(ctx("grant team"))?;
    check(
        by_account && by_team,
        "the account and the team are granted",
    )
}

/// After removal the account is out of the team and off the repository, while the team's own
/// grant stays.
async fn check_left_behind<S: MetadataStore>(
    store: &S,
    repo: &Repo,
    member: EntityId,
    team: EntityId,
) -> Result<(), String> {
    let members = store
        .list_team_members(team)
        .await
        .map_err(ctx("team members"))?;
    check(
        !members.iter().any(|(handle, _)| handle == "removal-member"),
        "removal takes the account out of its teams",
    )?;
    let grants = store
        .list_grants(repo.id)
        .await
        .map_err(ctx("list grants"))?;
    check(
        !grants.iter().any(|g| g.subject == Subject::Account(member)),
        "removal takes the account's own grants on the organization's repositories",
    )?;
    check(
        grants.iter().any(|g| g.subject == Subject::Team(team)),
        "a team's grant survives a member leaving",
    )?;
    let left = store
        .account_grants(member)
        .await
        .map_err(ctx("account grants"))?;
    check(
        !left.orgs.contains_key("removal-org") && !left.repos.contains_key(&repo.id.to_string()),
        "the removed account holds no role in the organization",
    )
}

async fn deletion_refuses_repositories<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "delete-owner").await?;
    let made = org(store, "delete-org", owner).await?;
    let repo = store
        .create_repo(new_repo("delete-org", "live"))
        .await
        .map_err(ctx("create repository"))?;
    let refused = store
        .delete_org(made.id)
        .await
        .map_err(ctx("delete active"))?;
    check(
        refused == OrgDeletion::HasRepos,
        "an organization with an active repository is not deleted",
    )?;
    let moved = store
        .transition_repo(repo.id, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .map_err(ctx("soft delete"))?;
    check(moved, "the repository is soft-deleted")?;
    let still = store
        .delete_org(made.id)
        .await
        .map_err(ctx("delete soft-deleted"))?;
    check(
        still == OrgDeletion::HasRepos,
        "a soft-deleted repository still holds the handle",
    )
}

async fn deleted_handle_is_reusable<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "reuse-owner").await?;
    let made = org(store, "reuse-org", owner).await?;
    let member = account(store, "reuse-member").await?;
    join(store, &made, member, OrgRole::Member, owner).await?;
    let gone = store.delete_org(made.id).await.map_err(ctx("delete"))?;
    check(
        gone == OrgDeletion::Deleted,
        "an empty organization is deleted",
    )?;
    let found = store
        .get_org("reuse-org")
        .await
        .map_err(ctx("get deleted"))?;
    check(found.is_none(), "a deleted organization is not found")?;
    let unknown = store
        .delete_org(EntityId::generate(IdKind::Org))
        .await
        .map_err(ctx("delete unknown"))?;
    check(
        unknown == OrgDeletion::NotFound,
        "an unknown organization is not deleted",
    )?;
    let reused = store
        .create_org("reuse-org", OrgProfile::named("Again"), owner)
        .await;
    check(reused.is_ok(), "the handle is free for a new organization")?;
    let taken = store.create_account(new_account("reuse-org")).await;
    check(
        matches!(taken, Err(MetaError::NameTaken)),
        "the handle of the new organization is taken again",
    )
}

async fn profile_round_trip<S: MetadataStore>(store: &S) -> Result<(), String> {
    let owner = account(store, "profile-owner").await?;
    let made = org(store, "profile-org", owner).await?;
    let profile = OrgProfile {
        display_name: "Profile Org".to_owned(),
        display_name_visibility: FieldVisibility::SignedIn,
        description: "Models for tests".to_owned(),
        description_visibility: FieldVisibility::Members,
        website: "https://example.org/".to_owned(),
        website_visibility: FieldVisibility::Public,
        members_visibility: FieldVisibility::Public,
        allow_member_repo_create: true,
        require_signatures: true,
    };
    let changed = store
        .update_org(made.id, profile.clone())
        .await
        .map_err(ctx("update profile"))?;
    check(changed, "the profile is updated")?;
    let reread = store
        .get_org("profile-org")
        .await
        .map_err(ctx("reread profile"))?;
    check(
        reread.is_some_and(|o| o.profile == profile),
        "the profile reads back as it was written",
    )?;
    let unknown = store
        .update_org(EntityId::generate(IdKind::Org), profile)
        .await
        .map_err(ctx("update unknown"))?;
    check(!unknown, "an unknown organization is not updated")
}
