// SPDX-License-Identifier: Apache-2.0
//! What each organization role may do. A role in an organization gives an owner every repository
//! of the organization; maintainers and members hold repository roles only through a grant.

use crate::role::{OrgRole, RepoRole};

/// What a caller wants to do with an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgAction {
    /// See everything on the profile, the teams and who is in them.
    ViewInside,
    /// Create a repository in the namespace.
    CreateRepo,
    /// Create and delete teams and change who is in them.
    ManageTeams,
    /// Invite people and see open invitations.
    ManageMembers,
    /// Change the profile and policy.
    EditProfile,
    /// Delete the organization.
    Delete,
}

/// Whether a member with `role` may perform `action`. `members_create` is the organization's
/// policy on plain members creating repositories.
#[must_use]
pub fn role_allows(role: OrgRole, action: OrgAction, members_create: bool) -> bool {
    match action {
        OrgAction::ViewInside => true,
        OrgAction::CreateRepo => role >= OrgRole::Maintainer || members_create,
        OrgAction::ManageTeams | OrgAction::ManageMembers => role >= OrgRole::Maintainer,
        OrgAction::EditProfile | OrgAction::Delete => role == OrgRole::Owner,
    }
}

/// Whether a member with role `actor` may give, change or take away the role `subject`. Owners
/// manage everyone; maintainers manage everyone but owners. A role change needs this for both the
/// old and the new role.
#[must_use]
pub fn may_manage_role(actor: OrgRole, subject: OrgRole) -> bool {
    match actor {
        OrgRole::Owner => true,
        OrgRole::Maintainer => subject < OrgRole::Owner,
        OrgRole::Member => false,
    }
}

/// The repository role that an organization role brings by itself.
#[must_use]
pub fn implied_repo_role(role: OrgRole) -> Option<RepoRole> {
    (role == OrgRole::Owner).then_some(RepoRole::Admin)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROLES: [OrgRole; 3] = [OrgRole::Member, OrgRole::Maintainer, OrgRole::Owner];

    /// The whole table, one row per action: what a member, a maintainer and an owner may do.
    #[test]
    fn every_action_matches_the_table() {
        let table = [
            (OrgAction::ViewInside, [true, true, true]),
            (OrgAction::CreateRepo, [false, true, true]),
            (OrgAction::ManageTeams, [false, true, true]),
            (OrgAction::ManageMembers, [false, true, true]),
            (OrgAction::EditProfile, [false, false, true]),
            (OrgAction::Delete, [false, false, true]),
        ];
        for (action, expected) in table {
            let got = ROLES.map(|role| role_allows(role, action, false));
            assert_eq!(got, expected, "{action:?}");
        }
        assert!(role_allows(OrgRole::Member, OrgAction::CreateRepo, true));
    }

    #[test]
    fn maintainers_never_touch_owners_and_members_touch_nobody() {
        assert_eq!(
            ROLES.map(|r| may_manage_role(OrgRole::Maintainer, r)),
            [true, true, false]
        );
        assert_eq!(ROLES.map(|r| may_manage_role(OrgRole::Owner, r)), [true; 3]);
        assert_eq!(
            ROLES.map(|r| may_manage_role(OrgRole::Member, r)),
            [false; 3]
        );
    }

    #[test]
    fn only_owners_administer_repositories_without_a_grant() {
        assert_eq!(implied_repo_role(OrgRole::Owner), Some(RepoRole::Admin));
        assert_eq!(implied_repo_role(OrgRole::Maintainer), None);
        assert_eq!(implied_repo_role(OrgRole::Member), None);
    }
}
