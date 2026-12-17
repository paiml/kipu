// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the parent module.

use super::*;
use Action::*;
use Decision::*;

const SIGNED_IN: Actor = Actor::SignedIn {
    instance_admin: false,
};
const ADMIN: Actor = Actor::SignedIn {
    instance_admin: true,
};

/// Write actions and the role each one needs.
const WRITE_ACTIONS: [(Action, RepoRole); 5] = [
    (Push, RepoRole::Write),
    (EditCard, RepoRole::Write),
    (ManageTags, RepoRole::Admin),
    (ManageSettings, RepoRole::Admin),
    (Delete, RepoRole::Admin),
];

/// Signed-in, non-admin expectations: (visibility, action, decisions for grants None, Read,
/// Write, Admin in `GRANTS` order).
const SIGNED_IN_TABLE: [(Visibility, Action, [Decision; 4]); 50] = [
    // Public: anyone reads and pulls; writes need a grant.
    (Visibility::Public, ViewCard, [Allow, Allow, Allow, Allow]),
    (Visibility::Public, ViewTree, [Allow, Allow, Allow, Allow]),
    (
        Visibility::Public,
        ViewHistory,
        [Allow, Allow, Allow, Allow],
    ),
    (
        Visibility::Public,
        DownloadFile,
        [Allow, Allow, Allow, Allow],
    ),
    (Visibility::Public, Push, [Deny, Deny, Allow, Allow]),
    (Visibility::Public, EditCard, [Deny, Deny, Allow, Allow]),
    (Visibility::Public, ManageTags, [Deny, Deny, Deny, Allow]),
    (
        Visibility::Public,
        ManageSettings,
        [Deny, Deny, Deny, Allow],
    ),
    (Visibility::Public, Delete, [Deny, Deny, Deny, Allow]),
    (Visibility::Public, RequestAccess, [Deny, Deny, Deny, Deny]),
    // View-only: card, tree and history are public; bytes need a read grant.
    (Visibility::ViewOnly, ViewCard, [Allow, Allow, Allow, Allow]),
    (Visibility::ViewOnly, ViewTree, [Allow, Allow, Allow, Allow]),
    (
        Visibility::ViewOnly,
        ViewHistory,
        [Allow, Allow, Allow, Allow],
    ),
    (
        Visibility::ViewOnly,
        DownloadFile,
        [ViewOnly, Allow, Allow, Allow],
    ),
    (Visibility::ViewOnly, Push, [Deny, Deny, Allow, Allow]),
    (Visibility::ViewOnly, EditCard, [Deny, Deny, Allow, Allow]),
    (Visibility::ViewOnly, ManageTags, [Deny, Deny, Deny, Allow]),
    (
        Visibility::ViewOnly,
        ManageSettings,
        [Deny, Deny, Deny, Allow],
    ),
    (Visibility::ViewOnly, Delete, [Deny, Deny, Deny, Allow]),
    (
        Visibility::ViewOnly,
        RequestAccess,
        [Deny, Deny, Deny, Deny],
    ),
    // Internal: every signed-in account reads and pulls.
    (Visibility::Internal, ViewCard, [Allow, Allow, Allow, Allow]),
    (Visibility::Internal, ViewTree, [Allow, Allow, Allow, Allow]),
    (
        Visibility::Internal,
        ViewHistory,
        [Allow, Allow, Allow, Allow],
    ),
    (
        Visibility::Internal,
        DownloadFile,
        [Allow, Allow, Allow, Allow],
    ),
    (Visibility::Internal, Push, [Deny, Deny, Allow, Allow]),
    (Visibility::Internal, EditCard, [Deny, Deny, Allow, Allow]),
    (Visibility::Internal, ManageTags, [Deny, Deny, Deny, Allow]),
    (
        Visibility::Internal,
        ManageSettings,
        [Deny, Deny, Deny, Allow],
    ),
    (Visibility::Internal, Delete, [Deny, Deny, Deny, Allow]),
    (
        Visibility::Internal,
        RequestAccess,
        [Deny, Deny, Deny, Deny],
    ),
    // Gated: only the card is public; tree, history and bytes need a read grant.
    (Visibility::Gated, ViewCard, [Allow, Allow, Allow, Allow]),
    (Visibility::Gated, ViewTree, [Deny, Allow, Allow, Allow]),
    (Visibility::Gated, ViewHistory, [Deny, Allow, Allow, Allow]),
    (Visibility::Gated, DownloadFile, [Deny, Allow, Allow, Allow]),
    (Visibility::Gated, Push, [Deny, Deny, Allow, Allow]),
    (Visibility::Gated, EditCard, [Deny, Deny, Allow, Allow]),
    (Visibility::Gated, ManageTags, [Deny, Deny, Deny, Allow]),
    (Visibility::Gated, ManageSettings, [Deny, Deny, Deny, Allow]),
    (Visibility::Gated, Delete, [Deny, Deny, Deny, Allow]),
    (
        Visibility::Gated,
        RequestAccess,
        [RequestAccessOffered, Deny, Deny, Deny],
    ),
    // Private: without a grant the repository does not exist for the caller.
    (
        Visibility::Private,
        ViewCard,
        [NotFound, Allow, Allow, Allow],
    ),
    (
        Visibility::Private,
        ViewTree,
        [NotFound, Allow, Allow, Allow],
    ),
    (
        Visibility::Private,
        ViewHistory,
        [NotFound, Allow, Allow, Allow],
    ),
    (
        Visibility::Private,
        DownloadFile,
        [NotFound, Allow, Allow, Allow],
    ),
    (Visibility::Private, Push, [NotFound, Deny, Allow, Allow]),
    (
        Visibility::Private,
        EditCard,
        [NotFound, Deny, Allow, Allow],
    ),
    (
        Visibility::Private,
        ManageTags,
        [NotFound, Deny, Deny, Allow],
    ),
    (
        Visibility::Private,
        ManageSettings,
        [NotFound, Deny, Deny, Allow],
    ),
    (Visibility::Private, Delete, [NotFound, Deny, Deny, Allow]),
    (
        Visibility::Private,
        RequestAccess,
        [NotFound, Deny, Deny, Deny],
    ),
];

/// Anonymous expectations: (action, decisions for visibilities in `VISIBILITIES` order).
const ANONYMOUS_TABLE: [(Action, [Decision; 5]); 10] = [
    (ViewCard, [Allow, Allow, NotFound, Allow, NotFound]),
    (ViewTree, [Allow, Allow, NotFound, Deny, NotFound]),
    (ViewHistory, [Allow, Allow, NotFound, Deny, NotFound]),
    (DownloadFile, [Allow, ViewOnly, NotFound, Deny, NotFound]),
    (Push, [Deny, Deny, NotFound, Deny, NotFound]),
    (EditCard, [Deny, Deny, NotFound, Deny, NotFound]),
    (ManageTags, [Deny, Deny, NotFound, Deny, NotFound]),
    (ManageSettings, [Deny, Deny, NotFound, Deny, NotFound]),
    (Delete, [Deny, Deny, NotFound, Deny, NotFound]),
    (RequestAccess, [Deny, Deny, NotFound, Deny, NotFound]),
];

#[test]
fn signed_in_matches_table() {
    for (visibility, action, row) in SIGNED_IN_TABLE {
        for (grant, want) in GRANTS.into_iter().zip(row) {
            let got = decide(&SIGNED_IN, visibility, grant, action);
            assert_eq!(got, want, "{visibility:?} {action:?} with grant {grant:?}");
        }
    }
}

#[test]
fn anonymous_matches_table_and_ignores_grants() {
    for (action, row) in ANONYMOUS_TABLE {
        for (visibility, want) in VISIBILITIES.into_iter().zip(row) {
            for grant in [None, Some(RepoRole::Admin)] {
                let got = decide(&Actor::Anonymous, visibility, grant, action);
                assert_eq!(got, want, "{visibility:?} {action:?} with grant {grant:?}");
            }
        }
    }
}

#[test]
fn instance_admin_is_allowed_everything() {
    let mut count = 0;
    for (actor, visibility, grant, action) in all_cases().filter(|(a, ..)| *a == ADMIN) {
        count += 1;
        assert_eq!(decide(&actor, visibility, grant, action), Allow);
    }
    assert_eq!(count, 200);
}

#[test]
fn private_without_grant_is_never_revealed() {
    for (actor, visibility, grant, action) in all_cases() {
        if actor != ADMIN && visibility == Visibility::Private && grant.is_none() {
            assert_eq!(
                decide(&actor, visibility, grant, action),
                NotFound,
                "{action:?}"
            );
        }
    }
}

#[test]
fn view_only_bytes_need_a_read_grant() {
    let without_read_grant = |&(actor, visibility, grant, action): &(Actor, Visibility, _, _)| {
        let bytes_on_view_only =
            visibility == Visibility::ViewOnly && action == DownloadFile && actor != ADMIN;
        bytes_on_view_only && !role_permits(held_grant(actor, grant), RepoRole::Read)
    };
    for (actor, visibility, grant, action) in all_cases().filter(without_read_grant) {
        assert_ne!(decide(&actor, visibility, grant, action), Allow);
    }
}

#[test]
fn no_write_is_allowed_above_the_granted_role() {
    for (actor, visibility, grant, action) in all_cases() {
        let held = held_grant(actor, grant);
        let needed = WRITE_ACTIONS.iter().find(|(a, _)| *a == action);
        if let Some((_, needed)) = needed {
            if actor != ADMIN && decide(&actor, visibility, grant, action) == Allow {
                assert!(
                    role_permits(held, *needed),
                    "{actor:?} {visibility:?} {action:?}"
                );
            }
        }
    }
}

#[test]
fn anonymous_is_never_allowed_writes() {
    for (actor, visibility, grant, action) in all_cases() {
        let is_write = WRITE_ACTIONS.iter().any(|(a, _)| *a == action);
        if actor == Actor::Anonymous && is_write {
            assert_ne!(
                decide(&actor, visibility, grant, action),
                Allow,
                "{visibility:?}"
            );
        }
    }
}

#[test]
fn more_privilege_never_removes_an_allow() {
    for (visibility, action, _) in SIGNED_IN_TABLE {
        for (i, lower) in GRANTS.iter().enumerate() {
            let allowed = decide(&SIGNED_IN, visibility, *lower, action) == Allow;
            let kept = GRANTS[i..]
                .iter()
                .all(|higher| decide(&SIGNED_IN, visibility, *higher, action) == Allow);
            assert!(
                !allowed || kept,
                "{visibility:?} {action:?} grant {lower:?}"
            );
        }
    }
}

#[test]
fn all_cases_covers_the_cross_product() {
    assert_eq!(all_cases().count(), 600);
}

#[test]
fn decisions_map_to_http_status_and_problem_type() {
    let cases = [
        (Allow, 200, None),
        (Deny, 403, Some("forbidden")),
        (ViewOnly, 403, Some("view-only")),
        (RequestAccessOffered, 403, Some("forbidden")),
        (NotFound, 404, Some("not-found")),
    ];
    for (decision, status, problem) in cases {
        assert_eq!(decision.http_status(), status, "{decision:?}");
        assert_eq!(decision.problem_type(), problem, "{decision:?}");
    }
}

#[test]
fn highest_picks_the_strongest_role_or_none() {
    assert_eq!(highest(std::iter::empty::<RepoRole>()), None);
    assert_eq!(highest([RepoRole::Read]), Some(RepoRole::Read));
    assert_eq!(
        highest([RepoRole::Write, RepoRole::Admin, RepoRole::Read]),
        Some(RepoRole::Admin)
    );
    assert_eq!(
        highest([RepoRole::Write, RepoRole::Write]),
        Some(RepoRole::Write)
    );
}

/// The grant an actor effectively holds: anonymous callers hold none.
fn held_grant(actor: Actor, grant: Option<RepoRole>) -> Option<RepoRole> {
    match actor {
        Actor::Anonymous => None,
        Actor::SignedIn { .. } => grant,
    }
}
