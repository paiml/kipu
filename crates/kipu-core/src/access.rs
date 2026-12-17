// SPDX-License-Identifier: Apache-2.0
//! Repository permission decisions. `decide` is the single source of truth for who may do what.
//!
//! Rules, in order: an instance administrator is always allowed; a caller who cannot see the
//! repository gets `NotFound`; a write or management action needs a grant of the matching role;
//! read paths depend on the repository's visibility.

use crate::role::{RepoRole, Visibility};

/// Who is asking. Anonymous callers never hold a grant, whatever grant they are paired with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    /// No account and no token.
    Anonymous,
    /// An authenticated account.
    SignedIn {
        /// Instance administrators may do everything on every repository.
        instance_admin: bool,
    },
}

/// What the caller wants to do with a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Read the listing entry and the model card.
    ViewCard,
    /// Browse the file tree with names, sizes and digests.
    ViewTree,
    /// Read the revision history.
    ViewHistory,
    /// Fetch file bytes.
    DownloadFile,
    /// Upload new revisions.
    Push,
    /// Edit the model card.
    EditCard,
    /// Create or delete tags.
    ManageTags,
    /// Change settings such as visibility, collaborators and storage binding.
    ManageSettings,
    /// Delete the repository.
    Delete,
    /// Ask for read access to a repository that gates it.
    RequestAccess,
}

/// Outcome of a permission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The action may proceed.
    Allow,
    /// The caller can see the repository but the role does not allow the action (403).
    Deny,
    /// File bytes are refused on a View-only repository without a read grant (403).
    ViewOnly,
    /// The repository is missing or hidden from this caller (404).
    NotFound,
    /// Refused, but the signed-in caller may submit an access request (403).
    RequestAccessOffered,
}

/// The caller as the decision rules see it: anonymous callers hold no grant.
#[derive(Debug, Clone, Copy)]
struct Caller {
    signed_in: bool,
    instance_admin: bool,
    grant: Option<RepoRole>,
}

impl Caller {
    fn new(actor: Actor, grant: Option<RepoRole>) -> Self {
        match actor {
            Actor::Anonymous => Self {
                signed_in: false,
                instance_admin: false,
                grant: None,
            },
            Actor::SignedIn { instance_admin } => Self {
                signed_in: true,
                instance_admin,
                grant,
            },
        }
    }
}

/// Decides whether `actor` may perform `action` on a repository with `visibility`, where `grant`
/// is the highest role the actor holds on it through any path.
#[must_use]
pub fn decide(
    actor: &Actor,
    visibility: Visibility,
    grant: Option<RepoRole>,
    action: Action,
) -> Decision {
    let caller = Caller::new(*actor, grant);
    if caller.instance_admin {
        return Decision::Allow;
    }
    if !sees(visibility, caller) {
        return Decision::NotFound;
    }
    match required_role(action) {
        Some(needed) if role_permits(caller.grant, needed) => Decision::Allow,
        Some(_) => Decision::Deny,
        None => read_decision(visibility, caller, action),
    }
}

/// Highest role among `roles`, or `None` when there are none.
#[must_use]
pub fn highest(roles: impl IntoIterator<Item = RepoRole>) -> Option<RepoRole> {
    roles.into_iter().max()
}

/// Every `(actor, visibility, grant, action)` combination: 3 actors, 5 visibilities, 4 grants
/// and 10 actions, 600 cases in total.
pub fn all_cases() -> impl Iterator<Item = (Actor, Visibility, Option<RepoRole>, Action)> {
    ACTORS.into_iter().flat_map(|actor| {
        VISIBILITIES.into_iter().flat_map(move |visibility| {
            GRANTS.into_iter().flat_map(move |grant| {
                ACTIONS
                    .into_iter()
                    .map(move |action| (actor, visibility, grant, action))
            })
        })
    })
}

const ACTORS: [Actor; 3] = [
    Actor::Anonymous,
    Actor::SignedIn {
        instance_admin: false,
    },
    Actor::SignedIn {
        instance_admin: true,
    },
];

const VISIBILITIES: [Visibility; 5] = [
    Visibility::Public,
    Visibility::ViewOnly,
    Visibility::Internal,
    Visibility::Gated,
    Visibility::Private,
];

const GRANTS: [Option<RepoRole>; 4] = [
    None,
    Some(RepoRole::Read),
    Some(RepoRole::Write),
    Some(RepoRole::Admin),
];

const ACTIONS: [Action; 10] = [
    Action::ViewCard,
    Action::ViewTree,
    Action::ViewHistory,
    Action::DownloadFile,
    Action::Push,
    Action::EditCard,
    Action::ManageTags,
    Action::ManageSettings,
    Action::Delete,
    Action::RequestAccess,
];

impl Decision {
    /// HTTP status for the decision. `Allow` is 200, meaning the request may proceed.
    #[must_use]
    pub fn http_status(self) -> u16 {
        match self {
            Self::Allow => 200,
            Self::Deny | Self::ViewOnly | Self::RequestAccessOffered => 403,
            Self::NotFound => 404,
        }
    }

    /// Problem type slug for a refusal, or `None` when the action is allowed.
    #[must_use]
    pub fn problem_type(self) -> Option<&'static str> {
        match self {
            Self::Allow => None,
            Self::Deny | Self::RequestAccessOffered => Some("forbidden"),
            Self::ViewOnly => Some("view-only"),
            Self::NotFound => Some("not-found"),
        }
    }
}

/// Lowest repository role that unlocks a write or management action; `None` for read paths.
fn required_role(action: Action) -> Option<RepoRole> {
    match action {
        Action::Push | Action::EditCard => Some(RepoRole::Write),
        Action::ManageTags | Action::ManageSettings | Action::Delete => Some(RepoRole::Admin),
        Action::ViewCard
        | Action::ViewTree
        | Action::ViewHistory
        | Action::DownloadFile
        | Action::RequestAccess => None,
    }
}

/// Role capability: whether a held role, if any, reaches the needed role.
fn role_permits(held: Option<RepoRole>, needed: RepoRole) -> bool {
    held.is_some_and(|role| role >= needed)
}

/// Whether the caller can see that the repository exists at all.
fn sees(visibility: Visibility, caller: Caller) -> bool {
    match visibility {
        Visibility::Public | Visibility::ViewOnly | Visibility::Gated => true,
        Visibility::Internal => caller.signed_in,
        Visibility::Private => role_permits(caller.grant, RepoRole::Read),
    }
}

/// Read paths and access requests, which depend on visibility.
fn read_decision(visibility: Visibility, caller: Caller, action: Action) -> Decision {
    match visibility {
        Visibility::Public | Visibility::Internal | Visibility::Private => open_read(action),
        Visibility::ViewOnly => view_only_read(caller, action),
        Visibility::Gated => gated_read(caller, action),
    }
}

/// Public and Internal repositories, and Private ones the caller can see: everything is readable.
fn open_read(action: Action) -> Decision {
    match action {
        Action::ViewCard | Action::ViewTree | Action::ViewHistory | Action::DownloadFile => {
            Decision::Allow
        }
        _ => Decision::Deny,
    }
}

/// View-only: card, tree and history are public, file bytes need a read grant.
fn view_only_read(caller: Caller, action: Action) -> Decision {
    match action {
        Action::ViewCard | Action::ViewTree | Action::ViewHistory => Decision::Allow,
        Action::DownloadFile if role_permits(caller.grant, RepoRole::Read) => Decision::Allow,
        Action::DownloadFile => Decision::ViewOnly,
        _ => Decision::Deny,
    }
}

/// Gated: only the card is public. The tree, the history and file bytes need a read grant, because
/// a commit message or a revision's file list can reveal what the tree hides. Signed-in callers
/// without a grant may request access.
fn gated_read(caller: Caller, action: Action) -> Decision {
    let reads = role_permits(caller.grant, RepoRole::Read);
    match action {
        Action::ViewCard => Decision::Allow,
        Action::ViewTree | Action::ViewHistory | Action::DownloadFile if reads => Decision::Allow,
        Action::RequestAccess if caller.signed_in && !reads => Decision::RequestAccessOffered,
        _ => Decision::Deny,
    }
}

#[cfg(test)]
mod tests;
