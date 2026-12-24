// SPDX-License-Identifier: Apache-2.0
//! The set of repositories a caller may list, stated for the store. [`audience_of`] mirrors
//! [`crate::models::can_see`]: the store applies the same rule in its queries, so totals, counts
//! and pages never speak of a repository the caller may not see.

use kipu_core::access::Action;
use kipu_core::org_access::implied_repo_role;
use kipu_core::RepoRole;
use kipu_meta::Audience;

use crate::auth::{Auth, Credential, Principal};
use crate::repo_auth::token_permits;

/// Which repositories the caller may see in a list, or `None` when the caller may see none.
///
/// A signed-out caller sees public, view-only and gated repositories. A signed-in caller also
/// sees internal ones. Private repositories are seen by whoever holds a role on them, which
/// includes the owner of the namespace. An instance administrator sees everything. An API token
/// is limited to its namespaces and needs a scope that covers reading; without one, `None`.
#[must_use]
pub(crate) fn audience_of(auth: &Auth) -> Option<Audience> {
    let Some(principal) = auth.0.as_ref() else {
        return Some(Audience::default());
    };
    Some(Audience {
        everything: principal.account.instance_admin,
        signed_in: true,
        namespaces: owned_namespaces(principal),
        repos: principal.grants.repos.keys().cloned().collect(),
        only_namespaces: token_namespaces(principal)?,
    })
}

/// The namespaces whose repositories `principal` administers: its own handle, and every
/// organization it owns. These are the namespaces for which `owns_namespace` holds.
fn owned_namespaces(principal: &Principal) -> Vec<String> {
    let owned_orgs = principal
        .grants
        .orgs
        .iter()
        .filter(|(_, role)| implied_repo_role(**role) == Some(RepoRole::Admin))
        .map(|(namespace, _)| namespace.clone());
    std::iter::once(principal.account.handle.clone())
        .chain(owned_orgs)
        .collect()
}

/// The namespaces a token is limited to, empty when it is not limited. `None` when the token
/// lacks a scope that covers reading. The scope rule is the one `token_permits` applies; the
/// namespace it checks is always one the token holds, or the empty name when it holds none, so
/// only the scope can refuse here.
fn token_namespaces(principal: &Principal) -> Option<Vec<String>> {
    let Credential::Token { namespaces, .. } = &principal.credential else {
        return Some(Vec::new());
    };
    let probe = namespaces.first().map_or("", String::as_str);
    token_permits(principal, probe, Action::ViewCard).ok()?;
    Some(namespaces.clone())
}
