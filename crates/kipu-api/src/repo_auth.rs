// SPDX-License-Identifier: Apache-2.0
//! Who may do what to a repository: loads it, asks `kipu_core::access::decide`, and applies the
//! limits of an API token on top (its scopes and the namespaces it is restricted to).
//!
//! A repository the caller cannot see is answered exactly like one that does not exist. A role
//! comes from owning the namespace, from owning the organization the namespace belongs to, or from
//! a grant to the account or one of its teams. The highest one applies.

use axum::response::{IntoResponse, Response};
use kipu_core::access::{decide, highest, Action, Actor, Decision};
use kipu_core::org_access::implied_repo_role;
use kipu_core::RepoRole;
use kipu_meta::{MetaError, Repo, RepoState};

use crate::auth::{Auth, Credential, Principal};
use crate::problem::{Problem, ProblemKind};
use crate::settings::audit;
use crate::state::AppState;

const NOT_FOUND_DETAIL: &str = "No such model, or you cannot see it.";
const UNAUTHENTICATED_DETAIL: &str = "Sign in, or send a valid API token with the request.";
const DENIED_DETAIL: &str = "Your role on this model does not allow that.";
const VIEW_ONLY_DETAIL: &str = "This model is View-only: file bytes are not available.";
const SCOPE_DETAIL: &str = "This API token does not have the scope that this action needs.";
const NAMESPACE_DETAIL: &str = "This API token is not valid for that namespace.";
const INTERNAL_DETAIL: &str = "The request could not be completed. Try again later.";

/// Why a repository request was refused, before it is rendered for a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// The problem type.
    pub kind: ProblemKind,
    /// Human-readable detail.
    pub detail: &'static str,
}

impl Refusal {
    pub(crate) const fn new(kind: ProblemKind, detail: &'static str) -> Self {
        Self { kind, detail }
    }

    /// The JSON problem response for an API client.
    pub(crate) fn into_api(self, state: &AppState) -> Response {
        api_problem(state, self.kind, self.detail)
    }

    /// An unexpected store failure.
    pub(crate) fn internal() -> Self {
        Self::new(ProblemKind::Internal, INTERNAL_DETAIL)
    }
}

/// A JSON problem response with a fresh request id.
pub(crate) fn api_problem(
    state: &AppState,
    kind: ProblemKind,
    detail: impl Into<String>,
) -> Response {
    Problem::new(&state.config.server.base_url, kind, detail).into_response()
}

/// The 500 response for a failed store call, after logging what failed.
pub(crate) fn store_failed(state: &AppState, what: &str, err: &MetaError) -> Response {
    tracing::error!(error = %err, "{what} failed");
    Refusal::internal().into_api(state)
}

/// Record an audit event for `action` on `repo`; the detail is a JSON object. A failure to write
/// the event is logged and does not undo the action.
pub(crate) async fn record_audit(
    state: &AppState,
    principal: &Principal,
    action: &str,
    repo: &Repo,
    detail: serde_json::Value,
) {
    let target = format!("{}/{}", repo.namespace, repo.name);
    let actor = principal.account.id.to_string();
    if let Err(err) = audit(state, &actor, action, target, detail.to_string()).await {
        tracing::error!(error = %err, action, "writing an audit event failed");
    }
}

/// The decision actor for a request.
pub(crate) fn actor_of(auth: &Auth) -> Actor {
    match &auth.0 {
        None => Actor::Anonymous,
        Some(principal) => Actor::SignedIn {
            instance_admin: principal.account.instance_admin,
        },
    }
}

/// The highest role the caller holds on `repo`, through any path.
pub(crate) fn grant_of(auth: &Auth, repo: &Repo) -> Option<RepoRole> {
    auth.0
        .as_ref()
        .and_then(|principal| role_on(principal, repo))
}

/// The highest role `principal` holds on `repo`: from its namespace or from a grant.
pub(crate) fn role_on(principal: &Principal, repo: &Repo) -> Option<RepoRole> {
    let granted = principal.grants.repos.get(&repo.id.to_string()).copied();
    let owned = owns_namespace(principal, &repo.namespace).then_some(RepoRole::Admin);
    highest(granted.into_iter().chain(owned))
}

/// Whether `principal` administers every repository in `namespace`: it is their own handle, or an
/// organization they own.
pub(crate) fn owns_namespace(principal: &Principal, namespace: &str) -> bool {
    let through_org = principal
        .grants
        .orgs
        .get(namespace)
        .and_then(|role| implied_repo_role(*role));
    principal.account.handle == namespace || through_org == Some(RepoRole::Admin)
}

/// The token scope that `action` needs.
pub(crate) fn required_scope(action: Action) -> &'static str {
    match action {
        Action::ViewCard | Action::ViewTree | Action::ViewHistory | Action::DownloadFile => {
            "models:read"
        }
        Action::Push | Action::EditCard | Action::ManageTags => "models:write",
        Action::ManageSettings | Action::Delete | Action::RequestAccess => "models:admin",
    }
}

/// Load an active repository and check that the caller may perform `action` on it.
pub(crate) async fn authorize(
    state: &AppState,
    auth: &Auth,
    namespace: &str,
    name: &str,
    action: Action,
) -> Result<Repo, Refusal> {
    let repo = state
        .meta
        .get_repo(namespace, name)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "repository lookup failed");
            Refusal::internal()
        })?
        .filter(|repo| repo.state == RepoState::Active)
        .ok_or(Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL))?;
    check_repo(auth, &repo, action)?;
    Ok(repo)
}

/// Check that the caller may perform `action` on a repository that is already loaded.
pub(crate) fn check_repo(auth: &Auth, repo: &Repo, action: Action) -> Result<(), Refusal> {
    let decision = decide(
        &actor_of(auth),
        repo.visibility,
        grant_of(auth, repo),
        action,
    );
    refuse_unless_allowed(decision, auth)?;
    check_token_limits(auth.0.as_ref(), repo, action)
}

/// Map a decision other than `Allow` to its refusal. An anonymous caller who is merely denied
/// is asked to sign in.
fn refuse_unless_allowed(decision: Decision, auth: &Auth) -> Result<(), Refusal> {
    match decision {
        Decision::Allow => Ok(()),
        Decision::NotFound => Err(Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL)),
        Decision::ViewOnly => Err(Refusal::new(ProblemKind::ViewOnly, VIEW_ONLY_DETAIL)),
        Decision::Deny | Decision::RequestAccessOffered if auth.0.is_none() => Err(Refusal::new(
            ProblemKind::Unauthenticated,
            UNAUTHENTICATED_DETAIL,
        )),
        Decision::Deny | Decision::RequestAccessOffered => {
            Err(Refusal::new(ProblemKind::Forbidden, DENIED_DETAIL))
        }
    }
}

/// Model scopes from weakest to strongest; each one includes the ones before it.
const MODEL_SCOPES: [&str; 3] = ["models:read", "models:write", "models:admin"];

/// Whether any granted scope is `required` or a stronger model scope.
fn scope_covers(granted: &[String], required: &str) -> bool {
    let need = MODEL_SCOPES.iter().position(|s| *s == required);
    granted.iter().any(|scope| {
        let have = MODEL_SCOPES.iter().position(|s| s == scope);
        match (have, need) {
            (Some(have), Some(need)) => have >= need,
            _ => scope == required,
        }
    })
}

/// An API token needs the scope for the action and, when restricted, the repository's namespace.
fn check_token_limits(
    principal: Option<&Principal>,
    repo: &Repo,
    action: Action,
) -> Result<(), Refusal> {
    match principal {
        Some(principal) => token_permits(principal, &repo.namespace, action),
        None => Ok(()),
    }
}

/// The limits an API token carries: the scope for `action`, and its namespace restriction. A
/// browser session has neither limit.
pub(crate) fn token_permits(
    principal: &Principal,
    namespace: &str,
    action: Action,
) -> Result<(), Refusal> {
    let Credential::Token { scopes, namespaces } = &principal.credential else {
        return Ok(());
    };
    if !scope_covers(scopes, required_scope(action)) {
        return Err(Refusal::new(ProblemKind::Forbidden, SCOPE_DETAIL));
    }
    if !namespaces.is_empty() && !namespaces.iter().any(|n| n == namespace) {
        return Err(Refusal::new(ProblemKind::Forbidden, NAMESPACE_DETAIL));
    }
    Ok(())
}
