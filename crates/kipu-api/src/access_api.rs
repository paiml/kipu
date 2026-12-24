// SPDX-License-Identifier: Apache-2.0
//! Who holds a role on a repository, over JSON: listing the roles, giving one to an account or a
//! team, and taking one away.
//!
//! Every route needs the right to manage a model's settings, which is the admin role on it. An
//! account is named by its handle and a team by its name. A team belongs to an organization, so
//! only a repository in an organization's namespace can have a team role; in a person's own
//! namespace a team is not found.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::wire_orgs::{AccessInfo, AccessList, RoleRequest};
use kipu_core::RepoRole;
use kipu_meta::{Repo, RepoGrant, Subject};
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::{Auth, Principal};
use crate::orgs::{fold, store_refusal, OrgFailure};
use crate::problem::ProblemKind;
use crate::repo_auth::{authorize, record_audit, Refusal};
use crate::state::AppState;
use crate::validate::FieldError;

const ROLE_MESSAGE: &str = "Type read, write or admin.";
const NO_SUBJECT_DETAIL: &str = "No such account or team to give a role on this model to.";
const OWNER_DETAIL: &str =
    "The owner of a namespace already administers its models. It cannot be given a role.";
const NO_GRANT_DETAIL: &str = "That account or team has no role on this model.";
const UNAUTHENTICATED_DETAIL: &str = "Sign in, or send a valid API token with the request.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/models/{ns}/{name}/access", get(list_route))
        .route(
            "/api/v1/models/{ns}/{name}/access/{kind}/{subject}",
            put(set_route).delete(remove_route),
        )
}

/// The wire word for a subject: `account` or `team`.
fn kind_word(subject: Subject) -> &'static str {
    match subject {
        Subject::Account(_) => "account",
        Subject::Team(_) => "team",
    }
}

/// The wire form of one role on a repository.
fn access_info(grant: &RepoGrant) -> AccessInfo {
    AccessInfo {
        kind: kind_word(grant.subject).to_owned(),
        name: grant.name.clone(),
        role: grant.role.as_str().to_owned(),
    }
}

/// The signed-in caller. Anyone who got past [`authorize`] is signed in, so this only guards the
/// audit detail.
fn signed_in(auth: &Auth) -> Result<&Principal, Refusal> {
    auth.0
        .as_ref()
        .ok_or_else(|| Refusal::new(ProblemKind::Unauthenticated, UNAUTHENTICATED_DETAIL))
}

/// Parse a repository role keyword.
fn parse_role(raw: &str) -> Result<RepoRole, FieldError> {
    raw.parse::<RepoRole>()
        .map_err(|_| FieldError::new("role", ROLE_MESSAGE))
}

/// The subject that `kind` and `name` name on a repository in `namespace`, with the name to show
/// for it. An unknown kind, an unknown account or team, and a team outside an organization
/// namespace are all 404. The owner of a namespace cannot be given a role.
async fn resolve_subject(
    state: &AppState,
    repo: &Repo,
    kind: &str,
    name: &str,
    giving: bool,
) -> Result<(Subject, String), OrgFailure> {
    let missing = || Refusal::new(ProblemKind::NotFound, NO_SUBJECT_DETAIL);
    match kind {
        "account" => {
            let handle = fold(name);
            if giving && handle == repo.namespace {
                return Err(Refusal::new(ProblemKind::InvalidRequest, OWNER_DETAIL).into());
            }
            let account = state
                .meta
                .get_account_by_handle(&handle)
                .await
                .map_err(|err| store_refusal("account lookup", &err))?
                .ok_or_else(missing)?;
            Ok((Subject::Account(account.id), account.handle))
        }
        "team" => {
            let org = state
                .meta
                .get_org(&repo.namespace)
                .await
                .map_err(|err| store_refusal("organization lookup", &err))?
                .ok_or_else(missing)?;
            let team = state
                .meta
                .get_team(org.id, name)
                .await
                .map_err(|err| store_refusal("team lookup", &err))?
                .ok_or_else(missing)?;
            Ok((Subject::Team(team.id), team.name))
        }
        _ => Err(missing().into()),
    }
}

/// The role `subject` holds on `repo` right now, if any.
async fn current_role(
    state: &AppState,
    repo: &Repo,
    subject: Subject,
) -> Result<Option<RepoRole>, OrgFailure> {
    let grants = state
        .meta
        .list_grants(repo.id)
        .await
        .map_err(|err| store_refusal("listing access", &err))?;
    Ok(grants
        .iter()
        .find(|grant| grant.subject == subject)
        .map(|grant| grant.role))
}

/// `GET /api/v1/models/{ns}/{name}/access`: the roles given on the repository.
pub(crate) async fn list_access(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
) -> Result<AccessList, OrgFailure> {
    let repo = authorize(state, auth, namespace, name, Action::ManageSettings).await?;
    let grants = state
        .meta
        .list_grants(repo.id)
        .await
        .map_err(|err| store_refusal("listing access", &err))?;
    Ok(AccessList {
        access: grants.iter().map(access_info).collect(),
    })
}

/// `PUT /api/v1/models/{ns}/{name}/access/{kind}/{subject}`: give or change a role. Setting the
/// role a subject already has changes nothing and records nothing.
pub(crate) async fn set_access(
    state: &AppState,
    auth: &Auth,
    (namespace, name, kind, subject): (&str, &str, &str, &str),
    request: &RoleRequest,
) -> Result<(), OrgFailure> {
    let repo = authorize(state, auth, namespace, name, Action::ManageSettings).await?;
    let principal = signed_in(auth)?;
    let role = parse_role(&request.role)?;
    let (target, label) = resolve_subject(state, &repo, kind, subject, true).await?;
    if current_role(state, &repo, target).await? == Some(role) {
        return Ok(());
    }
    let set = state
        .meta
        .set_grant(repo.id, target, role)
        .await
        .map_err(|err| store_refusal("setting access", &err))?;
    if !set {
        return Err(Refusal::new(ProblemKind::NotFound, NO_SUBJECT_DETAIL).into());
    }
    let detail = json!({"kind": kind_word(target), "name": label, "role": role.as_str()});
    record_audit(state, principal, "model.access_grant", &repo, detail).await;
    Ok(())
}

/// `DELETE /api/v1/models/{ns}/{name}/access/{kind}/{subject}`: take a role away. A subject that
/// has none is a 404, and nothing is recorded.
pub(crate) async fn remove_access(
    state: &AppState,
    auth: &Auth,
    (namespace, name, kind, subject): (&str, &str, &str, &str),
) -> Result<(), OrgFailure> {
    let repo = authorize(state, auth, namespace, name, Action::ManageSettings).await?;
    let principal = signed_in(auth)?;
    let (target, label) = resolve_subject(state, &repo, kind, subject, false).await?;
    let removed = state
        .meta
        .remove_grant(repo.id, target)
        .await
        .map_err(|err| store_refusal("removing access", &err))?;
    if !removed {
        return Err(Refusal::new(ProblemKind::NotFound, NO_GRANT_DETAIL).into());
    }
    let detail = json!({"kind": kind_word(target), "name": label});
    record_audit(state, principal, "model.access_revoke", &repo, detail).await;
    Ok(())
}

async fn list_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match list_access(&state, &auth, (&namespace, &name)).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn set_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, kind, subject)): Path<(String, String, String, String)>,
    ApiJson(request): ApiJson<RoleRequest>,
) -> Response {
    let target = (&namespace[..], &name[..], &kind[..], &subject[..]);
    match set_access(&state, &auth, target, &request).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn remove_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name, kind, subject)): Path<(String, String, String, String)>,
) -> Response {
    let target = (&namespace[..], &name[..], &kind[..], &subject[..]);
    match remove_access(&state, &auth, target).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(&state),
    }
}
