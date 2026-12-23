// SPDX-License-Identifier: Apache-2.0
//! Teams of an organization over JSON: listing and creating teams, deleting them, and who is on
//! them.
//!
//! Reading the teams takes membership of the organization. Creating and deleting teams and adding
//! or removing other people takes the right to manage teams, which maintainers and owners hold. A
//! member may always take themself off a team. A team belongs to one organization, and an account
//! can join it only while it is a member of that organization.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Extension, Json, Router};
use kipu_core::org_access::OrgAction;
use kipu_core::wire_orgs::{CreateTeamRequest, MemberInfo, MemberList, TeamInfo, TeamList};
use kipu_meta::{MetaError, Team};
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::Auth;
use crate::orgs::{
    find_member, fold, org_audit, org_for, store_refusal, OrgCaller, OrgFailure, ADMIN_SCOPE,
    READ_SCOPE,
};
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::state::AppState;
use crate::validate::FieldError;

const MAX_TEAM_NAME: usize = 39;
const TEAM_NAME_MESSAGE: &str =
    "Use 1 to 39 letters a to z, digits or hyphens, starting with a letter or digit.";
const NO_TEAM_DETAIL: &str = "No such team in this organization.";
const TEAM_TAKEN_DETAIL: &str = "A team with that name already exists in this organization.";
const NOT_ON_TEAM_DETAIL: &str = "That account is not on this team.";
const NO_MEMBER_DETAIL: &str = "No such member of this organization.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/orgs/{org}/teams",
            get(list_route).post(create_route),
        )
        .route("/api/v1/orgs/{org}/teams/{team}", delete(delete_route))
        .route(
            "/api/v1/orgs/{org}/teams/{team}/members",
            get(members_route),
        )
        .route(
            "/api/v1/orgs/{org}/teams/{team}/members/{handle}",
            put(add_route).delete(remove_route),
        )
}

/// A team name of 1 to 39 characters: lowercase letters, digits and hyphens, starting with a
/// letter or a digit.
pub(crate) fn team_name(raw: &str) -> Result<String, FieldError> {
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let valid = (1..=MAX_TEAM_NAME).contains(&raw.len())
        && raw.bytes().all(allowed)
        && raw.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit());
    if valid {
        Ok(raw.to_owned())
    } else {
        Err(FieldError::new("name", TEAM_NAME_MESSAGE))
    }
}

/// The wire form of a team.
fn team_info(team: &Team) -> TeamInfo {
    TeamInfo {
        name: team.name.clone(),
        members: team.members,
    }
}

/// The team `name` of the caller's organization, or the 404 when there is none.
async fn team_of(state: &AppState, caller: &OrgCaller, name: &str) -> Result<Team, OrgFailure> {
    state
        .meta
        .get_team(caller.org.id, name)
        .await
        .map_err(|err| store_refusal("team lookup", &err))?
        .ok_or_else(|| Refusal::new(ProblemKind::NotFound, NO_TEAM_DETAIL).into())
}

/// The refusal for a failed team insert: a name in use is a 409.
fn create_refusal(err: &MetaError) -> OrgFailure {
    match err {
        MetaError::NameTaken => Refusal::new(ProblemKind::NameTaken, TEAM_TAKEN_DETAIL).into(),
        other => store_refusal("creating a team", other).into(),
    }
}

/// `GET /api/v1/orgs/{org}/teams`: the teams, for members.
pub(crate) async fn list_teams(
    state: &AppState,
    auth: &Auth,
    org: &str,
) -> Result<TeamList, OrgFailure> {
    let caller = org_for(state, auth, org, READ_SCOPE).await?;
    caller.require(OrgAction::ViewInside)?;
    let teams = state
        .meta
        .list_teams(caller.org.id)
        .await
        .map_err(|err| store_refusal("listing teams", &err))?;
    Ok(TeamList {
        teams: teams.iter().map(team_info).collect(),
    })
}

/// `POST /api/v1/orgs/{org}/teams`: create a team. Needs the right to manage teams.
pub(crate) async fn create_team(
    state: &AppState,
    auth: &Auth,
    org: &str,
    raw_name: &str,
) -> Result<TeamInfo, OrgFailure> {
    let caller = org_for(state, auth, org, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::ManageTeams)?.clone();
    let name = team_name(raw_name)?;
    let team = state
        .meta
        .create_team(caller.org.id, &name)
        .await
        .map_err(|err| create_refusal(&err))?;
    let detail = json!({"team": name});
    org_audit(
        state,
        &principal,
        "team.create",
        caller.org.handle.clone(),
        detail,
    )
    .await;
    Ok(team_info(&team))
}

/// `DELETE /api/v1/orgs/{org}/teams/{team}`: delete a team with its members and grants.
pub(crate) async fn delete_team(
    state: &AppState,
    auth: &Auth,
    (org, name): (&str, &str),
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, org, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::ManageTeams)?.clone();
    let team = team_of(state, &caller, name).await?;
    let removed = state
        .meta
        .delete_team(team.id)
        .await
        .map_err(|err| store_refusal("deleting a team", &err))?;
    if !removed {
        return Err(Refusal::new(ProblemKind::NotFound, NO_TEAM_DETAIL).into());
    }
    let detail = json!({"team": team.name});
    org_audit(
        state,
        &principal,
        "team.delete",
        caller.org.handle.clone(),
        detail,
    )
    .await;
    Ok(())
}

/// `GET /api/v1/orgs/{org}/teams/{team}/members`: who is on the team, for members of the
/// organization. The role is not part of a team membership, so it is `null`.
pub(crate) async fn team_members(
    state: &AppState,
    auth: &Auth,
    (org, name): (&str, &str),
) -> Result<MemberList, OrgFailure> {
    let caller = org_for(state, auth, org, READ_SCOPE).await?;
    caller.require(OrgAction::ViewInside)?;
    let team = team_of(state, &caller, name).await?;
    let rows = state
        .meta
        .list_team_members(team.id)
        .await
        .map_err(|err| store_refusal("listing team members", &err))?;
    let members = rows
        .into_iter()
        .map(|(handle, display_name)| MemberInfo {
            handle,
            display_name,
            role: None,
        })
        .collect();
    Ok(MemberList { members })
}

/// `PUT /api/v1/orgs/{org}/teams/{team}/members/{handle}`: put a member of the organization on the
/// team. Adding someone who is already on it changes nothing and records nothing.
pub(crate) async fn add_team_member(
    state: &AppState,
    auth: &Auth,
    (org, name, handle): (&str, &str, &str),
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, org, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::ManageTeams)?.clone();
    let team = team_of(state, &caller, name).await?;
    let member = find_member(state, &caller.org, handle).await?;
    if on_team(state, team.id, &member.handle).await? {
        return Ok(());
    }
    let added = state
        .meta
        .add_team_member(team.id, member.account_id)
        .await
        .map_err(|err| store_refusal("adding a team member", &err))?;
    if !added {
        return Err(Refusal::new(ProblemKind::NotFound, NO_MEMBER_DETAIL).into());
    }
    let detail = json!({"team": team.name, "member": member.handle});
    org_audit(
        state,
        &principal,
        "team.member_add",
        caller.org.handle.clone(),
        detail,
    )
    .await;
    Ok(())
}

/// Whether the account with `handle` is on the team `team_id`.
async fn on_team(
    state: &AppState,
    team_id: kipu_core::EntityId,
    handle: &str,
) -> Result<bool, OrgFailure> {
    let rows = state
        .meta
        .list_team_members(team_id)
        .await
        .map_err(|err| store_refusal("listing team members", &err))?;
    Ok(rows.iter().any(|(name, _)| name == handle))
}

/// `DELETE /api/v1/orgs/{org}/teams/{team}/members/{handle}`: take a member off the team. Anyone
/// may take themself off; taking off someone else needs the right to manage teams.
pub(crate) async fn remove_team_member(
    state: &AppState,
    auth: &Auth,
    (org, name, handle): (&str, &str, &str),
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, org, ADMIN_SCOPE).await?;
    let principal = caller.signed_in()?.clone();
    let leaving = fold(handle) == principal.account.handle;
    let needed = if leaving {
        OrgAction::ViewInside
    } else {
        OrgAction::ManageTeams
    };
    caller.require(needed)?;
    let team = team_of(state, &caller, name).await?;
    let member = find_member(state, &caller.org, handle).await?;
    let removed = state
        .meta
        .remove_team_member(team.id, member.account_id)
        .await
        .map_err(|err| store_refusal("removing a team member", &err))?;
    if !removed {
        return Err(Refusal::new(ProblemKind::NotFound, NOT_ON_TEAM_DETAIL).into());
    }
    let detail = json!({"team": team.name, "member": member.handle});
    org_audit(
        state,
        &principal,
        "team.member_remove",
        caller.org.handle.clone(),
        detail,
    )
    .await;
    Ok(())
}

async fn list_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    match list_teams(&state, &auth, &org).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn create_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
    ApiJson(request): ApiJson<CreateTeamRequest>,
) -> Response {
    match create_team(&state, &auth, &org, &request.name).await {
        Ok(team) => (StatusCode::CREATED, Json(team)).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn delete_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, name)): Path<(String, String)>,
) -> Response {
    match delete_team(&state, &auth, (&org, &name)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn members_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, name)): Path<(String, String)>,
) -> Response {
    match team_members(&state, &auth, (&org, &name)).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn add_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, name, handle)): Path<(String, String, String)>,
) -> Response {
    match add_team_member(&state, &auth, (&org, &name, &handle)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn remove_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, name, handle)): Path<(String, String, String)>,
) -> Response {
    match remove_team_member(&state, &auth, (&org, &name, &handle)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(&state),
    }
}
