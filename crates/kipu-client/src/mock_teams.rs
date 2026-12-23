// SPDX-License-Identifier: Apache-2.0
//! The team and model-access routes of the mock server.

use std::collections::BTreeSet;
use std::str::FromStr;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use kipu_core::wire_orgs::{
    AccessInfo, AccessList, CreateTeamRequest, MemberInfo, MemberList, RoleRequest, TeamInfo,
    TeamList,
};
use kipu_core::RepoRole;

use crate::mock_orgs::{
    caller_role, forbidden, invalid, manages, missing, taken, CALLER, KNOWN_ACCOUNTS,
};
use crate::mock_server::{lock, MockState, Shared};

/// Longest team name, in characters.
const MAX_TEAM_CHARS: usize = 39;

/// A team name: 1 to 39 characters of `a-z`, `0-9` and `-`, starting with a letter or digit.
fn valid_team_name(name: &str) -> bool {
    let first_ok = name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    first_ok
        && name.chars().count() <= MAX_TEAM_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

pub(crate) async fn list_teams(State(shared): State<Shared>, Path(org): Path<String>) -> Response {
    let state = lock(&shared);
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    if caller_role(record).is_none() {
        return forbidden();
    }
    let teams = record
        .teams
        .iter()
        .map(|(name, members)| TeamInfo {
            name: name.clone(),
            members: members.len() as u64,
        })
        .collect();
    Json(TeamList { teams }).into_response()
}

pub(crate) async fn create_team(
    State(shared): State<Shared>,
    Path(org): Path<String>,
    Json(body): Json<CreateTeamRequest>,
) -> Response {
    if !valid_team_name(&body.name) {
        return invalid("the team name is not allowed");
    }
    let mut state = lock(&shared);
    let Some(record) = state.orgs.orgs.get_mut(&org) else {
        return missing("no such organization");
    };
    if !manages(caller_role(record)) {
        return forbidden();
    }
    if record.teams.contains_key(&body.name) {
        return taken("the team name is already used");
    }
    record.teams.insert(body.name.clone(), BTreeSet::new());
    let team = TeamInfo {
        name: body.name,
        members: 0,
    };
    (StatusCode::CREATED, Json(team)).into_response()
}

pub(crate) async fn delete_team(
    State(shared): State<Shared>,
    Path((org, team)): Path<(String, String)>,
) -> Response {
    let mut state = lock(&shared);
    let Some(record) = state.orgs.orgs.get_mut(&org) else {
        return missing("no such organization");
    };
    if !manages(caller_role(record)) {
        return forbidden();
    }
    if record.teams.remove(&team).is_none() {
        return missing("no such team");
    }
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn team_members(
    State(shared): State<Shared>,
    Path((org, team)): Path<(String, String)>,
) -> Response {
    let state = lock(&shared);
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    if caller_role(record).is_none() {
        return forbidden();
    }
    let Some(members) = record.teams.get(&team) else {
        return missing("no such team");
    };
    let members = members
        .iter()
        .map(|handle| MemberInfo {
            handle: handle.clone(),
            display_name: handle.clone(),
            role: None,
        })
        .collect();
    Json(MemberList { members }).into_response()
}

/// The members of a team whose membership the caller may change, or the refusal. `handle` must
/// belong to the organization.
fn managed_team<'a>(
    state: &'a mut MockState,
    (org, team, handle): (&str, &str, &str),
) -> Result<&'a mut BTreeSet<String>, Response> {
    let record = state
        .orgs
        .orgs
        .get_mut(org)
        .ok_or_else(|| missing("no such organization"))?;
    if !manages(caller_role(record)) {
        return Err(forbidden());
    }
    if !record.members.contains_key(handle) {
        return Err(missing("not a member of the organization"));
    }
    record
        .teams
        .get_mut(team)
        .ok_or_else(|| missing("no such team"))
}

pub(crate) async fn add_team_member(
    State(shared): State<Shared>,
    Path((org, team, handle)): Path<(String, String, String)>,
) -> Response {
    match managed_team(&mut lock(&shared), (&org, &team, &handle)) {
        Ok(members) => {
            members.insert(handle);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(refusal) => refusal,
    }
}

pub(crate) async fn remove_team_member(
    State(shared): State<Shared>,
    Path((org, team, handle)): Path<(String, String, String)>,
) -> Response {
    match managed_team(&mut lock(&shared), (&org, &team, &handle)) {
        Ok(members) => {
            members.remove(&handle);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(refusal) => refusal,
    }
}

/// Whether the caller may change roles on a repository: its owner, or a manager of the
/// organization that owns it.
fn may_manage_repo(state: &MockState, namespace: &str) -> bool {
    namespace == CALLER || manages(state.orgs.orgs.get(namespace).and_then(caller_role))
}

pub(crate) async fn model_access(
    State(shared): State<Shared>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    let state = lock(&shared);
    let key = (namespace.clone(), name.clone());
    if !state.models.contains_key(&key) {
        return missing("no such model");
    }
    if !may_manage_repo(&state, &namespace) {
        return forbidden();
    }
    let access = state
        .orgs
        .access
        .get(&key)
        .into_iter()
        .flatten()
        .map(|((kind, subject), role)| AccessInfo {
            kind: kind.clone(),
            name: subject.clone(),
            role: role.clone(),
        })
        .collect();
    Json(AccessList { access }).into_response()
}

pub(crate) async fn grant_access(
    State(shared): State<Shared>,
    Path((namespace, name, kind, subject)): Path<(String, String, String, String)>,
    Json(body): Json<RoleRequest>,
) -> Response {
    if kind != "account" && kind != "team" {
        return invalid("the kind is account or team");
    }
    let Ok(role) = RepoRole::from_str(&body.role) else {
        return invalid("the role is not one of read, write or admin");
    };
    let mut guard = lock(&shared);
    let state: &mut MockState = &mut guard;
    let key = (namespace.clone(), name);
    if !state.models.contains_key(&key) {
        return missing("no such model");
    }
    if !may_manage_repo(state, &namespace) {
        return forbidden();
    }
    if !subject_exists(state, &namespace, &kind, &subject) {
        return missing("no such account or team");
    }
    let roles = state.orgs.access.entry(key).or_default();
    roles.insert((kind, subject), role.as_str().to_owned());
    StatusCode::NO_CONTENT.into_response()
}

/// Whether `subject` is an account, or a team of the organization `namespace`.
fn subject_exists(state: &MockState, namespace: &str, kind: &str, subject: &str) -> bool {
    match kind {
        "account" => KNOWN_ACCOUNTS.contains(&subject),
        _ => state
            .orgs
            .orgs
            .get(namespace)
            .is_some_and(|record| record.teams.contains_key(subject)),
    }
}

pub(crate) async fn revoke_access(
    State(shared): State<Shared>,
    Path((namespace, name, kind, subject)): Path<(String, String, String, String)>,
) -> Response {
    let mut guard = lock(&shared);
    let state: &mut MockState = &mut guard;
    let key = (namespace.clone(), name);
    if !state.models.contains_key(&key) {
        return missing("no such model");
    }
    if !may_manage_repo(state, &namespace) {
        return forbidden();
    }
    let removed = state
        .orgs
        .access
        .get_mut(&key)
        .and_then(|roles| roles.remove(&(kind, subject)));
    match removed {
        Some(_) => StatusCode::NO_CONTENT.into_response(),
        None => missing("no such access"),
    }
}

/// The team and model-access routes of the mock.
pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/v1/orgs/{org}/teams",
            get(list_teams).post(create_team),
        )
        .route("/api/v1/orgs/{org}/teams/{team}", delete(delete_team))
        .route("/api/v1/orgs/{org}/teams/{team}/members", get(team_members))
        .route(
            "/api/v1/orgs/{org}/teams/{team}/members/{handle}",
            put(add_team_member).delete(remove_team_member),
        )
        .route("/api/v1/models/{ns}/{name}/access", get(model_access))
        .route(
            "/api/v1/models/{ns}/{name}/access/{kind}/{subject}",
            put(grant_access).delete(revoke_access),
        )
}
