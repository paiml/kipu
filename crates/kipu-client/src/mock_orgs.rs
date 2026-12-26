// SPDX-License-Identifier: Apache-2.0
//! Mock handlers for organizations, members and invitations. The mock
//! account is `alice`, who owns every organization she creates. `bob` and `carol` exist and can
//! be invited.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use kipu_core::names::normalize_namespace;
use kipu_core::wire_orgs::{
    CreateOrgRequest, InvitationInfo, InvitationList, InviteRequest, MemberInfo, MemberList,
    OrgInfo, OrgList, RoleRequest, UpdateOrgRequest,
};
use kipu_core::OrgRole;

use crate::mock_server::{lock, problem, MockState, Shared, NOW};
use crate::mock_teams;

/// The account the mock answers as.
pub(crate) const CALLER: &str = "alice";
/// Accounts that exist and may be invited or granted access.
pub(crate) const KNOWN_ACCOUNTS: [&str; 3] = ["alice", "bob", "carol"];
/// Longest display name, in characters.
const MAX_NAME_CHARS: usize = 100;
/// Longest website address, in characters.
const MAX_WEBSITE_CHARS: usize = 200;

/// Organizations, invitations and repository roles held by the mock.
#[derive(Debug, Default)]
pub(crate) struct OrgState {
    pub(crate) orgs: BTreeMap<String, Org>,
    invitations: BTreeMap<(String, String), InvitationInfo>,
    /// Roles per repository, keyed by `(kind, subject)`: `account` sorts before `team`.
    pub(crate) access: BTreeMap<(String, String), BTreeMap<(String, String), String>>,
}

/// One organization: its profile, its members and its teams.
#[derive(Debug, Default)]
pub(crate) struct Org {
    display_name: String,
    description: Option<String>,
    website: Option<String>,
    /// Role by account handle.
    pub(crate) members: BTreeMap<String, String>,
    /// Member handles by team name.
    pub(crate) teams: BTreeMap<String, BTreeSet<String>>,
}

/// The caller's role in an organization, `None` when they are not a member.
pub(crate) fn caller_role(org: &Org) -> Option<&str> {
    org.members.get(CALLER).map(String::as_str)
}

/// Whether a role may change the profile, members, invitations and teams.
pub(crate) fn manages(role: Option<&str>) -> bool {
    matches!(role, Some("owner" | "maintainer"))
}

fn info(handle: &str, org: &Org) -> OrgInfo {
    OrgInfo {
        handle: handle.to_owned(),
        display_name: Some(org.display_name.clone()),
        description: org.description.clone(),
        website: org.website.clone(),
        role: caller_role(org).map(str::to_owned),
        require_signatures: false,
        created_at: NOW.to_owned(),
    }
}

pub(crate) fn missing(detail: &str) -> Response {
    problem(StatusCode::NOT_FOUND, "not-found", detail)
}

pub(crate) fn forbidden() -> Response {
    problem(StatusCode::FORBIDDEN, "forbidden", "not allowed for you")
}

pub(crate) fn invalid(detail: &str) -> Response {
    problem(StatusCode::BAD_REQUEST, "invalid-request", detail)
}

pub(crate) fn taken(detail: &str) -> Response {
    problem(StatusCode::CONFLICT, "name-taken", detail)
}

/// A display name of 1 to 100 characters without control characters.
fn valid_display_name(name: &str) -> bool {
    let length = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&length) && !name.chars().any(char::is_control)
}

/// An empty website (which removes it) or an http or https address of at most 200 characters.
fn valid_website(url: &str) -> bool {
    url.is_empty()
        || ((url.starts_with("http://") || url.starts_with("https://"))
            && url.chars().count() <= MAX_WEBSITE_CHARS)
}

fn owners(org: &Org) -> usize {
    org.members.values().filter(|role| *role == "owner").count()
}

/// Whether removing or demoting `handle` would leave the organization without an owner.
fn is_last_owner(org: &Org, handle: &str) -> bool {
    org.members.get(handle).is_some_and(|role| role == "owner") && owners(org) == 1
}

fn org_role_ok(role: &str) -> bool {
    OrgRole::from_str(role).is_ok()
}

pub(crate) async fn list_orgs(State(shared): State<Shared>) -> Json<OrgList> {
    let state = lock(&shared);
    let orgs = state
        .orgs
        .orgs
        .iter()
        .filter(|(_, org)| caller_role(org).is_some())
        .map(|(handle, org)| info(handle, org))
        .collect();
    Json(OrgList { orgs })
}

pub(crate) async fn create_org(
    State(shared): State<Shared>,
    Json(body): Json<CreateOrgRequest>,
) -> Response {
    let Ok(handle) = normalize_namespace(&body.handle) else {
        return invalid("the handle is not allowed");
    };
    let mut state = lock(&shared);
    if state.orgs.orgs.contains_key(&handle) {
        return taken("the handle is already used");
    }
    let display_name = body
        .display_name
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| handle.clone());
    let mut org = Org {
        display_name,
        ..Org::default()
    };
    org.members.insert(CALLER.to_owned(), "owner".to_owned());
    let answer = info(&handle, &org);
    state.orgs.orgs.insert(handle, org);
    (StatusCode::CREATED, Json(answer)).into_response()
}

pub(crate) async fn get_org(State(shared): State<Shared>, Path(org): Path<String>) -> Response {
    match lock(&shared).orgs.orgs.get(&org) {
        Some(record) => Json(info(&org, record)).into_response(),
        None => missing("no such organization"),
    }
}

/// Apply the fields that were sent, or say which one the server would refuse.
fn apply_update(record: &mut Org, body: UpdateOrgRequest) -> Result<(), &'static str> {
    if let Some(name) = body.display_name {
        if !valid_display_name(&name) {
            return Err("the display name must be 1 to 100 characters");
        }
        record.display_name = name;
    }
    if let Some(website) = body.website {
        if !valid_website(&website) {
            return Err("the website must be an http or https address");
        }
        record.website = (!website.is_empty()).then_some(website);
    }
    if let Some(description) = body.description {
        record.description = (!description.is_empty()).then_some(description);
    }
    Ok(())
}

pub(crate) async fn update_org(
    State(shared): State<Shared>,
    Path(org): Path<String>,
    Json(body): Json<UpdateOrgRequest>,
) -> Response {
    let mut state = lock(&shared);
    let Some(record) = state.orgs.orgs.get_mut(&org) else {
        return missing("no such organization");
    };
    if !manages(caller_role(record)) {
        return forbidden();
    }
    if let Err(message) = apply_update(record, body) {
        return invalid(message);
    }
    Json(info(&org, record)).into_response()
}

pub(crate) async fn delete_org(State(shared): State<Shared>, Path(org): Path<String>) -> Response {
    let mut guard = lock(&shared);
    let state: &mut MockState = &mut guard;
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    if caller_role(record) != Some("owner") {
        return forbidden();
    }
    let has_models = state
        .models
        .keys()
        .chain(state.deleted.keys())
        .any(|(namespace, _)| *namespace == org);
    if has_models {
        return taken("the organization still has models");
    }
    state.orgs.orgs.remove(&org);
    state.orgs.invitations.retain(|(name, _), _| *name != org);
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn list_members(
    State(shared): State<Shared>,
    Path(org): Path<String>,
) -> Response {
    let state = lock(&shared);
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    if caller_role(record).is_none() {
        return forbidden();
    }
    let members = record
        .members
        .iter()
        .map(|(handle, role)| MemberInfo {
            handle: handle.clone(),
            display_name: handle.clone(),
            role: Some(role.clone()),
        })
        .collect();
    Json(MemberList { members }).into_response()
}

pub(crate) async fn set_member_role(
    State(shared): State<Shared>,
    Path((org, handle)): Path<(String, String)>,
    Json(body): Json<RoleRequest>,
) -> Response {
    if !org_role_ok(&body.role) {
        return invalid("the role is not one of owner, maintainer or member");
    }
    let mut state = lock(&shared);
    let Some(record) = state.orgs.orgs.get_mut(&org) else {
        return missing("no such organization");
    };
    if caller_role(record) != Some("owner") {
        return forbidden();
    }
    if !record.members.contains_key(&handle) {
        return missing("not a member");
    }
    if body.role != "owner" && is_last_owner(record, &handle) {
        return taken("the last owner cannot be demoted");
    }
    record.members.insert(handle, body.role);
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn remove_member(
    State(shared): State<Shared>,
    Path((org, handle)): Path<(String, String)>,
) -> Response {
    let mut state = lock(&shared);
    let Some(record) = state.orgs.orgs.get_mut(&org) else {
        return missing("no such organization");
    };
    let role = caller_role(record);
    if handle != CALLER && !manages(role) {
        return forbidden();
    }
    if !record.members.contains_key(&handle) {
        return missing("not a member");
    }
    if is_last_owner(record, &handle) {
        return taken("the last owner cannot leave");
    }
    record.members.remove(&handle);
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn org_invitations(
    State(shared): State<Shared>,
    Path(org): Path<String>,
) -> Response {
    let state = lock(&shared);
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    if !manages(caller_role(record)) {
        return forbidden();
    }
    let invitations = state
        .orgs
        .invitations
        .iter()
        .filter(|((name, _), _)| *name == org)
        .map(|(_, invitation)| invitation.clone())
        .collect();
    Json(InvitationList { invitations }).into_response()
}

pub(crate) async fn invite(
    State(shared): State<Shared>,
    Path(org): Path<String>,
    Json(body): Json<InviteRequest>,
) -> Response {
    let Ok(role) = OrgRole::from_str(&body.role) else {
        return invalid("the role is not one of owner, maintainer or member");
    };
    let mut state = lock(&shared);
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    let caller = caller_role(record);
    if !manages(caller) || (role == OrgRole::Owner && caller != Some("owner")) {
        return forbidden();
    }
    if !KNOWN_ACCOUNTS.contains(&body.handle.as_str()) {
        return missing("no such account");
    }
    if record.members.contains_key(&body.handle) {
        return taken("already a member");
    }
    let invitation = InvitationInfo {
        org: org.clone(),
        handle: body.handle.clone(),
        role: role.as_str().to_owned(),
        invited_by: CALLER.to_owned(),
        created_at: NOW.to_owned(),
    };
    state
        .orgs
        .invitations
        .insert((org, body.handle), invitation.clone());
    (StatusCode::CREATED, Json(invitation)).into_response()
}

pub(crate) async fn withdraw_invitation(
    State(shared): State<Shared>,
    Path((org, handle)): Path<(String, String)>,
) -> Response {
    let mut guard = lock(&shared);
    let state: &mut MockState = &mut guard;
    let Some(record) = state.orgs.orgs.get(&org) else {
        return missing("no such organization");
    };
    if handle != CALLER && !manages(caller_role(record)) {
        return forbidden();
    }
    if state.orgs.invitations.remove(&(org, handle)).is_none() {
        return missing("no such invitation");
    }
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn my_invitations(State(shared): State<Shared>) -> Json<InvitationList> {
    let state = lock(&shared);
    let invitations = state
        .orgs
        .invitations
        .iter()
        .filter(|((_, handle), _)| handle == CALLER)
        .map(|(_, invitation)| invitation.clone())
        .collect();
    Json(InvitationList { invitations })
}

pub(crate) async fn accept_invitation(
    State(shared): State<Shared>,
    Path(org): Path<String>,
) -> Response {
    let mut guard = lock(&shared);
    let state: &mut MockState = &mut guard;
    let Some(invitation) = state
        .orgs
        .invitations
        .remove(&(org.clone(), CALLER.to_owned()))
    else {
        return missing("no such invitation");
    };
    let Some(record) = state.orgs.orgs.get_mut(&org) else {
        return missing("no such organization");
    };
    record
        .members
        .insert(CALLER.to_owned(), invitation.role.clone());
    Json(info(&org, record)).into_response()
}

/// The organization, invitation, team and repository-access routes of the mock.
pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/api/v1/orgs", get(list_orgs).post(create_org))
        .route(
            "/api/v1/orgs/{org}",
            get(get_org).patch(update_org).delete(delete_org),
        )
        .route("/api/v1/orgs/{org}/members", get(list_members))
        .route(
            "/api/v1/orgs/{org}/members/{handle}",
            put(set_member_role).delete(remove_member),
        )
        .route(
            "/api/v1/orgs/{org}/invitations",
            get(org_invitations).post(invite),
        )
        .route(
            "/api/v1/orgs/{org}/invitations/{handle}",
            delete(withdraw_invitation),
        )
        .route("/api/v1/invitations", get(my_invitations))
        .route("/api/v1/invitations/{org}/accept", post(accept_invitation))
        .merge(mock_teams::routes())
        .merge(crate::mock_jobs::routes())
}
