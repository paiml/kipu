// SPDX-License-Identifier: Apache-2.0
//! Organizations and members over JSON, and the rules both the API and the pages use.
//!
//! Each operation takes the caller's [`Auth`] and returns a wire type from `kipu_core::wire_orgs`
//! or an [`OrgFailure`]. The page handlers call the same functions, so a refusal means the same
//! thing in both places. Invitations live in the sibling module `org_invites`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Extension, Json, Router};
use kipu_core::names::normalize_namespace;
use kipu_core::org_access::{may_manage_role, role_allows, OrgAction};
use kipu_core::wire_orgs::{
    CreateOrgRequest, MemberInfo, MemberList, OrgInfo, OrgList, RoleRequest, UpdateOrgRequest,
};
use kipu_core::OrgRole;
use kipu_meta::{FieldVisibility, Member, MemberChange, MetaError, Org, OrgDeletion, OrgProfile};
use serde::Serialize;
use serde_json::{json, Value};

use crate::api_json::ApiJson;
use crate::auth::{Auth, Credential, Principal};
use crate::org_fields::{apply_update, changed_fields, display_name_or_handle};
use crate::problem::ProblemKind;
use crate::repo_auth::{api_problem, Refusal};
use crate::settings::audit;
use crate::state::AppState;
use crate::validate::{is_pseudonym_handle, FieldError, OrgCreation, PSEUDONYM_MESSAGE};

/// Scope for every read of an organization.
pub(crate) const READ_SCOPE: &str = "orgs:read";
/// Scope for every change to an organization. It also covers reads.
pub(crate) const ADMIN_SCOPE: &str = "orgs:admin";

const NOT_FOUND_DETAIL: &str = "No such organization, or you cannot see it.";
const NO_MEMBER_DETAIL: &str = "No such member of this organization.";
pub(crate) const UNAUTHENTICATED_DETAIL: &str =
    "Sign in, or send a valid API token with the request.";
const DENIED_DETAIL: &str = "Your role in this organization does not allow that.";
const MANAGE_ROLE_DETAIL: &str = "Your role cannot give, change or take away that role.";
const SCOPE_DETAIL: &str = "This API token does not have the scope that this action needs.";
const NAMESPACE_DETAIL: &str = "This API token is not valid for that namespace.";
const CREATE_DETAIL: &str = "Only instance administrators can create organizations here.";
const HANDLE_TAKEN_DETAIL: &str = "That handle is already taken.";
const HAS_MODELS_DETAIL: &str = "The organization still has models. Delete or move them first.";
const LAST_OWNER_DETAIL: &str = "An organization needs at least one owner.";
const HANDLE_MESSAGE: &str =
    "Use 2 to 39 letters, digits or hyphens, starting with a letter or digit.";
const ROLE_MESSAGE: &str = "Type owner, maintainer or member.";

/// Why an organization request failed: a refusal for the caller, or one field that is invalid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OrgFailure {
    /// The caller may not do this, or the organization or member does not exist.
    Refused(Refusal),
    /// A value the request sent is invalid. Names the field so a page can show it beside the input.
    Field(FieldError),
}

impl From<Refusal> for OrgFailure {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<FieldError> for OrgFailure {
    fn from(error: FieldError) -> Self {
        Self::Field(error)
    }
}

impl OrgFailure {
    /// The JSON problem response for an API client.
    pub(crate) fn into_api(self, state: &AppState) -> Response {
        match self {
            Self::Refused(refusal) => refusal.into_api(state),
            Self::Field(error) => api_problem(state, ProblemKind::InvalidRequest, error.message),
        }
    }
}

/// An organization loaded for one request, with the caller's role in it.
#[derive(Debug, Clone)]
pub(crate) struct OrgCaller {
    /// The organization.
    pub org: Org,
    /// The role that decides what the caller may do: `Owner` for an instance administrator,
    /// otherwise the same as `membership`.
    pub role: Option<OrgRole>,
    /// The caller's own role as a member, `None` when they are not one.
    pub membership: Option<OrgRole>,
    /// The signed-in caller, `None` when anonymous.
    pub principal: Option<Principal>,
}

impl OrgCaller {
    /// The signed-in caller, or the 401 that an anonymous caller gets.
    pub(crate) fn signed_in(&self) -> Result<&Principal, Refusal> {
        self.principal
            .as_ref()
            .ok_or_else(|| Refusal::new(ProblemKind::Unauthenticated, UNAUTHENTICATED_DETAIL))
    }

    /// The refusal for a caller who may not see something: 401 when anonymous, 403 otherwise.
    pub(crate) fn refusal(&self) -> Refusal {
        match self.principal {
            None => Refusal::new(ProblemKind::Unauthenticated, UNAUTHENTICATED_DETAIL),
            Some(_) => Refusal::new(ProblemKind::Forbidden, DENIED_DETAIL),
        }
    }

    /// The signed-in caller when their role allows `action`. Anonymous callers get 401; anyone
    /// else without the role gets 403.
    pub(crate) fn require(&self, action: OrgAction) -> Result<&Principal, Refusal> {
        let principal = self.signed_in()?;
        let allowed = self.role.is_some_and(|role| {
            role_allows(role, action, self.org.profile.allow_member_repo_create)
        });
        if allowed {
            Ok(principal)
        } else {
            Err(Refusal::new(ProblemKind::Forbidden, DENIED_DETAIL))
        }
    }

    /// Whether the caller may read a field with `visibility`.
    pub(crate) fn sees(&self, visibility: FieldVisibility) -> bool {
        match visibility {
            FieldVisibility::Public => true,
            FieldVisibility::SignedIn => self.principal.is_some(),
            FieldVisibility::Members => self.role.is_some(),
        }
    }
}

/// Load the organization `handle` for the caller and check the token's scope and namespace
/// limits. A missing organization is a 404; the scope check runs first for a token.
pub(crate) async fn org_for(
    state: &AppState,
    auth: &Auth,
    handle: &str,
    scope: &'static str,
) -> Result<OrgCaller, Refusal> {
    let org = state
        .meta
        .get_org(&fold(handle))
        .await
        .map_err(|err| store_refusal("organization lookup", &err))?
        .ok_or_else(|| Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL))?;
    if let Some(principal) = auth.0.as_ref() {
        token_allows(principal, scope, &org.handle)?;
    }
    let role = role_of(auth.0.as_ref(), &org);
    let membership = membership_of(auth.0.as_ref(), &org);
    Ok(OrgCaller {
        org,
        role,
        membership,
        principal: auth.0.clone(),
    })
}

/// The caller's role in `org`: `Owner` for an instance administrator, otherwise the membership.
fn role_of(principal: Option<&Principal>, org: &Org) -> Option<OrgRole> {
    if principal?.account.instance_admin {
        return Some(OrgRole::Owner);
    }
    membership_of(principal, org)
}

/// The role `principal` holds in `org` as a member.
fn membership_of(principal: Option<&Principal>, org: &Org) -> Option<OrgRole> {
    principal?.grants.orgs.get(&org.handle).copied()
}

/// Whether `principal` may use `scope`. `orgs:admin` covers `orgs:read`. A browser session has
/// every scope.
fn scope_granted(principal: &Principal, scope: &str) -> bool {
    principal.has_scope(scope) || (scope == READ_SCOPE && principal.has_scope(ADMIN_SCOPE))
}

/// Whether a token limited to namespaces may act on `handle`. Sessions and unlimited tokens may.
pub(crate) fn namespace_allows(principal: &Principal, handle: &str) -> bool {
    match &principal.credential {
        Credential::Session => true,
        Credential::Token { namespaces, .. } => {
            namespaces.is_empty() || namespaces.iter().any(|n| n == handle)
        }
    }
}

/// The scope and namespace limits of an API token for `handle`. Both are checked here.
pub(crate) fn token_allows(
    principal: &Principal,
    scope: &str,
    handle: &str,
) -> Result<(), Refusal> {
    if !scope_granted(principal, scope) {
        return Err(Refusal::new(ProblemKind::Forbidden, SCOPE_DETAIL));
    }
    if !namespace_allows(principal, handle) {
        return Err(Refusal::new(ProblemKind::Forbidden, NAMESPACE_DETAIL));
    }
    Ok(())
}

/// Whether `principal` may create an organization: any account when the instance allows it to
/// members, and always an instance administrator.
pub(crate) async fn may_create_org(state: &AppState, principal: &Principal) -> bool {
    if principal.account.instance_admin {
        return true;
    }
    match state.meta.get_setting("org_creation").await {
        Ok(value) => value.as_deref() == Some(OrgCreation::Members.as_str()),
        Err(err) => {
            tracing::error!(error = %err, "reading the organization creation setting failed");
            false
        }
    }
}

/// Record an audit event for an organization change. The target is the organization handle or
/// `org/member`, and the detail is a JSON object with names, never addresses. A failure to write
/// the event is logged and does not undo the change.
pub(crate) async fn org_audit(
    state: &AppState,
    principal: &Principal,
    action: &str,
    target: String,
    detail: Value,
) {
    let actor = principal.account.id.to_string();
    if let Err(err) = audit(state, &actor, action, target, detail.to_string()).await {
        tracing::error!(error = %err, action, "writing an audit event failed");
    }
}

/// The organization as the caller may see it. A field the caller may not read is `None`.
pub(crate) fn org_info(caller: &OrgCaller) -> OrgInfo {
    let profile = &caller.org.profile;
    let shown =
        |visibility: FieldVisibility, text: &str| caller.sees(visibility).then(|| text.to_owned());
    OrgInfo {
        handle: caller.org.handle.clone(),
        display_name: shown(profile.display_name_visibility, &profile.display_name),
        description: shown(profile.description_visibility, &profile.description),
        website: shown(profile.website_visibility, &profile.website),
        role: caller.membership.map(|role| role.as_str().to_owned()),
        require_signatures: profile.require_signatures,
        created_at: caller.org.created_at.clone(),
    }
}

/// `GET /api/v1/orgs`: the caller's organizations, each with the caller's role.
pub(crate) async fn list_orgs(state: &AppState, auth: &Auth) -> Result<OrgList, OrgFailure> {
    let principal = auth
        .0
        .as_ref()
        .ok_or_else(|| Refusal::new(ProblemKind::Unauthenticated, UNAUTHENTICATED_DETAIL))?;
    scope_or_refuse(principal, READ_SCOPE)?;
    let rows = state
        .meta
        .list_orgs_of(principal.account.id)
        .await
        .map_err(|err| store_refusal("listing organizations", &err))?;
    let orgs = rows
        .into_iter()
        .filter(|(org, _)| namespace_allows(principal, &org.handle))
        .map(|(org, role)| {
            let caller = OrgCaller {
                org,
                role: Some(role),
                membership: Some(role),
                principal: Some(principal.clone()),
            };
            org_info(&caller)
        })
        .collect();
    Ok(OrgList { orgs })
}

/// `POST /api/v1/orgs`: create an organization whose only owner is the caller.
pub(crate) async fn create_org(
    state: &AppState,
    auth: &Auth,
    request: &CreateOrgRequest,
) -> Result<OrgInfo, OrgFailure> {
    let principal = auth
        .0
        .as_ref()
        .ok_or_else(|| Refusal::new(ProblemKind::Unauthenticated, UNAUTHENTICATED_DETAIL))?;
    let handle = normalize_namespace(request.handle.trim())
        .map_err(|_| FieldError::new("handle", HANDLE_MESSAGE))?;
    if is_pseudonym_handle(&handle) {
        return Err(FieldError::new("handle", PSEUDONYM_MESSAGE).into());
    }
    token_allows(principal, ADMIN_SCOPE, &handle)?;
    if !may_create_org(state, principal).await {
        return Err(Refusal::new(ProblemKind::Forbidden, CREATE_DETAIL).into());
    }
    let display_name = display_name_or_handle(request.display_name.as_deref(), &handle)?;
    let org = state
        .meta
        .create_org(
            &handle,
            OrgProfile::named(&display_name),
            principal.account.id,
        )
        .await
        .map_err(|err| create_refusal(&err))?;
    org_audit(
        state,
        principal,
        "org.create",
        org.handle.clone(),
        json!({"display_name": display_name}),
    )
    .await;
    let caller = OrgCaller {
        org,
        role: Some(OrgRole::Owner),
        membership: Some(OrgRole::Owner),
        principal: Some(principal.clone()),
    };
    Ok(org_info(&caller))
}

/// `GET /api/v1/orgs/{org}`: the organization with the fields the caller may read.
pub(crate) async fn get_org(
    state: &AppState,
    auth: &Auth,
    handle: &str,
) -> Result<OrgInfo, OrgFailure> {
    let caller = org_for(state, auth, handle, READ_SCOPE).await?;
    Ok(org_info(&caller))
}

/// `PATCH /api/v1/orgs/{org}`: change the profile and policy. Only owners may. A request that
/// changes nothing is answered without an audit event.
pub(crate) async fn update_org(
    state: &AppState,
    auth: &Auth,
    handle: &str,
    request: &UpdateOrgRequest,
) -> Result<OrgInfo, OrgFailure> {
    let mut caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::EditProfile)?.clone();
    let mut profile = caller.org.profile.clone();
    apply_update(&mut profile, request)?;
    if profile == caller.org.profile {
        return Ok(org_info(&caller));
    }
    let changed = state
        .meta
        .update_org(caller.org.id, profile.clone())
        .await
        .map_err(|err| store_refusal("updating an organization", &err))?;
    if !changed {
        return Err(Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL).into());
    }
    let fields = changed_fields(&caller.org.profile, &profile);
    org_audit(
        state,
        &principal,
        "org.update",
        caller.org.handle.clone(),
        json!({"fields": fields}),
    )
    .await;
    caller.org.profile = profile;
    Ok(org_info(&caller))
}

/// `DELETE /api/v1/orgs/{org}`: delete an organization with no models in any state. Only owners
/// may.
pub(crate) async fn delete_org(
    state: &AppState,
    auth: &Auth,
    handle: &str,
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::Delete)?.clone();
    let outcome = state
        .meta
        .delete_org(caller.org.id)
        .await
        .map_err(|err| store_refusal("deleting an organization", &err))?;
    match outcome {
        OrgDeletion::Deleted => {
            org_audit(
                state,
                &principal,
                "org.delete",
                caller.org.handle.clone(),
                json!({}),
            )
            .await;
            Ok(())
        }
        OrgDeletion::HasRepos => {
            Err(Refusal::new(ProblemKind::NameTaken, HAS_MODELS_DETAIL).into())
        }
        OrgDeletion::NotFound => Err(Refusal::new(ProblemKind::NotFound, NOT_FOUND_DETAIL).into()),
    }
}

/// `GET /api/v1/orgs/{org}/members`: the member list, when the caller may see it.
pub(crate) async fn list_members(
    state: &AppState,
    auth: &Auth,
    handle: &str,
) -> Result<MemberList, OrgFailure> {
    let caller = org_for(state, auth, handle, READ_SCOPE).await?;
    if !caller.sees(caller.org.profile.members_visibility) {
        return Err(caller.refusal().into());
    }
    let members = state
        .meta
        .list_members(caller.org.id)
        .await
        .map_err(|err| store_refusal("listing members", &err))?;
    Ok(MemberList {
        members: members.iter().map(member_info).collect(),
    })
}

/// `PUT /api/v1/orgs/{org}/members/{handle}`: change a member's role. Needs the right to manage
/// members, and for both the old and the new role.
pub(crate) async fn set_member_role(
    state: &AppState,
    auth: &Auth,
    (handle, target): (&str, &str),
    request: &RoleRequest,
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::ManageMembers)?.clone();
    let new_role = parse_role(&request.role)?;
    let member = find_member(state, &caller.org, target).await?;
    ensure_may_manage(&caller, member.role)?;
    ensure_may_manage(&caller, new_role)?;
    let change = state
        .meta
        .set_member_role(caller.org.id, member.account_id, new_role)
        .await
        .map_err(|err| store_refusal("changing a member's role", &err))?;
    match change {
        MemberChange::Changed => {
            let detail = json!({"member": member.handle, "from": member.role.as_str(), "to": new_role.as_str()});
            let target = format!("{}/{}", caller.org.handle, member.handle);
            org_audit(state, &principal, "org.member_role", target, detail).await;
            Ok(())
        }
        MemberChange::Unchanged => Ok(()),
        MemberChange::LastOwner => Err(last_owner_refusal()),
        MemberChange::NotFound => Err(Refusal::new(ProblemKind::NotFound, NO_MEMBER_DETAIL).into()),
    }
}

/// `DELETE /api/v1/orgs/{org}/members/{handle}`: remove a member. A member may always remove
/// themself; anyone else needs the right to manage members and the right to manage the target's
/// role. The last owner stays.
pub(crate) async fn remove_member(
    state: &AppState,
    auth: &Auth,
    (handle, target): (&str, &str),
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.signed_in()?.clone();
    let target = fold(target);
    let leaving = target == principal.account.handle;
    if !leaving {
        caller.require(OrgAction::ManageMembers)?;
    }
    let member = find_member(state, &caller.org, &target).await?;
    if !leaving {
        ensure_may_manage(&caller, member.role)?;
    }
    let change = state
        .meta
        .remove_member(caller.org.id, member.account_id)
        .await
        .map_err(|err| store_refusal("removing a member", &err))?;
    match change {
        MemberChange::Changed => {
            let detail = json!({"member": member.handle, "role": member.role.as_str()});
            let target = format!("{}/{}", caller.org.handle, member.handle);
            org_audit(state, &principal, "org.member_remove", target, detail).await;
            Ok(())
        }
        MemberChange::LastOwner => Err(last_owner_refusal()),
        MemberChange::Unchanged | MemberChange::NotFound => {
            Err(Refusal::new(ProblemKind::NotFound, NO_MEMBER_DETAIL).into())
        }
    }
}

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/orgs", get(list_route).post(create_route))
        .route(
            "/api/v1/orgs/{org}",
            get(get_route).patch(update_route).delete(delete_route),
        )
        .route("/api/v1/orgs/{org}/members", get(members_route))
        .route(
            "/api/v1/orgs/{org}/members/{handle}",
            put(set_role_route).delete(remove_route),
        )
}

/// A JSON body or the problem response for the failure.
fn json_or_problem<T: Serialize>(state: &AppState, result: Result<T, OrgFailure>) -> Response {
    match result {
        Ok(value) => Json(value).into_response(),
        Err(failure) => failure.into_api(state),
    }
}

/// An empty 204 or the problem response for the failure.
fn no_content_or_problem(state: &AppState, result: Result<(), OrgFailure>) -> Response {
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(state),
    }
}

async fn list_route(State(state): State<AppState>, Extension(auth): Extension<Auth>) -> Response {
    json_or_problem(&state, list_orgs(&state, &auth).await)
}

async fn create_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    ApiJson(request): ApiJson<CreateOrgRequest>,
) -> Response {
    match create_org(&state, &auth, &request).await {
        Ok(org) => (StatusCode::CREATED, Json(org)).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn get_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    json_or_problem(&state, get_org(&state, &auth, &org).await)
}

async fn update_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
    ApiJson(request): ApiJson<UpdateOrgRequest>,
) -> Response {
    json_or_problem(&state, update_org(&state, &auth, &org, &request).await)
}

async fn delete_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    no_content_or_problem(&state, delete_org(&state, &auth, &org).await)
}

async fn members_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    json_or_problem(&state, list_members(&state, &auth, &org).await)
}

async fn set_role_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, handle)): Path<(String, String)>,
    ApiJson(request): ApiJson<RoleRequest>,
) -> Response {
    let result = set_member_role(&state, &auth, (&org, &handle), &request).await;
    no_content_or_problem(&state, result)
}

async fn remove_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, handle)): Path<(String, String)>,
) -> Response {
    no_content_or_problem(&state, remove_member(&state, &auth, (&org, &handle)).await)
}

/// Require the token scope `scope` on a signed-in caller.
pub(crate) fn scope_or_refuse(principal: &Principal, scope: &str) -> Result<(), Refusal> {
    if scope_granted(principal, scope) {
        Ok(())
    } else {
        Err(Refusal::new(ProblemKind::Forbidden, SCOPE_DETAIL))
    }
}

/// Handles are stored case-folded.
pub(crate) fn fold(handle: &str) -> String {
    handle.to_ascii_lowercase()
}

/// The wire form of a member.
pub(crate) fn member_info(member: &Member) -> MemberInfo {
    MemberInfo {
        handle: member.handle.clone(),
        display_name: member.display_name.clone(),
        role: Some(member.role.as_str().to_owned()),
    }
}

/// Parse an organization role keyword.
pub(crate) fn parse_role(raw: &str) -> Result<OrgRole, FieldError> {
    raw.parse::<OrgRole>()
        .map_err(|_| FieldError::new("role", ROLE_MESSAGE))
}

/// The member `handle` of `org`, or the 404 for an account that is not a member.
pub(crate) async fn find_member(
    state: &AppState,
    org: &Org,
    handle: &str,
) -> Result<Member, OrgFailure> {
    let members = state
        .meta
        .list_members(org.id)
        .await
        .map_err(|err| store_refusal("listing members", &err))?;
    let wanted = fold(handle);
    members
        .into_iter()
        .find(|member| member.handle == wanted)
        .ok_or_else(|| Refusal::new(ProblemKind::NotFound, NO_MEMBER_DETAIL).into())
}

/// Refuse unless the caller's role may give, change or take away `role`.
pub(crate) fn ensure_may_manage(caller: &OrgCaller, role: OrgRole) -> Result<(), Refusal> {
    if caller
        .role
        .is_some_and(|actor| may_manage_role(actor, role))
    {
        Ok(())
    } else {
        Err(Refusal::new(ProblemKind::Forbidden, MANAGE_ROLE_DETAIL))
    }
}

/// The 409 for a change that would leave an organization without an owner.
pub(crate) fn last_owner_refusal() -> OrgFailure {
    Refusal::new(ProblemKind::NameTaken, LAST_OWNER_DETAIL).into()
}

/// The 409 for an account that is already a member.
pub(crate) fn already_member_refusal() -> Refusal {
    Refusal::new(ProblemKind::NameTaken, "That account is already a member.")
}

/// Log a store failure and return the 500 refusal for it.
pub(crate) fn store_refusal(what: &str, err: &MetaError) -> Refusal {
    tracing::error!(error = %err, "{what} failed");
    Refusal::internal()
}

/// The refusal for a failed organization insert: a taken handle is a 409.
fn create_refusal(err: &MetaError) -> OrgFailure {
    match err {
        MetaError::NameTaken => Refusal::new(ProblemKind::NameTaken, HANDLE_TAKEN_DETAIL).into(),
        other => store_refusal("creating an organization", other).into(),
    }
}
