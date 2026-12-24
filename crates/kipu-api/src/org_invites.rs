// SPDX-License-Identifier: Apache-2.0
//! Invitations to an organization over JSON: sending, withdrawing, accepting, declining.
//!
//! An invitation makes nobody a member. The invited account becomes one only by accepting it
//! itself, and it may decline or be withdrawn before that.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use kipu_core::org_access::OrgAction;
use kipu_core::timestamp;
use kipu_core::wire_orgs::{InvitationInfo, InvitationList, InviteRequest, OrgInfo};
use kipu_meta::{AccountState, Invitation, InviteOutcome, Org};
use serde_json::json;

use crate::api_json::ApiJson;
use crate::auth::Auth;
use crate::orgs::{
    already_member_refusal, ensure_may_manage, fold, namespace_allows, org_audit, org_for,
    org_info, parse_role, scope_or_refuse, store_refusal, OrgCaller, OrgFailure, ADMIN_SCOPE,
    READ_SCOPE,
};
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::state::AppState;

const NO_ACCOUNT_DETAIL: &str = "No such account.";
const NO_INVITATION_DETAIL: &str = "No such invitation.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/orgs/{org}/invitations",
            get(list_route).post(invite_route),
        )
        .route(
            "/api/v1/orgs/{org}/invitations/{handle}",
            delete(withdraw_route),
        )
        .route("/api/v1/invitations", get(mine_route))
        .route("/api/v1/invitations/{org}/accept", post(accept_route))
}

/// The wire form of an open invitation.
fn invitation_info(invitation: &Invitation) -> InvitationInfo {
    InvitationInfo {
        org: invitation.org_handle.clone(),
        handle: invitation.handle.clone(),
        role: invitation.role.as_str().to_owned(),
        invited_by: invitation.invited_by.clone(),
        created_at: invitation.created_at.clone(),
    }
}

/// The open invitation to `handle` in `org`, if there is one.
async fn open_invitation(
    state: &AppState,
    org: &Org,
    handle: &str,
) -> Result<Option<Invitation>, OrgFailure> {
    let wanted = fold(handle);
    let invitations = state
        .meta
        .list_invitations(org.id)
        .await
        .map_err(|err| store_refusal("listing invitations", &err))?;
    Ok(invitations.into_iter().find(|inv| inv.handle == wanted))
}

/// The open invitation to `handle` in `org`, or the 404 when there is none.
async fn find_invitation(
    state: &AppState,
    org: &Org,
    handle: &str,
) -> Result<Invitation, OrgFailure> {
    open_invitation(state, org, handle)
        .await?
        .ok_or_else(|| Refusal::new(ProblemKind::NotFound, NO_INVITATION_DETAIL).into())
}

/// `GET /api/v1/orgs/{org}/invitations`: the open invitations, for people who may manage members.
pub(crate) async fn list_invitations(
    state: &AppState,
    auth: &Auth,
    handle: &str,
) -> Result<InvitationList, OrgFailure> {
    let caller = org_for(state, auth, handle, READ_SCOPE).await?;
    caller.require(OrgAction::ManageMembers)?;
    let invitations = state
        .meta
        .list_invitations(caller.org.id)
        .await
        .map_err(|err| store_refusal("listing invitations", &err))?;
    Ok(InvitationList {
        invitations: invitations.iter().map(invitation_info).collect(),
    })
}

/// `POST /api/v1/orgs/{org}/invitations`: invite an account with a role. The role must be one the
/// caller may give, and an earlier open invitation's role must be one the caller may take away.
pub(crate) async fn invite(
    state: &AppState,
    auth: &Auth,
    handle: &str,
    request: &InviteRequest,
) -> Result<InvitationInfo, OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.require(OrgAction::ManageMembers)?.clone();
    let role = parse_role(&request.role)?;
    ensure_may_manage(&caller, role)?;
    let account = state
        .meta
        .get_account_by_handle(&fold(&request.handle))
        .await
        .map_err(|err| store_refusal("account lookup", &err))?
        .filter(|account| account.state == AccountState::Active)
        .ok_or_else(|| Refusal::new(ProblemKind::NotFound, NO_ACCOUNT_DETAIL))?;
    if let Some(earlier) = open_invitation(state, &caller.org, &account.handle).await? {
        ensure_may_manage(&caller, earlier.role)?;
    }
    let now = timestamp::now_rfc3339();
    let outcome = state
        .meta
        .invite(caller.org.id, account.id, role, principal.account.id, &now)
        .await
        .map_err(|err| store_refusal("sending an invitation", &err))?;
    if outcome == InviteOutcome::AlreadyMember {
        return Err(already_member_refusal().into());
    }
    let detail = json!({"invitee": account.handle, "role": role.as_str()});
    org_audit(
        state,
        &principal,
        "org.invite",
        caller.org.handle.clone(),
        detail,
    )
    .await;
    Ok(InvitationInfo {
        org: caller.org.handle.clone(),
        handle: account.handle,
        role: role.as_str().to_owned(),
        invited_by: principal.account.handle.clone(),
        created_at: now,
    })
}

/// `DELETE /api/v1/orgs/{org}/invitations/{handle}`. The invited account may delete its own
/// invitation, which is a decline. Anyone else needs the right to manage members and the right to
/// manage the invitation's role, and the deletion is audited as a withdrawal. A stranger is
/// refused before the invitation is looked up.
pub(crate) async fn withdraw_invitation(
    state: &AppState,
    auth: &Auth,
    (handle, invitee): (&str, &str),
) -> Result<(), OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.signed_in()?.clone();
    let invitee = fold(invitee);
    let own = invitee == principal.account.handle;
    if !own {
        caller.require(OrgAction::ManageMembers)?;
    }
    let invitation = find_invitation(state, &caller.org, &invitee).await?;
    if !own {
        ensure_may_manage(&caller, invitation.role)?;
    }
    let removed = state
        .meta
        .delete_invitation(caller.org.id, invitation.account_id)
        .await
        .map_err(|err| store_refusal("removing an invitation", &err))?;
    if !removed {
        return Err(Refusal::new(ProblemKind::NotFound, NO_INVITATION_DETAIL).into());
    }
    if !own {
        let detail = json!({"invitee": invitation.handle});
        org_audit(
            state,
            &principal,
            "org.invite_withdraw",
            caller.org.handle.clone(),
            detail,
        )
        .await;
    }
    Ok(())
}

/// `GET /api/v1/invitations`: the caller's open invitations, ordered by organization handle.
pub(crate) async fn my_invitations(
    state: &AppState,
    auth: &Auth,
) -> Result<InvitationList, OrgFailure> {
    let principal = auth.0.as_ref().ok_or_else(|| {
        Refusal::new(
            ProblemKind::Unauthenticated,
            crate::orgs::UNAUTHENTICATED_DETAIL,
        )
    })?;
    scope_or_refuse(principal, READ_SCOPE)?;
    let invitations = state
        .meta
        .invitations_of(principal.account.id)
        .await
        .map_err(|err| store_refusal("listing invitations", &err))?;
    let invitations = invitations
        .iter()
        .filter(|inv| namespace_allows(principal, &inv.org_handle))
        .map(invitation_info)
        .collect();
    Ok(InvitationList { invitations })
}

/// `POST /api/v1/invitations/{org}/accept`: the caller joins the organization with the role the
/// invitation gives. Only the invited account can accept, because the invitation is found by the
/// caller's own id.
pub(crate) async fn accept_invitation(
    state: &AppState,
    auth: &Auth,
    handle: &str,
) -> Result<OrgInfo, OrgFailure> {
    let caller = org_for(state, auth, handle, ADMIN_SCOPE).await?;
    let principal = caller.signed_in()?.clone();
    let role = state
        .meta
        .accept_invitation(caller.org.id, principal.account.id)
        .await
        .map_err(|err| store_refusal("accepting an invitation", &err))?
        .ok_or_else(|| Refusal::new(ProblemKind::NotFound, NO_INVITATION_DETAIL))?;
    let detail = json!({"role": role.as_str()});
    org_audit(
        state,
        &principal,
        "org.invite_accept",
        caller.org.handle.clone(),
        detail,
    )
    .await;
    let joined = OrgCaller {
        org: caller.org,
        role: Some(role),
        membership: Some(role),
        principal: Some(principal),
    };
    Ok(org_info(&joined))
}

async fn list_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    match list_invitations(&state, &auth, &org).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn invite_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
    ApiJson(request): ApiJson<InviteRequest>,
) -> Response {
    match invite(&state, &auth, &org, &request).await {
        Ok(invitation) => (StatusCode::CREATED, Json(invitation)).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn withdraw_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((org, handle)): Path<(String, String)>,
) -> Response {
    match withdraw_invitation(&state, &auth, (&org, &handle)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn mine_route(State(state): State<AppState>, Extension(auth): Extension<Auth>) -> Response {
    match my_invitations(&state, &auth).await {
        Ok(list) => Json(list).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

async fn accept_route(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(org): Path<String>,
) -> Response {
    match accept_invitation(&state, &auth, &org).await {
        Ok(info) => Json(info).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}
