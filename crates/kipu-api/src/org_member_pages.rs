// SPDX-License-Identifier: Apache-2.0
//! The members page of an organization, and the forms that change roles, remove members, and send
//! or withdraw invitations. A page draws a control only when the rules in `orgs` allow its use.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use kipu_core::org_access::OrgAction;
use kipu_core::wire_orgs::{InvitationInfo, InviteRequest, MemberInfo, RoleRequest};
use kipu_web::layout::Viewer;
use kipu_web::org_settings::{members_page, MemberRow, MembersView};
use kipu_web::orgs::{OrgHeader, ROLE_CHOICES};

use crate::auth::Auth;
use crate::model_pages::render;
use crate::org_invites::{invite, list_invitations, withdraw_invitation};
use crate::org_page_parts::{
    failure_page, failure_parts, field, org_path, redirect, refuse_token, Notes, PageRequest, Req,
};
use crate::org_pages::invitation_rows;
use crate::orgs::{
    ensure_may_manage, list_members, org_for, org_info, parse_role, remove_member, set_member_role,
    OrgCaller, OrgFailure, READ_SCOPE,
};
use crate::settings::BrowserPost;
use crate::state::AppState;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/orgs/{org}/members", get(members_index))
        .route("/orgs/{org}/members/{handle}/role", post(role_submit))
        .route("/orgs/{org}/members/{handle}/remove", post(remove_submit))
        .route("/orgs/{org}/invitations", post(invite_submit))
        .route(
            "/orgs/{org}/invitations/{handle}/withdraw",
            post(withdraw_submit),
        )
}

/// Whether the caller may give, change or take away `role` (given as its keyword).
fn may_manage(caller: &OrgCaller, role: &str) -> bool {
    parse_role(role).is_ok_and(|role| ensure_may_manage(caller, role).is_ok())
}

/// The role keywords the caller may give, in [`ROLE_CHOICES`] order.
fn manageable_roles(caller: &OrgCaller) -> Vec<&'static str> {
    ROLE_CHOICES
        .iter()
        .map(|(value, _)| *value)
        .filter(|value| may_manage(caller, value))
        .collect()
}

/// `GET /orgs/{org}/members`: the member list when the viewer may see it, the invitation form
/// and open invitations when the viewer may manage members. Anonymous visitors see what is public.
async fn members_index(Path(org): Path<String>, page: PageRequest) -> Response {
    let req = page.req();
    if let Some(response) = refuse_token(req) {
        return response;
    }
    render_members(req, &org, StatusCode::OK, &page.done()).await
}

/// The members page of `org` for the caller, built from the operations that list members and
/// invitations. A section the caller may not use is left out.
async fn render_members(
    req: Req<'_>,
    org: &str,
    status: StatusCode,
    notes: &Notes<'_>,
) -> Response {
    let caller = match org_for(req.state, req.auth, org, READ_SCOPE).await {
        Ok(caller) => caller,
        Err(refusal) => return req.refuse(refusal),
    };
    let manage = caller.require(OrgAction::ManageMembers).is_ok();
    let (members, invitations) = match visible_lists(req, &caller, org).await {
        Ok(lists) => lists,
        Err(response) => return response,
    };
    let roles = manageable_roles(&caller);
    let me = req
        .auth
        .0
        .as_ref()
        .map(|principal| principal.account.handle.as_str());
    let rows = members.as_ref().map(|list| {
        list.iter()
            .map(|member| member_row(&caller, me, manage, &roles, member))
            .collect::<Vec<_>>()
    });
    let invite_roles: &[&str] = if manage { &roles } else { &[] };
    let rows_view = invitation_rows(&invitations, |invite| {
        manage && may_manage(&caller, &invite.role)
    });
    let info = org_info(&caller);
    let header = OrgHeader {
        handle: &caller.org.handle,
        display_name: info.display_name.as_deref(),
        is_owner: caller.require(OrgAction::EditProfile).is_ok(),
    };
    render(
        req.auth,
        req.headers,
        status,
        |viewer: Option<&Viewer<'_>>| {
            let view = MembersView {
                csrf: viewer.map_or("", |viewer| viewer.csrf),
                members: rows.as_deref(),
                invitations: &rows_view,
                invite_roles,
                invite_typed: notes.invite_typed,
                notice: notes.notice,
                error: notes.error,
            };
            members_page(viewer, &header, &view).into_string()
        },
    )
}

/// The member list, when the caller may see it, and the open invitations, when the caller may
/// manage members. Otherwise the answer is the failure page.
async fn visible_lists(
    req: Req<'_>,
    caller: &OrgCaller,
    org: &str,
) -> Result<(Option<Vec<MemberInfo>>, Vec<InvitationInfo>), Response> {
    let members = if caller.sees(caller.org.profile.members_visibility) {
        let list = list_members(req.state, req.auth, org)
            .await
            .map_err(|failure| failure_page(req, failure))?;
        Some(list.members)
    } else {
        None
    };
    let invitations = if caller.require(OrgAction::ManageMembers).is_ok() {
        list_invitations(req.state, req.auth, org)
            .await
            .map_err(|failure| failure_page(req, failure))?
            .invitations
    } else {
        Vec::new()
    };
    Ok((members, invitations))
}

/// One member as the members page shows it, with the controls the caller may use on them.
fn member_row<'a>(
    caller: &OrgCaller,
    me: Option<&str>,
    manage: bool,
    roles: &'a [&'a str],
    member: &'a MemberInfo,
) -> MemberRow<'a> {
    let role = member.role.as_deref().unwrap_or_default();
    let manageable = manage && may_manage(caller, role);
    let is_me = me == Some(member.handle.as_str());
    MemberRow {
        handle: &member.handle,
        display_name: &member.display_name,
        role,
        role_choices: if manageable { roles } else { &[] },
        can_remove: is_me || manageable,
    }
}

/// The members page again after a refused operation.
async fn members_failure(req: Req<'_>, org: &str, failure: &OrgFailure) -> Response {
    let (status, message) = failure_parts(failure);
    let notes = Notes {
        error: Some(message),
        ..Notes::default()
    };
    render_members(req, org, status, &notes).await
}

/// `POST /orgs/{org}/members/{handle}/role`: change a member's role.
async fn role_submit(Path((org, handle)): Path<(String, String)>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let request = RoleRequest {
        role: field(&post, "role"),
    };
    match set_member_role(&post.state, &auth, (&org, &handle), &request).await {
        Ok(()) => redirect(&format!("{}?done=role", org_path(&org, "/members"))),
        Err(failure) => members_failure(Req::of_post(&post, &auth), &org, &failure).await,
    }
}

/// `POST /orgs/{org}/members/{handle}/remove`. Leaving the organization returns to the list of
/// organizations.
async fn remove_submit(Path((org, handle)): Path<(String, String)>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    match remove_member(&post.state, &auth, (&org, &handle)).await {
        Ok(()) if handle.eq_ignore_ascii_case(&post.principal.account.handle) => {
            redirect("/orgs?done=left")
        }
        Ok(()) => redirect(&format!("{}?done=removed", org_path(&org, "/members"))),
        Err(failure) => members_failure(Req::of_post(&post, &auth), &org, &failure).await,
    }
}

/// `POST /orgs/{org}/invitations`: invite an account with a role.
async fn invite_submit(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let request = InviteRequest {
        handle: field(&post, "handle"),
        role: field(&post, "role"),
    };
    match invite(&post.state, &auth, &org, &request).await {
        Ok(_) => redirect(&format!("{}?done=invited", org_path(&org, "/members"))),
        Err(failure) => {
            let (status, message) = failure_parts(&failure);
            let notes = Notes {
                error: Some(message),
                invite_typed: Some((&request.handle, &request.role)),
                ..Notes::default()
            };
            render_members(Req::of_post(&post, &auth), &org, status, &notes).await
        }
    }
}

/// `POST /orgs/{org}/invitations/{handle}/withdraw`: take back an open invitation.
async fn withdraw_submit(
    Path((org, handle)): Path<(String, String)>,
    post: BrowserPost,
) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    match withdraw_invitation(&post.state, &auth, (&org, &handle)).await {
        Ok(()) => redirect(&format!("{}?done=withdrawn", org_path(&org, "/members"))),
        Err(failure) => members_failure(Req::of_post(&post, &auth), &org, &failure).await,
    }
}
