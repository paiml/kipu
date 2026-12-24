// SPDX-License-Identifier: Apache-2.0
//! Organization pages in the browser: the caller's organizations and invitations, and the form that
//! creates an organization. Every handler calls the operations in `orgs` and `org_invites`, which
//! decide each right, so a refusal reads the same here as on the JSON routes. The settings and the
//! members pages are in the sibling modules `org_settings_pages` and `org_member_pages`.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use kipu_core::wire_orgs::{CreateOrgRequest, InvitationInfo};
use kipu_web::orgs::{new_org_page, orgs_page, InvitationRow, NewOrgForm, OrgCard, OrgsView};

use crate::auth::{Auth, Principal};
use crate::org_invites::{accept_invitation, my_invitations, withdraw_invitation};
use crate::org_page_parts::{
    failure_page, failure_parts, field, org_path, redirect, signed_in_page, Notes, PageRequest, Req,
};
use crate::orgs::{create_org, list_orgs, may_create_org, OrgFailure};
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::settings::{no_store, BrowserPost};
use crate::state::AppState;
use crate::{org_member_pages, org_settings_pages};

const CREATE_DETAIL: &str = "Only people allowed to create organizations can open this form.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/orgs", get(orgs_index).post(create_submit))
        .route("/orgs/new", get(new_form))
        .route("/invitations/{org}/accept", post(accept_submit))
        .route("/invitations/{org}/decline", post(decline_submit))
        .merge(org_settings_pages::routes())
        .merge(org_member_pages::routes())
        .layer(from_fn(no_store))
}

/// `GET /orgs`: the caller's organizations and open invitations.
async fn orgs_index(page: PageRequest) -> Response {
    let req = page.req();
    match page.principal() {
        Ok(principal) => render_orgs(req, &principal, StatusCode::OK, &page.done()).await,
        Err(response) => response,
    }
}

/// The organizations page, filled from the operations that list the caller's organizations.
async fn render_orgs(
    req: Req<'_>,
    principal: &Principal,
    status: StatusCode,
    notes: &Notes<'_>,
) -> Response {
    let orgs = match list_orgs(req.state, req.auth).await {
        Ok(list) => list.orgs,
        Err(failure) => return failure_page(req, failure),
    };
    let invitations = match my_invitations(req.state, req.auth).await {
        Ok(list) => list.invitations,
        Err(failure) => return failure_page(req, failure),
    };
    let can_create = may_create_org(req.state, principal).await;
    let cards: Vec<OrgCard<'_>> = orgs
        .iter()
        .map(|org| OrgCard {
            handle: &org.handle,
            display_name: org.display_name.as_deref(),
            role: org.role.as_deref().unwrap_or_default(),
        })
        .collect();
    let rows = invitation_rows(&invitations, |_| false);
    signed_in_page(req, principal, status, |csrf, viewer| {
        let view = OrgsView {
            csrf,
            orgs: &cards,
            invitations: &rows,
            can_create,
            notice: notes.notice,
            error: notes.error,
        };
        orgs_page(viewer, &view).into_string()
    })
}

/// `GET /orgs/new`: the form that creates an organization, for those allowed to create one.
async fn new_form(page: PageRequest) -> Response {
    let req = page.req();
    let principal = match page.principal() {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    if !may_create_org(&page.state, &principal).await {
        return req.refuse(Refusal::new(ProblemKind::Forbidden, CREATE_DETAIL));
    }
    let values = NewOrgForm {
        csrf: "",
        handle: "",
        display_name: "",
        handle_error: None,
        form_error: None,
    };
    render_new(req, &principal, StatusCode::OK, values)
}

/// The creation form with the values it holds; `values.csrf` is replaced by the page's value.
fn render_new(
    req: Req<'_>,
    principal: &Principal,
    status: StatusCode,
    values: NewOrgForm<'_>,
) -> Response {
    signed_in_page(req, principal, status, |csrf, viewer| {
        new_org_page(viewer, &NewOrgForm { csrf, ..values }).into_string()
    })
}

/// `POST /orgs`: create an organization owned by the caller.
async fn create_submit(post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let handle = field(&post, "handle");
    let display_name = field(&post, "display_name");
    let request = CreateOrgRequest {
        handle: handle.clone(),
        display_name: Some(display_name.clone()),
    };
    match create_org(&post.state, &auth, &request).await {
        Ok(org) => redirect(&format!(
            "{}?done=created",
            org_path(&org.handle, "/settings")
        )),
        Err(failure) => {
            let on_handle = match &failure {
                OrgFailure::Field(error) => error.field == "handle",
                OrgFailure::Refused(refusal) => refusal.kind == ProblemKind::NameTaken,
            };
            let (status, message) = failure_parts(&failure);
            let values = NewOrgForm {
                csrf: "",
                handle: &handle,
                display_name: &display_name,
                handle_error: on_handle.then_some(message),
                form_error: (!on_handle).then_some(message),
            };
            render_new(Req::of_post(&post, &auth), &post.principal, status, values)
        }
    }
}

/// The orgs page again after a refused answer to an invitation.
async fn orgs_failure(req: Req<'_>, principal: &Principal, failure: &OrgFailure) -> Response {
    let (status, message) = failure_parts(failure);
    let notes = Notes {
        error: Some(message),
        ..Notes::default()
    };
    render_orgs(req, principal, status, &notes).await
}

/// `POST /invitations/{org}/accept`: the caller joins with the role the invitation gives.
async fn accept_submit(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    match accept_invitation(&post.state, &auth, &org).await {
        Ok(_) => redirect("/orgs?done=accepted"),
        Err(failure) => orgs_failure(Req::of_post(&post, &auth), &post.principal, &failure).await,
    }
}

/// `POST /invitations/{org}/decline`: the caller withdraws its own invitation.
async fn decline_submit(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let own = post.principal.account.handle.clone();
    match withdraw_invitation(&post.state, &auth, (&org, &own)).await {
        Ok(()) => redirect("/orgs?done=declined"),
        Err(failure) => orgs_failure(Req::of_post(&post, &auth), &post.principal, &failure).await,
    }
}

/// The invitations in the form the pages show.
pub(crate) fn invitation_rows(
    invitations: &[InvitationInfo],
    can_withdraw: impl Fn(&InvitationInfo) -> bool,
) -> Vec<InvitationRow<'_>> {
    invitations
        .iter()
        .map(|invite| InvitationRow {
            org: &invite.org,
            handle: &invite.handle,
            role: &invite.role,
            invited_by: &invite.invited_by,
            created_at: &invite.created_at,
            can_withdraw: can_withdraw(invite),
        })
        .collect()
}
