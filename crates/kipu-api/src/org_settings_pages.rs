// SPDX-License-Identifier: Apache-2.0
//! The settings page of an organization, for its owners: profile, policy and deletion.

use axum::extract::Path;
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use kipu_core::org_access::OrgAction;
use kipu_core::wire_orgs::UpdateOrgRequest;
use kipu_web::org_settings::{org_settings_page, OrgSettingsForm};
use kipu_web::orgs::OrgHeader;

use crate::auth::{Auth, Principal};
use crate::org_page_parts::{
    failure_parts, org_path, redirect, signed_in_page, Notes, PageRequest, Req,
};
use crate::orgs::{delete_org, org_for, update_org, OrgFailure, READ_SCOPE};
use crate::settings::BrowserPost;
use crate::state::AppState;
use crate::tokens::Fields;

const CONFIRM_MESSAGE: &str = "Type the handle of this organization to confirm.";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/orgs/{org}/settings",
            get(settings_page).post(settings_submit),
        )
        .route("/orgs/{org}/settings/delete", post(delete_submit))
}

/// `GET /orgs/{org}/settings`: the profile, policy and deletion, for owners.
async fn settings_page(Path(org): Path<String>, page: PageRequest) -> Response {
    let req = page.req();
    match page.principal() {
        Ok(principal) => {
            render_settings(req, &principal, &org, StatusCode::OK, None, &page.done()).await
        }
        Err(response) => response,
    }
}

/// The settings page of `org`. `typed` holds the values a refused form sent, shown back as typed.
async fn render_settings(
    req: Req<'_>,
    principal: &Principal,
    org: &str,
    status: StatusCode,
    typed: Option<&Fields>,
    notes: &Notes<'_>,
) -> Response {
    let caller = match org_for(req.state, req.auth, org, READ_SCOPE).await {
        Ok(caller) => caller,
        Err(refusal) => return req.refuse(refusal),
    };
    if let Err(refusal) = caller.require(OrgAction::EditProfile) {
        return req.refuse(refusal);
    }
    let profile = &caller.org.profile;
    signed_in_page(req, principal, status, |csrf, viewer| {
        let header = OrgHeader {
            handle: &caller.org.handle,
            display_name: Some(&profile.display_name),
            is_owner: true,
        };
        let form = settings_form(csrf, typed, profile, notes);
        org_settings_page(viewer, &header, &form).into_string()
    })
}

/// The settings form: the stored profile, or the values a refused form sent when `typed` is set.
fn settings_form<'a>(
    csrf: &'a str,
    typed: Option<&'a Fields>,
    profile: &'a kipu_meta::OrgProfile,
    notes: &Notes<'a>,
) -> OrgSettingsForm<'a> {
    let value = |key: &str, saved: &'a str| -> &'a str {
        typed.map_or(saved, |fields| fields.get(key).unwrap_or_default())
    };
    OrgSettingsForm {
        csrf,
        display_name: value("display_name", &profile.display_name),
        display_name_visibility: value(
            "display_name_visibility",
            profile.display_name_visibility.as_str(),
        ),
        description: value("description", &profile.description),
        description_visibility: value(
            "description_visibility",
            profile.description_visibility.as_str(),
        ),
        website: value("website", &profile.website),
        website_visibility: value("website_visibility", profile.website_visibility.as_str()),
        members_visibility: value("members_visibility", profile.members_visibility.as_str()),
        allow_member_repo_create: typed.map_or(profile.allow_member_repo_create, |fields| {
            fields.get("allow_member_repo_create").is_some()
        }),
        require_signatures: typed.map_or(profile.require_signatures, |fields| {
            fields.get("require_signatures").is_some()
        }),
        notice: notes.notice,
        error: notes.error,
        confirm_error: notes.confirm_error,
    }
}

/// The settings page again after a refused operation, with the values the form sent.
async fn settings_failure(
    req: Req<'_>,
    principal: &Principal,
    org: &str,
    fields: &Fields,
    failure: &OrgFailure,
) -> Response {
    let (status, message) = failure_parts(failure);
    let notes = Notes {
        error: Some(message),
        ..Notes::default()
    };
    render_settings(req, principal, org, status, Some(fields), &notes).await
}

/// `POST /orgs/{org}/settings`: save the profile and policy.
async fn settings_submit(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let request = profile_request(&post.fields);
    match update_org(&post.state, &auth, &org, &request).await {
        Ok(_) => redirect(&format!("{}?done=saved", org_path(&org, "/settings"))),
        Err(failure) => {
            let req = Req::of_post(&post, &auth);
            settings_failure(req, &post.principal, &org, &post.fields, &failure).await
        }
    }
}

/// The profile change that a settings form asks for. Unchecked boxes are absent from the form,
/// so the repository-creation policy is always sent and an unchecked box clears it.
fn profile_request(fields: &Fields) -> UpdateOrgRequest {
    let text = |name: &str| fields.get(name).map(str::to_owned);
    UpdateOrgRequest {
        display_name: text("display_name"),
        display_name_visibility: text("display_name_visibility"),
        description: text("description"),
        description_visibility: text("description_visibility"),
        website: text("website"),
        website_visibility: text("website_visibility"),
        members_visibility: text("members_visibility"),
        allow_member_repo_create: Some(fields.get("allow_member_repo_create").is_some()),
        require_signatures: Some(fields.get("require_signatures").is_some()),
    }
}

/// `POST /orgs/{org}/settings/delete`: delete the organization when its handle is typed.
async fn delete_submit(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let req = Req::of_post(&post, &auth);
    let typed = post.fields.get("confirm").unwrap_or_default().trim();
    if !typed.eq_ignore_ascii_case(&org) {
        let notes = Notes {
            confirm_error: Some(CONFIRM_MESSAGE),
            ..Notes::default()
        };
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        return render_settings(
            req,
            &post.principal,
            &org,
            status,
            Some(&post.fields),
            &notes,
        )
        .await;
    }
    match delete_org(&post.state, &auth, &org).await {
        Ok(()) => redirect("/orgs?done=deleted"),
        Err(failure) => settings_failure(req, &post.principal, &org, &post.fields, &failure).await,
    }
}
