// SPDX-License-Identifier: Apache-2.0
//! Team pages in the browser: the teams of an organization, one team with its members, and the
//! forms that create a team, add or remove a member, and delete a team. Every form calls the same
//! functions as the JSON routes in `teams`, and a refused form shows its page again with the reason.

use axum::extract::Path;
use axum::http::{StatusCode, Uri};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use kipu_core::org_access::OrgAction;
use kipu_core::OrgRole;
use kipu_web::teams::{team_page, teams_page, TeamView, TeamsView};

use crate::auth::{percent_encode, Auth, Principal};
use crate::model_pages::query_value;
use crate::org_page_parts::{
    failure_page, failure_parts, field, org_path, redirect, signed_in_page, PageRequest, Req,
};
use crate::orgs::{org_for, OrgCaller, OrgFailure, READ_SCOPE};
use crate::settings::BrowserPost;
use crate::state::AppState;
use crate::teams;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/orgs/{org}/teams", get(teams_get).post(create_post))
        .route("/orgs/{org}/teams/{team}", get(team_get))
        .route("/orgs/{org}/teams/{team}/members", post(add_post))
        .route(
            "/orgs/{org}/teams/{team}/members/{handle}/remove",
            post(remove_post),
        )
        .route("/orgs/{org}/teams/{team}/delete", post(delete_post))
}

/// What a team page says beyond its list, and what its form holds.
#[derive(Default)]
struct Notes<'a> {
    notice: Option<&'a str>,
    error: Option<&'a str>,
    typed: &'a str,
    field_error: Option<&'a str>,
}

impl<'a> Notes<'a> {
    /// The notes for a refused form: an invalid value is reported beside the field that holds
    /// `typed`, anything else above the page.
    fn refused(failure: &OrgFailure, typed: &'a str) -> (StatusCode, Self) {
        let (status, message) = failure_parts(failure);
        let on_field = matches!(failure, OrgFailure::Field(_));
        let notes = Notes {
            notice: None,
            error: (!on_field).then_some(message),
            typed,
            field_error: on_field.then_some(message),
        };
        (status, notes)
    }

    /// The notes of a page with the notice that a redirect after a change asks for.
    fn after(uri: &Uri) -> Self {
        let notice = if query_value(uri, "deleted").is_some() {
            Some("Team deleted.")
        } else {
            query_value(uri, "saved").map(|_| "Saved.")
        };
        Notes {
            notice,
            ..Notes::default()
        }
    }
}

/// Whether the caller is an owner of the organization and may manage its teams.
fn flags(caller: &OrgCaller) -> (bool, bool) {
    let is_owner = caller.role == Some(OrgRole::Owner);
    let can_manage = caller.require(OrgAction::ManageTeams).is_ok();
    (is_owner, can_manage)
}

/// The teams page of `org`, with the notes; the caller must be a member to see it.
async fn render_teams(
    req: Req<'_>,
    principal: &Principal,
    org: &str,
    status: StatusCode,
    notes: &Notes<'_>,
) -> Response {
    let caller = match org_for(req.state, req.auth, org, READ_SCOPE).await {
        Ok(caller) => caller,
        Err(refusal) => return req.refuse(refusal),
    };
    let listed = match teams::list_teams(req.state, req.auth, org).await {
        Ok(listed) => listed,
        Err(failure) => return failure_page(req, failure),
    };
    let (is_owner, can_manage) = flags(&caller);
    signed_in_page(req, principal, status, |csrf, viewer| {
        let view = TeamsView {
            org: &caller.org.handle,
            is_owner,
            csrf,
            teams: &listed.teams,
            can_manage,
            name: notes.typed,
            notice: notes.notice,
            error: notes.error,
            name_error: notes.field_error,
        };
        teams_page(Some(viewer), &view).into_string()
    })
}

/// The page of one team, with the notes; the caller must be a member to see it.
async fn render_team(
    req: Req<'_>,
    principal: &Principal,
    (org, team): (&str, &str),
    status: StatusCode,
    notes: &Notes<'_>,
) -> Response {
    let caller = match org_for(req.state, req.auth, org, READ_SCOPE).await {
        Ok(caller) => caller,
        Err(refusal) => return req.refuse(refusal),
    };
    let members = match teams::team_members(req.state, req.auth, (org, team)).await {
        Ok(listed) => listed.members,
        Err(failure) => return failure_page(req, failure),
    };
    let (is_owner, can_manage) = flags(&caller);
    signed_in_page(req, principal, status, |csrf, viewer| {
        let view = TeamView {
            org: &caller.org.handle,
            is_owner,
            team,
            csrf,
            members: &members,
            can_manage,
            handle: notes.typed,
            notice: notes.notice,
            error: notes.error,
            handle_error: notes.field_error,
        };
        team_page(Some(viewer), &view).into_string()
    })
}

/// `GET /orgs/{org}/teams`.
async fn teams_get(Path(org): Path<String>, page: PageRequest) -> Response {
    let principal = match page.principal() {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let notes = Notes::after(&page.uri);
    render_teams(page.req(), &principal, &org, StatusCode::OK, &notes).await
}

/// `GET /orgs/{org}/teams/{team}`.
async fn team_get(Path((org, team)): Path<(String, String)>, page: PageRequest) -> Response {
    let principal = match page.principal() {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let notes = Notes::after(&page.uri);
    let target = (org.as_str(), team.as_str());
    render_team(page.req(), &principal, target, StatusCode::OK, &notes).await
}

/// The address of a team page, with the given query suffix.
fn team_location(org: &str, team: &str, query: &str) -> String {
    format!(
        "/orgs/{}/teams/{}{query}",
        percent_encode(org),
        percent_encode(team)
    )
}

/// `POST /orgs/{org}/teams`: create a team, then show the list.
async fn create_post(Path(org): Path<String>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let name = field(&post, "name").trim().to_owned();
    match teams::create_team(&post.state, &auth, &org, &name).await {
        Ok(_) => redirect(&org_path(&org, "/teams?saved=1")),
        Err(failure) => {
            let (status, notes) = Notes::refused(&failure, &name);
            let req = Req::of_post(&post, &auth);
            render_teams(req, &post.principal, &org, status, &notes).await
        }
    }
}

/// `POST /orgs/{org}/teams/{team}/members`: add a member of the organization to the team.
async fn add_post(Path((org, team)): Path<(String, String)>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let handle = field(&post, "handle").trim().to_owned();
    let result = teams::add_team_member(&post.state, &auth, (&org, &team, &handle)).await;
    let after = team_location(&org, &team, "?saved=1");
    team_answer(&post, (&org, &team), result, &after, &handle).await
}

/// `POST /orgs/{org}/teams/{team}/members/{handle}/remove`: take a member off the team.
async fn remove_post(
    Path((org, team, handle)): Path<(String, String, String)>,
    post: BrowserPost,
) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let result = teams::remove_team_member(&post.state, &auth, (&org, &team, &handle)).await;
    let after = team_location(&org, &team, "?saved=1");
    team_answer(&post, (&org, &team), result, &after, "").await
}

/// `POST /orgs/{org}/teams/{team}/delete`: delete the team, then show the list.
async fn delete_post(Path((org, team)): Path<(String, String)>, post: BrowserPost) -> Response {
    let auth = Auth(Some(post.principal.clone()));
    let result = teams::delete_team(&post.state, &auth, (&org, &team)).await;
    let after = org_path(&org, "/teams?deleted=1");
    team_answer(&post, (&org, &team), result, &after, "").await
}

/// The answer to a form on a team's page: a redirect to `after`, or the page again with the
/// reason and what was `typed`.
async fn team_answer(
    post: &BrowserPost,
    target: (&str, &str),
    result: Result<(), OrgFailure>,
    after: &str,
    typed: &str,
) -> Response {
    let Err(failure) = result else {
        return redirect(after);
    };
    let auth = Auth(Some(post.principal.clone()));
    let (status, notes) = Notes::refused(&failure, typed);
    render_team(
        Req::of_post(post, &auth),
        &post.principal,
        target,
        status,
        &notes,
    )
    .await
}
