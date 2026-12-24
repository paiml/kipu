// SPDX-License-Identifier: Apache-2.0
//! The access tab of a model in the browser: the accounts and teams with a role on it, with forms
//! to give a role, change it and take it away. Each form calls the same functions as the JSON
//! routes in `access_api`. A caller who may not manage the model gets the settings tab's
//! not-found page on the tab and a refusal on the forms.

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::Router;
use kipu_core::access::Action;
use kipu_core::urls;
use kipu_core::wire_orgs::RoleRequest;
use kipu_meta::Repo;
use kipu_web::model_access::{model_access_page, AccessForm};

use crate::access_api::{list_access, remove_access, set_access};
use crate::auth::Auth;
use crate::csrf;
use crate::http::{html_with_optional_cookie, see_other_with_cookies};
use crate::model_pages::{query_value, with_header, RepoPage};
use crate::models::default_head;
use crate::orgs::OrgFailure;
use crate::repo_auth::authorize;
use crate::settings::BrowserPost;
use crate::settings_pages::{missing, signed_in_or_problem};
use crate::state::AppState;

/// The role a new grant starts with in the add form.
const DEFAULT_ROLE: &str = "read";

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/models/{ns}/{name}/settings/access",
            get(access_page).post(add_access),
        )
        .route(
            "/models/{ns}/{name}/settings/access/{kind}/{subject}/role",
            post(change_role),
        )
        .route(
            "/models/{ns}/{name}/settings/access/{kind}/{subject}/remove",
            post(remove_role),
        )
}

/// What the access page shows beyond the list: a notice or an error, and what the add form holds.
#[derive(Default)]
struct Notes<'a> {
    notice: Option<&'a str>,
    error: Option<&'a str>,
    name_error: Option<&'a str>,
    kind: &'a str,
    name: &'a str,
    role: &'a str,
}

/// The notes of an empty add form.
fn blank() -> Notes<'static> {
    Notes {
        kind: "account",
        role: DEFAULT_ROLE,
        ..Notes::default()
    }
}

/// The signed-in caller of a browser form.
fn auth_of(post: &BrowserPost) -> Auth {
    Auth(Some(post.principal.clone()))
}

/// `GET /models/{ns}/{name}/settings/access`.
async fn access_page(page: RepoPage) -> Response {
    if !crate::model_pages::may(&page.auth, &page.repo, Action::ManageSettings) {
        return missing(&page.state, &page.uri, &page.headers);
    }
    let notice = query_value(&page.uri, "changed").map(|_| "Access changed.");
    let notes = Notes { notice, ..blank() };
    let (repo, status) = (&page.repo, StatusCode::OK);
    render_access(&page.state, &page.auth, &page.headers, repo, status, &notes).await
}

/// The access page for `repo`, which the caller may manage.
async fn render_access(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    repo: &Repo,
    status: StatusCode,
    notes: &Notes<'_>,
) -> Response {
    let principal = match signed_in_or_problem(state, auth, headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let access = match list_access(state, auth, (&repo.namespace, &repo.name)).await {
        Ok(list) => list.access,
        Err(failure) => return failure.into_api(state),
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let viewer = principal.viewer(&csrf);
    let form = AccessForm {
        csrf: &csrf,
        access: &access,
        can_manage: true,
        kind: notes.kind,
        name: notes.name,
        role: notes.role,
        notice: notes.notice,
        error: notes.error,
        name_error: notes.name_error,
    };
    let head = default_head(state, repo).await;
    let html = with_header(
        state,
        auth,
        repo,
        (&repo.default_branch, false),
        head,
        |header| model_access_page(&viewer, header, &form).into_string(),
    )
    .await;
    html_with_optional_cookie(status, html, set_cookie)
}

/// The access page again, with the reason a change was refused. A field error is a 422, and a
/// refusal keeps its own status.
async fn refuse_change(
    post: &BrowserPost,
    repo: &Repo,
    draft: Notes<'_>,
    failure: OrgFailure,
) -> Response {
    let (status, message) = match failure {
        OrgFailure::Field(error) => (StatusCode::UNPROCESSABLE_ENTITY, error.message),
        OrgFailure::Refused(refusal) => (refusal.kind.status(), refusal.detail),
    };
    let notes = Notes {
        error: Some(message),
        ..draft
    };
    render_access(
        &post.state,
        &auth_of(post),
        &post.headers,
        repo,
        status,
        &notes,
    )
    .await
}

/// The repository of a form, when the caller may manage its settings; otherwise the refusal.
async fn manageable(post: &BrowserPost, namespace: &str, name: &str) -> Result<Repo, Response> {
    authorize(
        &post.state,
        &auth_of(post),
        namespace,
        name,
        Action::ManageSettings,
    )
    .await
    .map_err(|refusal| refusal.into_api(&post.state))
}

/// Give `role` to the account or team `subject` of `kind` on the model, then go back to the tab
/// or show it again with the reason.
async fn give_role(
    post: &BrowserPost,
    (namespace, name): (&str, &str),
    (kind, subject, role): (&str, &str, &str),
) -> Response {
    let repo = match manageable(post, namespace, name).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    let request = RoleRequest {
        role: role.to_owned(),
    };
    let target = (namespace, name, kind, subject);
    match set_access(&post.state, &auth_of(post), target, &request).await {
        Ok(()) => see_other_with_cookies(&changed_location(namespace, name), &[]),
        Err(failure) => {
            let draft = Notes {
                kind,
                name: subject,
                role,
                ..Notes::default()
            };
            refuse_change(post, &repo, draft, failure).await
        }
    }
}

/// The tab's address after a change, with a notice.
fn changed_location(namespace: &str, name: &str) -> String {
    format!(
        "{}/settings/access?changed=1",
        urls::model_path(namespace, name)
    )
}

/// `POST /models/{ns}/{name}/settings/access`: give a role from the add form.
async fn add_access(
    Path((namespace, name)): Path<(String, String)>,
    post: BrowserPost,
) -> Response {
    let kind = post
        .fields
        .get("kind")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let subject = post
        .fields
        .get("name")
        .unwrap_or_default()
        .trim()
        .to_owned();
    let role = post
        .fields
        .get("role")
        .unwrap_or_default()
        .trim()
        .to_owned();
    give_role(&post, (&namespace, &name), (&kind, &subject, &role)).await
}

/// `POST /models/{ns}/{name}/settings/access/{kind}/{subject}/role`: change a role.
async fn change_role(
    Path((namespace, name, kind, subject)): Path<(String, String, String, String)>,
    post: BrowserPost,
) -> Response {
    let role = post
        .fields
        .get("role")
        .unwrap_or_default()
        .trim()
        .to_owned();
    give_role(&post, (&namespace, &name), (&kind, &subject, &role)).await
}

/// `POST /models/{ns}/{name}/settings/access/{kind}/{subject}/remove`: take a role away.
async fn remove_role(
    Path((namespace, name, kind, subject)): Path<(String, String, String, String)>,
    post: BrowserPost,
) -> Response {
    let repo = match manageable(&post, &namespace, &name).await {
        Ok(repo) => repo,
        Err(response) => return response,
    };
    let target = (
        namespace.as_str(),
        name.as_str(),
        kind.as_str(),
        subject.as_str(),
    );
    match remove_access(&post.state, &auth_of(&post), target).await {
        Ok(()) => see_other_with_cookies(&changed_location(&namespace, &name), &[]),
        Err(failure) => refuse_change(&post, &repo, Notes::default(), failure).await,
    }
}
