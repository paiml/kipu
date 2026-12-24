// SPDX-License-Identifier: Apache-2.0
//! What the organization and team pages share: the parts of a request, the messages beside a
//! form, how a refusal is shown, and the redirects after a change.

use std::convert::Infallible;
use std::future::{ready, Future};

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use kipu_web::layout::Viewer;

use crate::auth::{percent_encode, Auth, Credential, Principal};
use crate::csrf;
use crate::http::{html_with_optional_cookie, respond_problem, see_other_with_cookies};
use crate::model_pages::query_value;
use crate::orgs::OrgFailure;
use crate::problem::ProblemKind;
use crate::repo_auth::Refusal;
use crate::settings::{browser_principal, BrowserPost};
use crate::state::AppState;

const TOKEN_DETAIL: &str = "Pages need a browser session. API tokens cannot use them.";

/// A page request before its handler decides who may see it.
pub(crate) struct PageRequest {
    pub(crate) state: AppState,
    pub(crate) auth: Auth,
    pub(crate) uri: Uri,
    pub(crate) headers: HeaderMap,
}

impl FromRequestParts<AppState> for PageRequest {
    type Rejection = Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Infallible>> + Send {
        ready(Ok(Self {
            state: state.clone(),
            auth: parts.extensions.get().cloned().unwrap_or(Auth(None)),
            uri: parts.uri.clone(),
            headers: parts.headers.clone(),
        }))
    }
}

impl PageRequest {
    /// The parts, borrowed, as the page builders take them.
    pub(crate) fn req(&self) -> Req<'_> {
        Req {
            state: &self.state,
            auth: &self.auth,
            uri: &self.uri,
            headers: &self.headers,
        }
    }

    /// The signed-in browser session, or the answer for everyone else.
    pub(crate) fn principal(&self) -> Result<Principal, Response> {
        browser_principal(&self.state, &self.auth, &self.uri, &self.headers)
    }

    /// Notes with the confirmation line that a redirect asked for.
    pub(crate) fn done(&self) -> Notes<'static> {
        Notes {
            notice: done_notice(&self.uri),
            ..Notes::default()
        }
    }
}

/// The parts of a browser request that every page handler needs.
#[derive(Clone, Copy)]
pub(crate) struct Req<'a> {
    pub(crate) state: &'a AppState,
    pub(crate) auth: &'a Auth,
    pub(crate) uri: &'a Uri,
    pub(crate) headers: &'a HeaderMap,
}

impl<'a> Req<'a> {
    /// The request of a POST, once its form was read and its CSRF value confirmed.
    pub(crate) fn of_post(post: &'a BrowserPost, auth: &'a Auth) -> Self {
        Self {
            state: &post.state,
            auth,
            uri: &post.uri,
            headers: &post.headers,
        }
    }

    /// The problem page for a refusal that leaves no form to show again.
    pub(crate) fn refuse(self, refusal: Refusal) -> Response {
        respond_problem(
            self.state,
            self.uri.path(),
            self.headers,
            refusal.kind,
            refusal.detail,
        )
    }
}

/// Messages a page shows beside its forms.
#[derive(Default)]
pub(crate) struct Notes<'a> {
    pub(crate) notice: Option<&'a str>,
    pub(crate) error: Option<&'a str>,
    pub(crate) confirm_error: Option<&'a str>,
    /// Handle and role of a refused invitation.
    pub(crate) invite_typed: Option<(&'a str, &'a str)>,
}

/// The status and the message for a failed operation, as the page it came from shows them.
pub(crate) fn failure_parts(failure: &OrgFailure) -> (StatusCode, &'static str) {
    match failure {
        OrgFailure::Refused(refusal) => (refusal.kind.status(), refusal.detail),
        OrgFailure::Field(error) => (StatusCode::UNPROCESSABLE_ENTITY, error.message),
    }
}

/// The problem page for an operation failure that has no form to show again.
pub(crate) fn failure_page(req: Req<'_>, failure: OrgFailure) -> Response {
    match failure {
        OrgFailure::Refused(refusal) => req.refuse(refusal),
        OrgFailure::Field(error) => {
            req.refuse(Refusal::new(ProblemKind::InvalidRequest, error.message))
        }
    }
}

/// The confirmation line for the `done` key that a redirect carries. Unknown keys show nothing.
pub(crate) fn done_notice(uri: &Uri) -> Option<&'static str> {
    Some(match query_value(uri, "done")?.as_str() {
        "saved" => "Saved.",
        "created" => "Organization created.",
        "deleted" => "Organization deleted.",
        "invited" => "Invitation sent.",
        "withdrawn" => "Invitation withdrawn.",
        "role" => "Role changed.",
        "removed" => "Member removed.",
        "accepted" => "Invitation accepted.",
        "declined" => "Invitation declined.",
        "left" => "You left the organization.",
        "key-added" => "Key added.",
        "key-revoked" => "Key revoked.",
        _ => return None,
    })
}

/// Path of a page of organization `org`, followed by `rest`.
pub(crate) fn org_path(org: &str, rest: &str) -> String {
    format!("/orgs/{}{rest}", percent_encode(org))
}

/// A 303 to `location`.
pub(crate) fn redirect(location: &str) -> Response {
    see_other_with_cookies(location, &[])
}

/// Whether an API token is used on a page. Anonymous visitors and browser sessions pass.
pub(crate) fn refuse_token(req: Req<'_>) -> Option<Response> {
    match req.auth.0.as_ref().map(|principal| &principal.credential) {
        Some(Credential::Token { .. }) => {
            Some(req.refuse(Refusal::new(ProblemKind::Forbidden, TOKEN_DETAIL)))
        }
        _ => None,
    }
}

/// Renders a page for a signed-in browser session, with the CSRF value the page's forms need.
pub(crate) fn signed_in_page(
    req: Req<'_>,
    principal: &Principal,
    status: StatusCode,
    build: impl FnOnce(&str, &Viewer<'_>) -> String,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(req.headers);
    let viewer = principal.viewer(&csrf);
    let html = build(&csrf, &viewer);
    html_with_optional_cookie(status, html, set_cookie)
}

/// The text of a form field, or the empty string when the form did not send it.
pub(crate) fn field(post: &BrowserPost, name: &str) -> String {
    post.fields.get(name).unwrap_or_default().to_owned()
}
