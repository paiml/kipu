// SPDX-License-Identifier: Apache-2.0
//! CSRF protection for the JSON API when it is called from a browser session. A bearer token
//! cannot be sent by another site, so token calls need nothing. A session cookie can, so a
//! state-changing `/api/v1` call made with one must repeat the CSRF value in the `X-CSRF-Token`
//! header, which a page can send and another site cannot read (the double-submit pattern).

use axum::extract::{Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::Response;

use crate::auth::{Auth, Credential};
use crate::csrf;
use crate::problem::ProblemKind;
use crate::repo_auth::api_problem;
use crate::state::AppState;

/// Header that carries the CSRF value on API calls.
pub(crate) const CSRF_HEADER: &str = "x-csrf-token";
const DETAIL: &str = "Send the page's CSRF value in the X-CSRF-Token header.";

/// Refuse a state-changing API call made with a session cookie unless it carries the CSRF header.
pub(crate) async fn require_csrf_for_sessions(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    if needs_check(&request) {
        let given = request
            .headers()
            .get(CSRF_HEADER)
            .and_then(|value| value.to_str().ok());
        if !csrf::submitted_matches(request.headers(), given) {
            return api_problem(&state, ProblemKind::Forbidden, DETAIL);
        }
    }
    next.run(request).await
}

/// Whether this request changes state through `/api/v1` with a browser session.
fn needs_check(request: &Request) -> bool {
    let changes_state = !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let is_session = matches!(
        request.extensions().get::<Auth>(),
        Some(Auth(Some(principal))) if matches!(principal.credential, Credential::Session)
    );
    changes_state && is_session && request.uri().path().starts_with("/api/v1/")
}
