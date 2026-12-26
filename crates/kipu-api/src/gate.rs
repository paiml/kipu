// SPDX-License-Identifier: Apache-2.0
//! The setup gate: until first-run setup completes, every route answers 503 except the few that
//! the unlock flow and health check need.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kipu_web::pages;

use crate::compat::{is_hf_path, HfError};
use crate::http::{html_response, wants_json};
use crate::problem::{Problem, ProblemKind};
use crate::state::AppState;

/// Detail text of the setup-required problem.
const LOCKED_DETAIL: &str =
    "This instance has not been set up yet. Unlock it with the one-time token first.";

/// Middleware: pass the request through when setup is complete or the route is open, and
/// otherwise answer 503.
pub async fn setup_gate(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let open = is_open(request.method().as_str(), request.uri().path());
    if state.setup.is_complete() || open {
        return next.run(request).await;
    }
    locked_response(&state, request.uri().path(), request.headers())
}

/// Routes that answer while setup is pending: the unlock and setup forms, the health check and
/// the embedded static files.
#[must_use]
pub fn is_open(method: &str, path: &str) -> bool {
    match (method, path) {
        ("GET", "/healthz" | "/unlock") | ("POST", "/unlock" | "/setup") => true,
        ("GET", other) => other.starts_with("/static/"),
        _ => false,
    }
}

/// The 503 answer while locked: a problem for API and non-HTML clients, otherwise the page.
fn locked_response(state: &AppState, path: &str, headers: &HeaderMap) -> Response {
    if is_hf_path(path) {
        return HfError::setup_required().into_response();
    }
    if wants_json(path, headers) {
        let problem = Problem::new(
            &state.config.server.base_url,
            ProblemKind::SetupRequired,
            LOCKED_DETAIL,
        );
        return problem.into_response();
    }
    html_response(
        StatusCode::SERVICE_UNAVAILABLE,
        pages::locked_page().into_string(),
    )
}

#[cfg(test)]
mod tests {
    use super::is_open;

    #[test]
    fn only_the_unlock_flow_health_and_static_files_are_open() {
        assert!(is_open("GET", "/healthz"));
        assert!(is_open("GET", "/unlock"));
        assert!(is_open("POST", "/unlock"));
        assert!(is_open("POST", "/setup"));
        assert!(is_open("GET", "/static/style.css"));
    }

    #[test]
    fn everything_else_is_locked() {
        assert!(!is_open("GET", "/"));
        assert!(!is_open("GET", "/setup"));
        assert!(!is_open("GET", "/api/v1/models"));
        assert!(!is_open("POST", "/healthz"));
        assert!(!is_open("POST", "/static/style.css"));
        assert!(!is_open("GET", "/_design"));
    }
}
