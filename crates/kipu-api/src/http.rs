// SPDX-License-Identifier: Apache-2.0
//! Response helpers shared by the routes and the setup gate: content negotiation, problem and
//! HTML responses, cookies and redirects.

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};

use crate::csrf;
use crate::problem::{Problem, ProblemKind};
use crate::state::AppState;
use kipu_web::pages;

/// Whether the client explicitly accepts HTML. A bare `*/*` does not count.
#[must_use]
pub fn accepts_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|value| value.contains("text/html"))
}

/// Whether to answer with JSON: API paths always, and any client that does not accept HTML.
#[must_use]
pub fn wants_json(path: &str, headers: &HeaderMap) -> bool {
    path.starts_with("/api/") || !accepts_html(headers)
}

/// A problem response, as JSON or as an HTML error page according to the client.
#[must_use]
pub fn respond_problem(
    state: &AppState,
    path: &str,
    headers: &HeaderMap,
    kind: ProblemKind,
    detail: &str,
) -> Response {
    if wants_json(path, headers) {
        return Problem::new(&state.config.server.base_url, kind, detail).into_response();
    }
    let html = pages::error_page(kind.status().as_u16(), kind.title(), detail).into_string();
    html_response(kind.status(), html)
}

/// An HTML response with the given status.
#[must_use]
pub fn html_response(status: StatusCode, html: String) -> Response {
    (status, Html(html)).into_response()
}

/// An HTML response that also sets the CSRF cookie to `csrf`.
#[must_use]
pub fn html_with_cookie(status: StatusCode, html: String, csrf: &str) -> Response {
    (
        status,
        [(header::SET_COOKIE, csrf::set_cookie(csrf))],
        Html(html),
    )
        .into_response()
}

/// An HTML response that also sets `set_cookie` when one is given.
#[must_use]
pub fn html_with_optional_cookie(
    status: StatusCode,
    html: String,
    set_cookie: Option<String>,
) -> Response {
    match set_cookie {
        Some(line) => (status, [(header::SET_COOKIE, line)], Html(html)).into_response(),
        None => html_response(status, html),
    }
}

/// A 303 redirect to `location` that sends every line in `set_cookies` as its own Set-Cookie
/// header. Lines that are not valid header text are skipped; every caller builds them from
/// ASCII, so none are.
#[must_use]
pub fn see_other_with_cookies(location: &str, set_cookies: &[String]) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(location) {
        headers.insert(header::LOCATION, value);
    }
    for line in set_cookies {
        if let Ok(value) = HeaderValue::from_str(line) {
            headers.append(header::SET_COOKIE, value);
        }
    }
    response
}

/// The response with a `Retry-After` header of `seconds`.
#[must_use]
pub fn with_retry_after(mut response: Response, seconds: u64) -> Response {
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(header::RETRY_AFTER, value);
    }
    response
}

/// A 303 redirect to `location`, with the CSRF cookie expired.
#[must_use]
pub fn see_other_clearing_csrf(location: &'static str) -> Response {
    (
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, location),
            (header::SET_COOKIE, csrf::CLEAR_COOKIE),
        ],
    )
        .into_response()
}

/// The first non-empty value of the cookie whose `name=` prefix is `prefix`, from any `Cookie` line.
#[must_use]
pub fn cookie_value(headers: &HeaderMap, prefix: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().strip_prefix(prefix))
        .find(|value| !value.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn accept(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_str(value).unwrap());
        headers
    }

    #[test]
    fn explicit_html_accept_is_html_and_wildcard_is_not() {
        assert!(accepts_html(&accept("text/html,application/xhtml+xml")));
        assert!(!accepts_html(&accept("*/*")));
        assert!(!accepts_html(&HeaderMap::new()));
    }

    #[test]
    fn api_paths_are_json_even_for_html_clients() {
        assert!(wants_json("/api/v1/models", &accept("text/html")));
        assert!(!wants_json("/", &accept("text/html")));
        assert!(wants_json("/", &accept("application/json")));
    }

    #[test]
    fn redirect_with_cookies_sends_each_cookie_line() {
        let lines = ["a=1; Path=/".to_owned(), "b=2; Path=/".to_owned()];
        let response = see_other_with_cookies("/home", &lines);
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/home");
        let cookies: Vec<&str> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, ["a=1; Path=/", "b=2; Path=/"]);
    }

    #[test]
    fn retry_after_is_added_to_any_response() {
        let response = with_retry_after(StatusCode::TOO_MANY_REQUESTS.into_response(), 42);
        assert_eq!(response.headers()[header::RETRY_AFTER], "42");
    }

    #[test]
    fn redirect_expires_the_csrf_cookie() {
        let response = see_other_clearing_csrf("/");
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "/");
        let cookies: Vec<&str> = response
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert!(cookies.iter().any(|c| c.contains("Max-Age=0")));
    }
}
