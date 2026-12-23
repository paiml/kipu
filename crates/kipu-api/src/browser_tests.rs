// SPDX-License-Identifier: Apache-2.0
//! A signed-in browser for the page tests: it keeps its cookies and sends forms.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};

use crate::auth_tests::{get_with, session_value_of, sign_in};
use crate::tests::{cookie_of, encode, send, text_of, Fixture, HTML, PASSWORD};

/// The content type of the browser forms.
pub(crate) const FORM: &str = "application/x-www-form-urlencoded";

/// A browser that is signed in as one account: its session cookie and the CSRF value the page
/// handed out.
pub(crate) struct Browser {
    pub(crate) cookie: String,
    pub(crate) csrf: String,
}

impl Browser {
    /// The `Cookie` header that a page request of this browser sends.
    pub(crate) fn header(&self) -> String {
        format!("{}; kipu_csrf={}", self.cookie, self.csrf)
    }
}

/// Sign `handle` in and load a form page, which gives the CSRF value.
pub(crate) async fn browser(fx: &Fixture, handle: &str) -> Browser {
    let response = sign_in(fx, handle, PASSWORD, None).await;
    let cookie = format!("kipu_session={}", session_value_of(&response).unwrap());
    let form = send(&fx.app, get_with("/models/new", Some(&cookie), Some(HTML))).await;
    let csrf = cookie_of(&form).unwrap();
    Browser { cookie, csrf }
}

/// The status, the `Location` header and the body of a form posted to `path`. The CSRF field is
/// the browser's value unless `csrf` replaces it.
pub(crate) async fn post_with_csrf(
    fx: &Fixture,
    browser: &Browser,
    path: &str,
    fields: &[(&str, &str)],
    csrf: Option<&str>,
) -> (StatusCode, String, String) {
    let mut all = fields.to_vec();
    all.push(("csrf", csrf.unwrap_or(browser.csrf.as_str())));
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, browser.header())
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&all)))
        .unwrap();
    let response = send(&fx.app, request).await;
    let status = response.status();
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    (status, location, text_of(response).await)
}

/// The status and the HTML of a page, as `browser` sees it.
pub(crate) async fn page(fx: &Fixture, browser: &Browser, path: &str) -> (StatusCode, String) {
    let response = send(&fx.app, get_with(path, Some(&browser.header()), Some(HTML))).await;
    (response.status(), text_of(response).await)
}

/// The same as [`post_with_csrf`] with the browser's own CSRF value.
pub(crate) async fn post_form(
    fx: &Fixture,
    browser: &Browser,
    path: &str,
    fields: &[(&str, &str)],
) -> (StatusCode, String, String) {
    post_with_csrf(fx, browser, path, fields, None).await
}
