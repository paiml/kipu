// SPDX-License-Identifier: Apache-2.0
//! Account settings for browsers: `GET /settings`, the profile page and its form, and the
//! password form.
//!
//! These routes serve per-user pages, so every answer carries `Cache-Control: no-store`. A
//! caller must hold a browser session. An anonymous browser is sent to sign in, an anonymous API
//! client gets 401, and a bearer token gets 403, because tokens never change the account. Each
//! POST checks the caller first, then reads the body, then checks the CSRF value, then the values.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{FromRequest, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::{from_fn, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_core::timestamp;
use kipu_meta::{AuditEvent, MetaError, NewSession};
use kipu_web::account::{account_page, AccountView, FormNotice};

use crate::auth::{require_signed_in, Auth, Credential, Principal};
use crate::csrf;
use crate::http::{
    html_with_optional_cookie, respond_problem, see_other_with_cookies, with_retry_after,
};
use crate::password::{hash_password, verify_password};
use crate::problem::{Problem, ProblemKind};
use crate::session;
use crate::state::AppState;
use crate::tokens::{read_form_up_to, Fields, FormError, MAX_FORM_BYTES};
use crate::validate::{is_plain_text, validate_password_policy, FieldError};

/// Most characters in a display name.
const MAX_DISPLAY_NAME_CHARS: usize = 100;
/// Fewest characters in an email address.
const MIN_EMAIL_CHARS: usize = 3;
/// Most characters in an email address.
const MAX_EMAIL_CHARS: usize = 254;
/// Detail written to the audit log when an event carries no structured data.
pub(crate) const EMPTY_DETAIL: &str = "{}";
/// Where the settings entry point leads.
const PROFILE_PATH: &str = "/settings/profile";
const CSRF_DETAIL: &str = "The form could not be verified. Reload the page and try again.";
const FORM_DETAIL: &str = "The form could not be read. Reload the page and try again.";
const TOKEN_DETAIL: &str =
    "API tokens cannot change account settings. Sign in with a browser session.";
const THROTTLED_DETAIL: &str =
    "Too many wrong current passwords. Wait a few minutes and try again.";
const INTERNAL_DETAIL: &str = "The change could not be completed. Try again later.";
const PROFILE_SAVED: &str = "Profile saved.";
const PASSWORD_SAVED: &str = "Password changed. Other sessions were signed out.";
const DISPLAY_NAME_MESSAGE: &str = "Use 1 to 100 characters, without control characters.";
const EMAIL_MESSAGE: &str =
    "Enter an address with one @, a dot in the domain and no spaces, 3 to 254 characters long.";
const WRONG_CURRENT: &str = "That is not your current password.";
const MISMATCH: &str = "The two new passwords do not match.";
const SAME_PASSWORD: &str = "Choose a password that differs from your current one.";

/// The settings routes: the entry point, the profile page and form, and the password form.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings", get(settings_root))
        .route("/settings/profile", get(profile_page).post(profile_submit))
        .route("/settings/password", post(password_submit))
        .layer(from_fn(no_store))
}

/// Adds `Cache-Control: no-store` to a response. Used by every route that serves per-user pages.
pub(crate) async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The signed-in browser session behind a request. Anonymous callers and bearer tokens are
/// answered here, so a handler only sees a browser session.
pub(crate) fn browser_principal(
    state: &AppState,
    auth: &Auth,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Principal, Response> {
    let path_and_query = uri.path_and_query().map_or(uri.path(), |pq| pq.as_str());
    let principal = require_signed_in(auth, path_and_query, headers, state)?;
    match principal.credential {
        Credential::Session => Ok(principal),
        Credential::Token { .. } => Err(Problem::new(
            &state.config.server.base_url,
            ProblemKind::Forbidden,
            TOKEN_DETAIL,
        )
        .into_response()),
    }
}

/// The browser session behind a POST, with its form fields once the CSRF value is confirmed.
pub(crate) async fn browser_post(
    state: &AppState,
    auth: &Auth,
    uri: &Uri,
    headers: &HeaderMap,
    body: Body,
) -> Result<(Principal, Fields), Response> {
    browser_post_up_to(state, auth, (uri, headers), body, MAX_FORM_BYTES).await
}

/// The same as [`browser_post`] for a form of at most `limit` bytes.
pub(crate) async fn browser_post_up_to(
    state: &AppState,
    auth: &Auth,
    (uri, headers): (&Uri, &HeaderMap),
    body: Body,
    limit: usize,
) -> Result<(Principal, Fields), Response> {
    let principal = browser_principal(state, auth, uri, headers)?;
    let fields = read_form_up_to(body, limit)
        .await
        .map_err(|err| form_refused(state, uri, headers, err))?;
    if !csrf::submitted_matches(headers, fields.get("csrf")) {
        return Err(respond_problem(
            state,
            uri.path(),
            headers,
            ProblemKind::Forbidden,
            CSRF_DETAIL,
        ));
    }
    Ok((principal, fields))
}

/// A POST from a signed-in browser whose form was read and whose CSRF value was confirmed. As an
/// extractor it refuses the request with the right response when any of that fails.
pub(crate) struct BrowserPost {
    pub(crate) state: AppState,
    pub(crate) principal: Principal,
    pub(crate) fields: Fields,
    pub(crate) uri: Uri,
    pub(crate) headers: HeaderMap,
}

impl FromRequest<AppState> for BrowserPost {
    type Rejection = Response;

    async fn from_request(request: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        let (parts, body) = request.into_parts();
        let auth = parts
            .extensions
            .get::<Auth>()
            .cloned()
            .unwrap_or(Auth(None));
        let (principal, fields) =
            browser_post(state, &auth, &parts.uri, &parts.headers, body).await?;
        Ok(Self {
            state: state.clone(),
            principal,
            fields,
            uri: parts.uri,
            headers: parts.headers,
        })
    }
}

/// The answer for a form body that could not be read.
fn form_refused(state: &AppState, uri: &Uri, headers: &HeaderMap, err: FormError) -> Response {
    tracing::debug!(?err, path = uri.path(), "settings form refused");
    respond_problem(
        state,
        uri.path(),
        headers,
        ProblemKind::InvalidRequest,
        FORM_DETAIL,
    )
}

/// Log a failed store call without any request data, and answer with the generic 500.
pub(crate) fn store_failure(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
    err: &MetaError,
) -> Response {
    tracing::error!(error = %err, path = uri.path(), "settings request failed");
    internal_failure(state, uri, headers)
}

/// The 404 page with `detail`, for something that does not exist or is not the caller's.
pub(crate) fn page_not_found(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
    detail: &str,
) -> Response {
    respond_problem(state, uri.path(), headers, ProblemKind::NotFound, detail)
}

/// The generic 500 answer for a failed settings request.
pub(crate) fn internal_failure(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response {
    respond_problem(
        state,
        uri.path(),
        headers,
        ProblemKind::Internal,
        INTERNAL_DETAIL,
    )
}

/// Append an audit event stamped now. The event carries no client address.
pub(crate) async fn audit(
    state: &AppState,
    actor: &str,
    action: &str,
    target: String,
    detail: String,
) -> Result<(), MetaError> {
    state
        .meta
        .append_audit(AuditEvent {
            at: timestamp::now_rfc3339(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            target,
            detail,
            ip: None,
        })
        .await
}

/// Field errors as the `(field, message)` pairs that the account and token pages take.
pub(crate) fn field_pairs(errors: &[FieldError]) -> Vec<(&'static str, &'static str)> {
    errors
        .iter()
        .map(|error| (error.field, error.message))
        .collect()
}

/// `GET /settings`: sends a signed-in browser on to the profile page.
pub async fn settings_root(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    match browser_principal(&state, &auth, &uri, &headers) {
        Ok(_) => see_other_with_cookies(PROFILE_PATH, &[]),
        Err(response) => response,
    }
}

/// What the account page shows: the status, the two profile values, and the form notice.
struct AccountPage<'a> {
    status: StatusCode,
    display_name: &'a str,
    email: &'a str,
    success: Option<&'a str>,
    errors: &'a [(&'a str, &'a str)],
}

/// The account page for `principal` with the given contents. A CSRF value is minted when the
/// request has none, and its cookie is set on the response.
fn account_response(
    principal: &Principal,
    headers: &HeaderMap,
    page: &AccountPage<'_>,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let viewer = principal.viewer(&csrf);
    let view = AccountView {
        handle: &principal.account.handle,
        display_name: page.display_name,
        email: page.email,
        has_password: !principal.account.password_hash.is_empty(),
    };
    let notice = FormNotice {
        success: page.success,
        errors: page.errors,
    };
    let html = account_page(&viewer, &view, &notice).into_string();
    html_with_optional_cookie(page.status, html, set_cookie)
}

/// `GET /settings/profile`: the account page with the stored profile.
pub async fn profile_page(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let page = AccountPage {
        status: StatusCode::OK,
        display_name: &principal.account.display_name,
        email: &principal.account.email,
        success: None,
        errors: &[],
    };
    account_response(&principal, &headers, &page)
}

/// `POST /settings/profile`: saves the display name and email. Invalid values are shown again
/// as typed, with status 422. A saved profile is shown with a success notice.
pub(crate) async fn profile_submit(post: BrowserPost) -> Response {
    let BrowserPost {
        state,
        principal,
        fields,
        uri,
        headers,
    } = post;
    let display_name = fields.get("display_name").unwrap_or_default();
    let email = fields.get("email").unwrap_or_default();
    match check_profile(display_name, email) {
        Ok((name, mail)) => save_profile(&state, &principal, &uri, &headers, (&name, &mail)).await,
        Err(errors) => {
            let pairs = field_pairs(&errors);
            let page = AccountPage {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                display_name,
                email,
                success: None,
                errors: &pairs,
            };
            account_response(&principal, &headers, &page)
        }
    }
}

/// Store a valid profile, write the audit event and show the page with a success notice.
async fn save_profile(
    state: &AppState,
    principal: &Principal,
    uri: &Uri,
    headers: &HeaderMap,
    (name, mail): (&str, &str),
) -> Response {
    let id = principal.account.id;
    if let Err(err) = state.meta.update_account_profile(id, name, mail).await {
        return store_failure(state, uri, headers, &err);
    }
    let (actor, target) = (id.to_string(), format!("account:{id}"));
    let event = audit(
        state,
        &actor,
        "profile.update",
        target,
        EMPTY_DETAIL.to_owned(),
    );
    if let Err(err) = event.await {
        return store_failure(state, uri, headers, &err);
    }
    let page = AccountPage {
        status: StatusCode::OK,
        display_name: name,
        email: mail,
        success: Some(PROFILE_SAVED),
        errors: &[],
    };
    account_response(principal, headers, &page)
}

/// Check and trim a profile: the display name, then the email. Every invalid field is reported.
pub fn check_profile(display_name: &str, email: &str) -> Result<(String, String), Vec<FieldError>> {
    match (check_display_name(display_name), check_email(email)) {
        (Ok(name), Ok(mail)) => Ok((name, mail)),
        (name, mail) => Err(name.err().into_iter().chain(mail.err()).collect()),
    }
}

/// A display name, trimmed: 1 to 100 characters with no control characters.
pub fn check_display_name(raw: &str) -> Result<String, FieldError> {
    let name = raw.trim();
    let length = name.chars().count();
    if (1..=MAX_DISPLAY_NAME_CHARS).contains(&length) && is_plain_text(name) {
        Ok(name.to_owned())
    } else {
        Err(FieldError::new("display_name", DISPLAY_NAME_MESSAGE))
    }
}

/// An email address, trimmed. It has 3 to 254 characters, no whitespace, exactly one `@`, text
/// before it, and a dot somewhere after it.
pub fn check_email(raw: &str) -> Result<String, FieldError> {
    let email = raw.trim();
    if is_email_shape(email) {
        Ok(email.to_owned())
    } else {
        Err(FieldError::new("email", EMAIL_MESSAGE))
    }
}

fn is_email_shape(email: &str) -> bool {
    let length = email.chars().count();
    (MIN_EMAIL_CHARS..=MAX_EMAIL_CHARS).contains(&length)
        && !email.chars().any(char::is_whitespace)
        && email.matches('@').count() == 1
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'))
}

/// `POST /settings/password`: checks the current password, then the new one. Wrong current
/// passwords are counted by the throttle, and a blocked account gets 429. On success the new
/// password replaces the old, every session of the account ends, and this browser gets a new one.
pub(crate) async fn password_submit(post: BrowserPost) -> Response {
    if post.principal.account.password_hash.is_empty() {
        return no_password_refused(&post);
    }
    let (key, now) = match password_attempt(&post) {
        Ok(attempt) => attempt,
        Err(response) => return response,
    };
    let (state, principal, fields) = (post.state, post.principal, post.fields);
    let (uri, headers) = (post.uri, post.headers);
    let current = fields.get("current_password").unwrap_or_default();
    let replacement = fields.get("new_password").unwrap_or_default();
    let confirm = fields.get("confirm_password").unwrap_or_default();
    let mut errors = check_current(&state, &principal, &key, now, current).await;
    errors.extend(check_new_password(current, replacement, confirm));
    if !errors.is_empty() {
        let pairs = field_pairs(&errors);
        let page = AccountPage {
            status: StatusCode::UNPROCESSABLE_ENTITY,
            display_name: &principal.account.display_name,
            email: &principal.account.email,
            success: None,
            errors: &pairs,
        };
        return account_response(&principal, &headers, &page);
    }
    match change_password(&state, &principal, &headers, replacement).await {
        Ok(session_value) => password_saved(&state, &principal, &headers, &session_value),
        Err(ChangeFailure::Hash) => internal_failure(&state, &uri, &headers),
        Err(ChangeFailure::Store(err)) => store_failure(&state, &uri, &headers, &err),
    }
}

/// The account page for an account without a password. Its password form is not offered, so a
/// post to it is refused before any password is checked.
fn no_password_refused(post: &BrowserPost) -> Response {
    let page = AccountPage {
        status: StatusCode::FORBIDDEN,
        display_name: &post.principal.account.display_name,
        email: &post.principal.account.email,
        success: None,
        errors: &[],
    };
    account_response(&post.principal, &post.headers, &page)
}

/// The throttle key of the account and the current time, for a form that asks for the current
/// password. After too many wrong ones the answer is a 429.
pub(crate) fn password_attempt(post: &BrowserPost) -> Result<(String, u64), Response> {
    let key = format!("pw:{}", post.principal.account.id);
    let now = unix_now();
    match post.state.throttle.check(&key, now) {
        Ok(()) => Ok((key, now)),
        Err(wait) => {
            let response = respond_problem(
                &post.state,
                post.uri.path(),
                &post.headers,
                ProblemKind::RateLimited,
                THROTTLED_DETAIL,
            );
            Err(with_retry_after(response, wait))
        }
    }
}

/// Verify the current password. A right answer clears the throttle's count for the account, and
/// a wrong one adds to it. The result is the field error, when there is one.
pub(crate) async fn check_current(
    state: &AppState,
    principal: &Principal,
    key: &str,
    now: u64,
    current: &str,
) -> Vec<FieldError> {
    let hash = principal.account.password_hash.clone();
    if verify_in_background(current.to_owned(), hash).await {
        state.throttle.record_success(key);
        Vec::new()
    } else {
        state.throttle.record_failure(key, now);
        vec![FieldError::new("current_password", WRONG_CURRENT)]
    }
}

/// The rules for the new password: the length policy, the confirmation, and a change of value.
fn check_new_password(current: &str, replacement: &str, confirm: &str) -> Vec<FieldError> {
    let mut errors = Vec::new();
    if let Err(err) = validate_password_policy(replacement) {
        errors.push(FieldError::new("new_password", err.message));
    }
    if replacement != confirm {
        errors.push(FieldError::new("confirm_password", MISMATCH));
    }
    if replacement == current {
        errors.push(FieldError::new("new_password", SAME_PASSWORD));
    }
    errors
}

/// Why a password change was not stored.
enum ChangeFailure {
    /// Hashing the new password failed or its thread did not finish.
    Hash,
    /// A store call failed.
    Store(MetaError),
}

/// Store the new password, end every session of the account, and open a session for this
/// browser. Returns the value of the new session cookie.
async fn change_password(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    replacement: &str,
) -> Result<String, ChangeFailure> {
    let id = principal.account.id;
    let hash = hash_in_background(replacement.to_owned())
        .await
        .ok_or(ChangeFailure::Hash)?;
    state
        .meta
        .update_password_hash(id, &hash)
        .await
        .map_err(ChangeFailure::Store)?;
    state
        .meta
        .delete_sessions_for_account(id)
        .await
        .map_err(ChangeFailure::Store)?;
    let value = session::new_cookie_value();
    let session = NewSession {
        id_hash: session::hash_cookie_value(&value),
        account_id: id,
        ip: None,
        user_agent: user_agent(headers),
        expires_at: session::expires_at_from_now(state.config.retention.session_days),
    };
    state
        .meta
        .create_session(session)
        .await
        .map_err(ChangeFailure::Store)?;
    audit(
        state,
        &id.to_string(),
        "password.change",
        format!("account:{id}"),
        EMPTY_DETAIL.to_owned(),
    )
    .await
    .map_err(ChangeFailure::Store)?;
    Ok(value)
}

/// The account page with the success notice, and the cookie of the session that replaced the
/// ones that ended.
fn password_saved(
    state: &AppState,
    principal: &Principal,
    headers: &HeaderMap,
    session_value: &str,
) -> Response {
    let page = AccountPage {
        status: StatusCode::OK,
        display_name: &principal.account.display_name,
        email: &principal.account.email,
        success: Some(PASSWORD_SAVED),
        errors: &[],
    };
    let mut response = account_response(principal, headers, &page);
    let secure = session::secure_for(&state.config.server.base_url);
    let days = state.config.retention.session_days;
    if let Ok(line) = HeaderValue::from_str(&session::set_cookie(session_value, secure, days)) {
        response.headers_mut().append(header::SET_COOKIE, line);
    }
    response
}

/// Verify a password on a blocking thread, because Argon2 is deliberately slow. A thread that
/// fails answers `false`, so the attempt counts as wrong.
async fn verify_in_background(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || verify_password(&password, &hash))
        .await
        .unwrap_or(false)
}

/// Hash a password on a blocking thread. `None` when hashing or the thread failed.
pub(crate) async fn hash_in_background(password: String) -> Option<String> {
    tokio::task::spawn_blocking(move || hash_password(&password).ok())
        .await
        .ok()
        .flatten()
}

/// The `User-Agent` header, cut to 200 characters, as stored with a session.
fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)?
        .to_str()
        .ok()
        .map(|text| text.chars().take(200).collect())
}

/// Seconds since the Unix epoch, or zero if the clock is before it.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
