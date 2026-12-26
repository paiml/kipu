// SPDX-License-Identifier: Apache-2.0
//! Sign-in and sign-out: `GET /login`, `POST /login` and `POST /logout`.
//!
//! A failed sign-in gets one generic answer whatever the reason, so the page never shows which
//! handles exist or which accounts are suspended. Every failure is counted by the throttle and
//! written to the audit log. A successful one starts a session whose cookie value is never stored.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Extension;
use kipu_core::{timestamp, Digest};
use kipu_meta::{Account, AccountState, AuditEvent, MetaError, NewSession};
use kipu_web::account::{login_page, LoginForm};
use serde::Deserialize;

use crate::auth::{safe_next, Auth};
use crate::csrf;
use crate::http::{
    html_with_cookie, html_with_optional_cookie, respond_problem, see_other_with_cookies,
    with_retry_after,
};
use crate::oidc_checks;
use crate::password::{dummy_verify, verify_password};
use crate::problem::ProblemKind;
use crate::session;
use crate::state::AppState;

/// The one message for every failed sign-in.
const INCORRECT: &str = "Handle or password is incorrect.";
/// Shown only after the right password, to somebody whom the service has not vouched for.
const LAPSED: &str = "Log in with the external sign-in service below to continue.";
const CSRF_DETAIL: &str = "The form could not be verified. Reload the page and try again.";
const THROTTLED_DETAIL: &str =
    "Too many failed sign-in attempts for this handle. Wait a few minutes and try again.";
const INTERNAL_DETAIL: &str = "Sign-in could not be completed. Try again later.";
const LOGIN_PATH: &str = "/login";
const ANONYMOUS: &str = "anonymous";
const FAILED_ACTION: &str = "login.failed";
const SUCCEEDED_ACTION: &str = "login.succeeded";
const LOGOUT_ACTION: &str = "logout";
const EMPTY_DETAIL: &str = "{}";
/// Random bytes in the fresh CSRF value of a re-rendered form.
const CSRF_BYTES: usize = 32;
/// Longest handle written to the audit log, in characters.
const MAX_AUDIT_HANDLE_CHARS: usize = 64;
/// Longest `User-Agent` stored with a session, in characters.
const MAX_USER_AGENT_CHARS: usize = 200;

/// Query of `GET /login`.
#[derive(Debug, Deserialize)]
pub struct NextQuery {
    /// Where to go after signing in.
    pub next: Option<String>,
}

/// Digits of the password fingerprint in the key of the throttle.
const ATTEMPTS_DIGITS: usize = 16;

/// Body of `POST /login`.
#[derive(Deserialize)]
pub struct SignInForm {
    /// The handle, as typed.
    pub handle: Option<String>,
    /// The password, as typed. It is never logged, echoed or stored in plain text.
    pub password: Option<String>,
    /// The CSRF value from the hidden field.
    pub csrf: Option<String>,
    /// Where to go after signing in, from the hidden field.
    pub next: Option<String>,
}

impl fmt::Debug for SignInForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignInForm")
            .field("handle", &self.handle)
            .field("password", &"<redacted>")
            .field("csrf", &"<redacted>")
            .field("next", &self.next)
            .finish()
    }
}

/// Body of `POST /logout`.
#[derive(Debug, Deserialize)]
pub struct LogoutForm {
    /// The CSRF value from the hidden field.
    pub csrf: Option<String>,
}

/// `GET /login`: the sign-in form with a CSRF value, or a redirect for a signed-in caller.
pub async fn login_form(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    headers: HeaderMap,
    Query(query): Query<NextQuery>,
) -> Response {
    let next = safe_next(query.next.as_deref());
    if auth.0.is_some() {
        return see_other_with_cookies(&next, &[]);
    }
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let form = LoginForm {
        error: None,
        handle: "",
        csrf: &csrf,
        next: Some(&next),
        external: external_name(&state),
    };
    let html = login_page(&form).into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}

/// `POST /login`: check the CSRF value, the throttle and the password, then start a session or
/// show the form again with the one generic message.
pub async fn login_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SignInForm>,
) -> Response {
    if !csrf::submitted_matches(&headers, form.csrf.as_deref()) {
        return respond_problem(
            &state,
            LOGIN_PATH,
            &headers,
            ProblemKind::Forbidden,
            CSRF_DETAIL,
        );
    }
    let handle = form.handle.as_deref().unwrap_or_default().trim().to_owned();
    let attempts = match lookup(&state, &handle).await {
        Ok(account) => attempts_key(&handle, account.as_ref()),
        Err(err) => return internal_failure(&state, &headers, LOGIN_PATH, &err),
    };
    if let Err(wait) = state.throttle.check(&attempts, unix_now()) {
        return throttled(&state, &headers, wait);
    }
    match try_sign_in(&state, &headers, &form, &handle, &attempts).await {
        Ok(response) => response,
        Err(err) => internal_failure(&state, &headers, LOGIN_PATH, &err),
    }
}

/// `POST /logout`: end the session named by the cookie, if there is one, and clear the cookie.
/// Safe to repeat, and answered the same for anonymous callers.
pub async fn logout(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    headers: HeaderMap,
    Form(form): Form<LogoutForm>,
) -> Response {
    if !csrf::submitted_matches(&headers, form.csrf.as_deref()) {
        return respond_problem(
            &state,
            "/logout",
            &headers,
            ProblemKind::Forbidden,
            CSRF_DETAIL,
        );
    }
    match end_session(&state, &headers, &auth).await {
        Ok(()) => {
            let clear = session::clear_cookie(secure(&state));
            see_other_with_cookies("/", &[clear])
        }
        Err(err) => internal_failure(&state, &headers, "/logout", &err),
    }
}

/// Look the handle up and check the password. Success starts a session; anything else counts as
/// a failure.
async fn try_sign_in(
    state: &AppState,
    headers: &HeaderMap,
    form: &SignInForm,
    handle: &str,
    attempts: &str,
) -> Result<Response, MetaError> {
    let password = form.password.clone().unwrap_or_default();
    match active_match(state, handle, password).await? {
        Some(account) if oidc_checks::has_lapsed(state, &account).await? => {
            let next = safe_next(form.next.as_deref());
            Ok(form_again(&next, external_name(state), LAPSED))
        }
        Some(account) => {
            let next = form.next.as_deref();
            start_session(state, headers, &account, next, EMPTY_DETAIL).await
        }
        None => {
            state.throttle.record_failure(attempts, unix_now());
            fail_sign_in(state, handle, form.next.as_deref()).await
        }
    }
}

/// What failed attempts are counted under: the handle and, for an account, its present password. A
/// password that was reset is not locked out by the attempts at the one before it.
fn attempts_key(handle: &str, account: Option<&Account>) -> String {
    match account {
        Some(account) => {
            let present = Digest::sha256_of(account.password_hash.as_bytes()).hex();
            format!("{}#{}", account.handle, &present[..ATTEMPTS_DIGITS])
        }
        None => handle.to_owned(),
    }
}

/// The active account for `handle` when `password` is right. The password is checked against
/// a dummy hash when the handle is unknown, so both cases cost about the same.
async fn active_match(
    state: &AppState,
    handle: &str,
    password: String,
) -> Result<Option<Account>, MetaError> {
    let Some(account) = lookup(state, handle).await? else {
        check_in_background(password, None).await;
        return Ok(None);
    };
    let stored = account.password_hash.clone();
    let matches = check_in_background(password, Some(stored)).await;
    Ok((matches && account.state == AccountState::Active).then_some(account))
}

/// The account for `handle`, if there is one. A handle that the store cannot spell, such as an
/// empty or over-long one, cannot belong to any account, so it is treated as unknown rather than
/// as a server failure.
async fn lookup(state: &AppState, handle: &str) -> Result<Option<Account>, MetaError> {
    match state.meta.get_account_by_handle(handle).await {
        Ok(found) => Ok(found),
        Err(MetaError::Invalid(_)) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Verify on a blocking thread, because Argon2 is deliberately slow. `None` runs the dummy check,
/// which always answers `false`. A failed thread also answers `false`.
async fn check_in_background(password: String, stored: Option<String>) -> bool {
    tokio::task::spawn_blocking(move || {
        if let Some(hash) = stored.filter(|hash| !hash.is_empty()) {
            return verify_password(&password, &hash);
        }
        dummy_verify(&password);
        false
    })
    .await
    .unwrap_or(false)
}

/// Write the audit event of the failure and show the form again with the generic message.
async fn fail_sign_in(
    state: &AppState,
    handle: &str,
    next: Option<&str>,
) -> Result<Response, MetaError> {
    let target: String = handle.chars().take(MAX_AUDIT_HANDLE_CHARS).collect();
    state
        .meta
        .append_audit(audit(ANONYMOUS, FAILED_ACTION, format!("handle:{target}")))
        .await?;
    Ok(form_again(
        &safe_next(next),
        external_name(state),
        INCORRECT,
    ))
}

/// The sign-in form with a fresh CSRF value, `message`, and an empty handle field. The message
/// for a failure is the same whether or not the handle exists.
fn form_again(next: &str, external: Option<&str>, message: &str) -> Response {
    let csrf = csrf::random_token(CSRF_BYTES);
    let form = LoginForm {
        error: Some(message),
        handle: "",
        csrf: &csrf,
        next: Some(next),
        external,
    };
    html_with_cookie(
        StatusCode::UNAUTHORIZED,
        login_page(&form).into_string(),
        &csrf,
    )
}

/// Store a new session for `account`, audit the sign-in with `detail` and redirect to `next`. The
/// cookie carries the session value, and the stored row keeps only its hash. The CSRF cookie is
/// cleared so that the next page render issues a fresh one.
pub(crate) async fn start_session(
    state: &AppState,
    headers: &HeaderMap,
    account: &Account,
    next: Option<&str>,
    detail: &str,
) -> Result<Response, MetaError> {
    let attempts = attempts_key(&account.handle, Some(account));
    state.throttle.record_success(&attempts);
    let days = state.config.retention.session_days;
    let value = session::new_cookie_value();
    state
        .meta
        .create_session(NewSession {
            id_hash: session::hash_cookie_value(&value),
            account_id: account.id,
            ip: None,
            user_agent: user_agent(headers),
            expires_at: session::expires_at_from_now(days),
        })
        .await?;
    let actor = account.id.to_string();
    let target = format!("account:{}", account.id);
    let event = AuditEvent {
        detail: detail.to_owned(),
        ..audit(&actor, SUCCEEDED_ACTION, target)
    };
    state.meta.append_audit(event).await?;
    let cookies = [
        session::set_cookie(&value, secure(state), days),
        csrf::CLEAR_COOKIE.to_owned(),
    ];
    Ok(see_other_with_cookies(&safe_next(next), &cookies))
}

/// Delete the session named by the cookie, if any, and audit the sign-out of a signed-in caller.
async fn end_session(state: &AppState, headers: &HeaderMap, auth: &Auth) -> Result<(), MetaError> {
    if let Some(value) = session::from_headers(headers) {
        state
            .meta
            .delete_session(&session::hash_cookie_value(&value))
            .await?;
    }
    if let Some(principal) = &auth.0 {
        let actor = principal.account.id.to_string();
        let target = format!("account:{}", principal.account.id);
        state
            .meta
            .append_audit(audit(&actor, LOGOUT_ACTION, target))
            .await?;
    }
    Ok(())
}

/// The 429 answer with `Retry-After`. The sign-in form is not shown, so the answer reveals
/// nothing about the handle.
fn throttled(state: &AppState, headers: &HeaderMap, wait: u64) -> Response {
    let response = respond_problem(
        state,
        LOGIN_PATH,
        headers,
        ProblemKind::RateLimited,
        THROTTLED_DETAIL,
    );
    with_retry_after(response, wait)
}

/// The generic 500 answer for a failed store call. The error is logged without any request data.
fn internal_failure(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    err: &MetaError,
) -> Response {
    tracing::error!(error = %err, path, "sign-in request failed");
    respond_problem(state, path, headers, ProblemKind::Internal, INTERNAL_DETAIL)
}

/// An audit event written by this module, stamped now and with no client address.
fn audit(actor: &str, action: &str, target: String) -> AuditEvent {
    AuditEvent {
        at: timestamp::now_rfc3339(),
        actor: actor.to_owned(),
        action: action.to_owned(),
        target,
        detail: EMPTY_DETAIL.to_owned(),
        ip: None,
    }
}

/// The `User-Agent` header, cut to [`MAX_USER_AGENT_CHARS`] characters.
fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)?
        .to_str()
        .ok()
        .map(|text| text.chars().take(MAX_USER_AGENT_CHARS).collect())
}

/// Whether session cookies must carry `Secure`, from the configured public address.
fn secure(state: &AppState) -> bool {
    session::secure_for(&state.config.server.base_url)
}

/// The name of the external sign-in service, when one is configured. It adds a button to the form.
fn external_name(state: &AppState) -> Option<&str> {
    state.config.oidc.as_ref().map(|oidc| oidc.name.as_str())
}

/// Seconds since the Unix epoch, or zero if the clock is before it.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
