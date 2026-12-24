// SPDX-License-Identifier: Apache-2.0
//! Sign-in through an external `OpenID Connect` service: the routes that start a sign-in, receive
//! its callback, and link or unlink the service on the settings page.
//!
//! Every answer of the callback clears the sign-in cookie. When `[oidc]` is absent no route of
//! this module is registered, so each of its paths answers 404 like any other unknown path.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_meta::{Identity, MetaError, Unlinked};
use kipu_web::account::FormNotice;
use kipu_web::identity::{
    continue_page, identity_page, sign_in_problem_page, IdentityView, LinkedIdentity,
};
use serde::Deserialize;

use crate::auth::{safe_next, Auth, Principal};
use crate::config::Config;
use crate::csrf;
use crate::error::ServeError;
use crate::http::{
    html_response, html_with_optional_cookie, respond_problem, see_other_with_cookies,
};
use crate::login::{self, NextQuery};
use crate::oidc_accounts::{self, Entry};
use crate::oidc_flow::{self, Flow, FlowKey, Purpose};
use crate::oidc_person::Person;
use crate::oidc_provider::{Provider, ProviderFault};
use crate::oidc_settings::OidcConfig;
use crate::problem::ProblemKind;
use crate::session;
use crate::settings::{
    audit, browser_principal, check_current, no_store, password_attempt, BrowserPost,
};
use crate::state::AppState;

const CALLBACK_PATH: &str = "/login/oidc/callback";
const IDENTITY_PATH: &str = "/settings/identity";
/// Field name of the form-level banner on the identity page.
const IDENTITY_FIELD: &str = "identity";
const PASSWORD_FIELD: &str = "current_password";
const NO_ERRORS: &[(&str, &str)] = &[];

const SIGN_IN_TITLE: &str = "Sign-in not verified";
const REFUSED_TITLE: &str = "Sign-in refused";
const UNAVAILABLE_TITLE: &str = "Sign-in unavailable";
const INVALID_SIGN_IN: &str = "The sign-in could not be verified. Start again.";
const REFUSED: &str = "The sign-in service refused the sign-in.";
const UNREACHABLE: &str = "The sign-in service could not be reached. Try again later.";
const UNTRUSTED: &str = "The sign-in service gave an answer that cannot be trusted.";
const NO_ACCOUNT: &str = "No account here is linked to this sign-in. Log in with your password and link it under Settings, or ask an administrator.";
const CLOSED: &str = "This account is closed.";
const INTERNAL_DETAIL: &str = "Sign-in could not be completed. Try again later.";
const LINKED: &str = "Your sign-in is linked to this account.";
const UNLINKED: &str = "The sign-in is unlinked from this account.";
const LINK_REFUSED: &str =
    "That sign-in is already linked to an account, or this account already has a sign-in with the service.";
const NOT_LINKED: &str = "This account has no sign-in with the service.";
const NO_PASSWORD_UNLINK: &str =
    "Your account has no password, so this sign-in cannot be unlinked.";
const WRONG_PASSWORD: &str = "The current password is not right.";

const ANONYMOUS: &str = "anonymous";
const FAILED_ACTION: &str = "login.failed";
const SIGN_IN_DETAIL: &str = r#"{"method":"oidc"}"#;
const EMPTY_DETAIL: &str = "{}";

/// The RFC 6749 error codes that the service may send back. Only these are logged.
const RFC_ERROR_CODES: [&str; 7] = [
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "unsupported_response_type",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
];

/// What the service's redirect carries back. The values are read and compared, never shown.
#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

/// Query of `GET /settings/identity`: which notice a redirect asks to show.
#[derive(Deserialize)]
struct NoticeQuery {
    notice: Option<String>,
}

/// The external sign-in service as the routes use it: its configuration, the connection to it and
/// the key that seals the sign-in cookie.
pub(crate) struct ExternalSignIn {
    oidc: OidcConfig,
    provider: Provider,
    key: FlowKey,
    /// The redirect address that the service is given, `{base_url}/login/oidc/callback`.
    redirect: String,
    secure: bool,
}

impl ExternalSignIn {
    /// Prepare the service that `config` names, or `None` without an `[oidc]` table. The client
    /// secret and the certificate file are read here, so that a wrong one stops the start.
    pub(crate) fn open(config: &Config) -> Result<Option<Self>, ServeError> {
        let Some(oidc) = config.oidc.clone() else {
            return Ok(None);
        };
        let base_url = &config.server.base_url;
        Ok(Some(Self {
            provider: Provider::open(&oidc)?,
            key: FlowKey::generate(),
            redirect: format!("{}{CALLBACK_PATH}", base_url.trim_end_matches('/')),
            secure: session::secure_for(base_url),
            oidc,
        }))
    }
}

/// The routes of external sign-in. Without an `[oidc]` table there are none.
pub(crate) fn routes(state: &AppState) -> Router<AppState> {
    let Some(external) = state.external.clone() else {
        return Router::new();
    };
    Router::new()
        .route("/login/oidc", get(sign_in_start))
        .route("/login/oidc/callback", get(callback))
        .route("/settings/identity", get(identity_get))
        .route("/settings/identity/link", post(link_submit))
        .route("/settings/identity/unlink", post(unlink_submit))
        .layer(from_fn(no_store))
        .layer(Extension(external))
}

/// `GET /login/oidc?next=`: start a sign-in, or send a signed-in caller on to `next`.
async fn sign_in_start(
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    Extension(auth): Extension<Auth>,
    Query(query): Query<NextQuery>,
) -> Response {
    let next = safe_next(query.next.as_deref());
    if auth.0.is_some() {
        return see_other_with_cookies(&next, &[]);
    }
    match start_flow(&runtime, Flow::start(next, Purpose::SignIn, now())).await {
        Ok((url, cookie)) => see_other_with_cookies(&url, &[cookie]),
        Err(answer) => answer,
    }
}

/// The authorization address for `flow`, and the cookie that carries the flow back. Fails with
/// the answer for a service that cannot be reached, or whose address cannot be trusted.
async fn start_flow(runtime: &ExternalSignIn, flow: Flow) -> Result<(String, String), Response> {
    let endpoint = runtime
        .provider
        .authorization_endpoint()
        .await
        .map_err(fault_answer)?;
    let url = oidc_flow::authorization_url(endpoint, &runtime.oidc, &flow, &runtime.redirect);
    let cookie = oidc_flow::set_cookie(&oidc_flow::seal(&runtime.key, &flow), runtime.secure);
    Ok((url, cookie))
}

/// `GET /login/oidc/callback`: finish a sign-in or a link. Every answer clears the sign-in cookie
/// and is never stored.
async fn callback(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    Extension(auth): Extension<Auth>,
    headers: HeaderMap,
    query: Result<Query<CallbackQuery>, QueryRejection>,
) -> Response {
    let answer = match query {
        Ok(Query(query)) => complete(&state, &runtime, &auth, &headers, query).await,
        Err(_) => not_verified(),
    };
    with_cookie_lines(answer, &[oidc_flow::clear_cookie(runtime.secure)])
}

/// The answer to a callback. The cookie and its state are checked first, then the session of a
/// link, so that the service is asked nothing for a callback that this browser did not start.
async fn complete(
    state: &AppState,
    runtime: &ExternalSignIn,
    auth: &Auth,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Response {
    let Some(flow) = verified_flow(runtime, headers, &query) else {
        return not_verified();
    };
    if !session_matches(&flow, auth, headers) {
        return not_verified();
    }
    if let Some(error) = query.error.as_deref() {
        log_refusal(error);
        return problem_page(StatusCode::FORBIDDEN, REFUSED_TITLE, REFUSED);
    }
    let Some(code) = query.code.filter(|code| !code.is_empty()) else {
        return not_verified();
    };
    match runtime
        .provider
        .sign_in(&code, &flow.verifier, &runtime.redirect, &flow.nonce)
        .await
    {
        Ok(person) => arrive(state, auth, headers, &flow, &person).await,
        Err(fault) => {
            if matches!(flow.purpose, Purpose::SignIn) {
                record_failure(state).await;
            }
            fault_answer(fault)
        }
    }
}

/// The flow of the cookie, when its tag and expiry hold, its state equals the one the service
/// returns, and the service's `iss`, when sent, is the configured issuer.
fn verified_flow(
    runtime: &ExternalSignIn,
    headers: &HeaderMap,
    query: &CallbackQuery,
) -> Option<Flow> {
    let cookie = oidc_flow::from_headers(headers)?;
    let flow = oidc_flow::open(&runtime.key, &cookie, now())?;
    let given = query.state.as_deref()?;
    if !csrf::constant_eq(&flow.state, given) {
        return None;
    }
    match query.iss.as_deref() {
        Some(iss) if iss != runtime.oidc.issuer => None,
        _ => Some(flow),
    }
}

/// Log a refusal of the service when its code is one of the RFC 6749 codes. Any other text is
/// dropped.
fn log_refusal(error: &str) {
    if RFC_ERROR_CODES.contains(&error) {
        tracing::info!(error, "external sign-in service refused the sign-in");
    }
}

/// Continue the flow by its purpose once the service has vouched for the person.
async fn arrive(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    flow: &Flow,
    person: &Person,
) -> Response {
    match &flow.purpose {
        Purpose::SignIn => sign_in_as(state, headers, person, &flow.next).await,
        Purpose::Link { .. } => link_person(state, auth, headers, person).await,
    }
}

/// Start a session for the account that the person opens, or refuse with the reason.
async fn sign_in_as(
    state: &AppState,
    headers: &HeaderMap,
    person: &Person,
    next: &str,
) -> Response {
    let entry = match oidc_accounts::enter(state, person).await {
        Ok(entry) => entry,
        Err(err) => return store_problem(state, CALLBACK_PATH, headers, &err),
    };
    match entry {
        Entry::Account(account) => {
            match login::start_session(
                state,
                headers,
                &account.handle,
                &account,
                Some(next),
                SIGN_IN_DETAIL,
            )
            .await
            {
                Ok(response) => response,
                Err(err) => store_problem(state, CALLBACK_PATH, headers, &err),
            }
        }
        Entry::NoAccount => turned_away(state, NO_ACCOUNT).await,
        Entry::Closed => turned_away(state, CLOSED).await,
    }
}

/// Link the person to the signed-in account.
async fn link_person(
    state: &AppState,
    auth: &Auth,
    headers: &HeaderMap,
    person: &Person,
) -> Response {
    let Some(principal) = auth.0.as_ref() else {
        return not_verified();
    };
    match oidc_accounts::link(state, &principal.account, person).await {
        Ok(true) => see_other_with_cookies("/settings/identity?notice=linked", &[]),
        Ok(false) => see_other_with_cookies("/settings/identity?notice=refused", &[]),
        Err(err) => store_problem(state, CALLBACK_PATH, headers, &err),
    }
}

/// Whether this browser may finish the flow. A link needs the live session that asked for it; a
/// sign-in needs none.
fn session_matches(flow: &Flow, auth: &Auth, headers: &HeaderMap) -> bool {
    match &flow.purpose {
        Purpose::SignIn => true,
        Purpose::Link { session } => {
            auth.0.is_some()
                && session_hash(headers).is_some_and(|hash| csrf::constant_eq(session, &hash))
        }
    }
}

/// The stored hash of the session cookie of this browser.
fn session_hash(headers: &HeaderMap) -> Option<String> {
    session::from_headers(headers).map(|value| session::hash_cookie_value(&value))
}

/// The refusal of a person whom the instance does not let in, with its audit event.
async fn turned_away(state: &AppState, sentence: &str) -> Response {
    record_failure(state).await;
    problem_page(StatusCode::FORBIDDEN, REFUSED_TITLE, sentence)
}

/// Audit a refused sign-in through the service. The event holds no detail of the person.
async fn record_failure(state: &AppState) {
    let target = "oidc".to_owned();
    let detail = EMPTY_DETAIL.to_owned();
    if let Err(err) = audit(state, ANONYMOUS, FAILED_ACTION, target, detail).await {
        tracing::error!(error = %err, "could not record a refused external sign-in");
    }
}

/// `GET /settings/identity`: the linked sign-in, with the link or unlink form.
async fn identity_get(
    State(state): State<AppState>,
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<NoticeQuery>,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let notice = match query.notice.as_deref() {
        Some("linked") => FormNotice {
            success: Some(LINKED),
            errors: NO_ERRORS,
        },
        Some("refused") => FormNotice {
            success: None,
            errors: &[(IDENTITY_FIELD, LINK_REFUSED)],
        },
        _ => FormNotice {
            success: None,
            errors: NO_ERRORS,
        },
    };
    identity_html(
        &state,
        &runtime,
        &principal,
        &headers,
        StatusCode::OK,
        &notice,
    )
    .await
}

/// The settings page of the external sign-in, with `notice`, at `status`.
async fn identity_html(
    state: &AppState,
    runtime: &ExternalSignIn,
    principal: &Principal,
    headers: &HeaderMap,
    status: StatusCode,
    notice: &FormNotice<'_>,
) -> Response {
    let identities = match state.meta.list_identities(principal.account.id).await {
        Ok(identities) => identities,
        Err(err) => return store_problem(state, IDENTITY_PATH, headers, &err),
    };
    let linked = identities
        .iter()
        .find(|identity| identity.issuer == runtime.oidc.issuer)
        .map(linked_view);
    let view = IdentityView {
        service: &runtime.oidc.name,
        linked,
        has_password: !principal.account.password_hash.is_empty(),
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let viewer = principal.viewer(&csrf);
    let html = identity_page(&viewer, &view, notice).into_string();
    html_with_optional_cookie(status, html, set_cookie)
}

/// The identity as the settings page shows it.
fn linked_view(identity: &Identity) -> LinkedIdentity<'_> {
    LinkedIdentity {
        label: &identity.label,
        linked_at: &identity.linked_at,
        last_used_at: identity.last_used_at.as_deref(),
    }
}

/// `POST /settings/identity/link`: check the current password when there is one, then answer with
/// a page that sets the flow cookie and links to the service.
async fn link_submit(
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    post: BrowserPost,
) -> Response {
    match password_proves(&post).await {
        Ok(true) => {}
        Ok(false) => return wrong_password(&post, &runtime).await,
        Err(response) => return response,
    }
    let purpose = Purpose::Link {
        session: session_hash(&post.headers).unwrap_or_default(),
    };
    match start_flow(
        &runtime,
        Flow::start(IDENTITY_PATH.to_owned(), purpose, now()),
    )
    .await
    {
        Ok((url, cookie)) => continue_response(&post, &runtime, &url, &cookie),
        Err(answer) => answer,
    }
}

/// The page that follows a link form. It holds the one link to the service, and sets the flow
/// cookie together with the CSRF cookie when the page needs one.
fn continue_response(
    post: &BrowserPost,
    runtime: &ExternalSignIn,
    url: &str,
    cookie: &str,
) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(&post.headers);
    let viewer = post.principal.viewer(&csrf);
    let html = continue_page(&viewer, &runtime.oidc.name, url).into_string();
    let mut lines = vec![cookie.to_owned()];
    lines.extend(set_cookie);
    with_cookie_lines(html_response(StatusCode::OK, html), &lines)
}

/// `POST /settings/identity/unlink`: refused for an account without a password, and checks the
/// current password before the identity is removed.
async fn unlink_submit(
    Extension(runtime): Extension<Arc<ExternalSignIn>>,
    post: BrowserPost,
) -> Response {
    if post.principal.account.password_hash.is_empty() {
        let notice = FormNotice {
            success: None,
            errors: &[(IDENTITY_FIELD, NO_PASSWORD_UNLINK)],
        };
        return identity_html(
            &post.state,
            &runtime,
            &post.principal,
            &post.headers,
            StatusCode::UNPROCESSABLE_ENTITY,
            &notice,
        )
        .await;
    }
    match password_proves(&post).await {
        Ok(true) => {}
        Ok(false) => return wrong_password(&post, &runtime).await,
        Err(response) => return response,
    }
    let account = &post.principal.account;
    let outcome = oidc_accounts::unlink(&post.state, account, &runtime.oidc.issuer).await;
    let (status, success, error) = match outcome {
        Ok(Unlinked::Removed) => (StatusCode::OK, Some(UNLINKED), None),
        Ok(Unlinked::NotLinked) => (StatusCode::UNPROCESSABLE_ENTITY, None, Some(NOT_LINKED)),
        Ok(Unlinked::OnlySignIn) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            None,
            Some(NO_PASSWORD_UNLINK),
        ),
        Err(err) => return store_problem(&post.state, IDENTITY_PATH, &post.headers, &err),
    };
    let banner = error.map(|message| [(IDENTITY_FIELD, message)]);
    let notice = FormNotice {
        success,
        errors: banner.as_ref().map_or(NO_ERRORS, |list| &list[..]),
    };
    identity_html(
        &post.state,
        &runtime,
        &post.principal,
        &post.headers,
        status,
        &notice,
    )
    .await
}

/// Whether the current password in the form is right. An account without a password has none to
/// check, and the answer is `true`.
async fn password_proves(post: &BrowserPost) -> Result<bool, Response> {
    if post.principal.account.password_hash.is_empty() {
        return Ok(true);
    }
    let (key, now) = password_attempt(post)?;
    let current = post.fields.get(PASSWORD_FIELD).unwrap_or_default();
    Ok(
        check_current(&post.state, &post.principal, &key, now, current)
            .await
            .is_empty(),
    )
}

/// The settings page again, at 422, with the wrong current password named at its field.
async fn wrong_password(post: &BrowserPost, runtime: &ExternalSignIn) -> Response {
    let errors = [(PASSWORD_FIELD, WRONG_PASSWORD)];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    identity_html(
        &post.state,
        runtime,
        &post.principal,
        &post.headers,
        StatusCode::UNPROCESSABLE_ENTITY,
        &notice,
    )
    .await
}

/// The answer for a service fault. The cause goes to the log without the code, token or claims.
fn fault_answer(fault: ProviderFault) -> Response {
    tracing::warn!(
        ?fault,
        "external sign-in service did not complete the sign-in"
    );
    match fault {
        ProviderFault::Unreachable => {
            problem_page(StatusCode::BAD_GATEWAY, UNAVAILABLE_TITLE, UNREACHABLE)
        }
        ProviderFault::Refused => problem_page(StatusCode::FORBIDDEN, REFUSED_TITLE, REFUSED),
        ProviderFault::Untrusted => {
            problem_page(StatusCode::BAD_GATEWAY, UNAVAILABLE_TITLE, UNTRUSTED)
        }
    }
}

/// The answer to a callback that does not belong to a flow of this browser.
fn not_verified() -> Response {
    problem_page(StatusCode::BAD_REQUEST, SIGN_IN_TITLE, INVALID_SIGN_IN)
}

/// A page with a title and one sentence, and a way back to the log in page.
fn problem_page(status: StatusCode, title: &str, sentence: &str) -> Response {
    html_response(status, sign_in_problem_page(title, sentence).into_string())
}

/// The internal-error answer for a failed store call. The error is logged without request data.
fn store_problem(state: &AppState, path: &str, headers: &HeaderMap, err: &MetaError) -> Response {
    tracing::error!(error = %err, path, "external sign-in request failed");
    respond_problem(state, path, headers, ProblemKind::Internal, INTERNAL_DETAIL)
}

/// Add each cookie line to `response`. A line that is not a valid header value is skipped.
fn with_cookie_lines(mut response: Response, lines: &[String]) -> Response {
    for line in lines {
        if let Ok(value) = HeaderValue::from_str(line) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Seconds since the Unix epoch, or zero if the clock is before it.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}
