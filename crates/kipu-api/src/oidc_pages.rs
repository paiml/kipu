// SPDX-License-Identifier: Apache-2.0
//! Sign-in through an external `OpenID Connect` service: the routes that start a sign-in and
//! receive its callback, which also finishes a link that the settings page started.
//!
//! Every answer of the callback clears the sign-in cookie. When `[oidc]` is absent no route of
//! this module is registered, so each of its paths answers 404 like any other unknown path.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use kipu_meta::{Account, MetaError};
use kipu_web::identity::sign_in_problem_page;
use serde::Deserialize;

use crate::auth::{safe_next, Auth};
use crate::config::Config;
use crate::csrf;
use crate::error::ServeError;
use crate::http::{html_response, respond_problem, see_other_with_cookies};
use crate::identity_pages;
use crate::login::{self, NextQuery};
use crate::oidc_accounts::{self, Entry};
use crate::oidc_checks;
use crate::oidc_flow::{self, Flow, FlowKey, Purpose};
use crate::oidc_grant::GrantKey;
use crate::oidc_provider::{Provider, ProviderFault, SignedIn};
use crate::oidc_settings::OidcConfig;
use crate::problem::ProblemKind;
use crate::session;
use crate::settings::{audit, no_store};
use crate::state::AppState;

const CALLBACK_PATH: &str = "/login/oidc/callback";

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

/// The external sign-in service as the routes use it: its configuration, the connection to it and
/// the key that seals the sign-in cookie.
pub(crate) struct ExternalSignIn {
    pub(crate) oidc: OidcConfig,
    pub(crate) provider: Provider,
    /// Seals the refresh tokens that the store keeps.
    pub(crate) grants: GrantKey,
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
        let provider = Provider::open(&oidc)?;
        Ok(Some(Self {
            grants: provider.grant_key()?,
            provider,
            key: FlowKey::generate(),
            redirect: format!("{}{CALLBACK_PATH}", base_url.trim_end_matches('/')),
            secure: session::secure_for(base_url),
            oidc,
        }))
    }

    /// The address that the service calls itself by.
    pub(crate) fn issuer(&self) -> &str {
        &self.oidc.issuer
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
        .merge(identity_pages::routes())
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
pub(crate) async fn start_flow(
    runtime: &ExternalSignIn,
    flow: Flow,
) -> Result<(String, String), Response> {
    let endpoint = runtime
        .provider
        .authorization_endpoint()
        .await
        .map_err(fault_answer)?;
    let refresh = runtime
        .provider
        .offers_refresh()
        .await
        .map_err(fault_answer)?;
    let url =
        oidc_flow::authorization_url(endpoint, &runtime.oidc, &flow, &runtime.redirect, refresh);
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
        Ok(signed_in) => arrive((state, runtime), auth, headers, &flow, &signed_in).await,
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
    (state, runtime): (&AppState, &ExternalSignIn),
    auth: &Auth,
    headers: &HeaderMap,
    flow: &Flow,
    signed_in: &SignedIn,
) -> Response {
    match &flow.purpose {
        Purpose::SignIn => sign_in_as((state, runtime), headers, signed_in, &flow.next).await,
        Purpose::Link { .. } => link_person((state, runtime), auth, headers, signed_in).await,
    }
}

/// Start a session for the account that the person opens, or refuse with the reason.
async fn sign_in_as(
    (state, runtime): (&AppState, &ExternalSignIn),
    headers: &HeaderMap,
    signed_in: &SignedIn,
    next: &str,
) -> Response {
    let entry = match enter(state, runtime, signed_in).await {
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

/// The entry that the person has here. Their refresh token is kept when they have one.
async fn enter(
    state: &AppState,
    runtime: &ExternalSignIn,
    signed_in: &SignedIn,
) -> Result<Entry, MetaError> {
    let entry = oidc_accounts::enter(state, &signed_in.person).await?;
    if matches!(entry, Entry::Account(_)) {
        let grant = signed_in.grant.as_deref();
        oidc_checks::keep(state, runtime, &signed_in.person, grant).await?;
    }
    Ok(entry)
}

/// Link the person to `account`, and keep their refresh token.
async fn link(
    (state, runtime): (&AppState, &ExternalSignIn),
    account: &Account,
    signed_in: &SignedIn,
) -> Result<bool, MetaError> {
    let linked = oidc_accounts::link(state, account, &signed_in.person).await?;
    if linked {
        let grant = signed_in.grant.as_deref();
        oidc_checks::keep(state, runtime, &signed_in.person, grant).await?;
    }
    Ok(linked)
}

/// Link the person to the signed-in account.
async fn link_person(
    (state, runtime): (&AppState, &ExternalSignIn),
    auth: &Auth,
    headers: &HeaderMap,
    signed_in: &SignedIn,
) -> Response {
    let Some(principal) = auth.0.as_ref() else {
        return not_verified();
    };
    match link((state, runtime), &principal.account, signed_in).await {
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
pub(crate) fn session_hash(headers: &HeaderMap) -> Option<String> {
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
        ProviderFault::Refused | ProviderFault::GrantEnded => {
            problem_page(StatusCode::FORBIDDEN, REFUSED_TITLE, REFUSED)
        }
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
pub(crate) fn store_problem(
    state: &AppState,
    path: &str,
    headers: &HeaderMap,
    err: &MetaError,
) -> Response {
    tracing::error!(error = %err, path, "external sign-in request failed");
    respond_problem(state, path, headers, ProblemKind::Internal, INTERNAL_DETAIL)
}

/// Add each cookie line to `response`. A line that is not a valid header value is skipped.
pub(crate) fn with_cookie_lines(mut response: Response, lines: &[String]) -> Response {
    for line in lines {
        if let Ok(value) = HeaderValue::from_str(line) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    response
}

/// Seconds since the Unix epoch, or zero if the clock is before it.
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}
