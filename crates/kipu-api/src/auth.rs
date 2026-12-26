// SPDX-License-Identifier: Apache-2.0
//! Who is calling: the authentication middleware, the [`Principal`] it finds, and the helpers
//! that turn a missing or insufficient credential into the right answer.
//!
//! A bearer header (`Authorization: Bearer kipu_...`) is checked first. A bearer header that is
//! malformed, unknown or expired is refused at once and never falls back to the session cookie.
//! Without one, a live `kipu_session` cookie of an active account is used. Anything else is
//! anonymous.

use std::fmt::Write as _;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use kipu_core::{timestamp, Digest, EntityId, IdKind};
use kipu_meta::{Account, AccountGrants, AccountState, MetaError, Token};
use kipu_web::layout::Viewer;

use crate::compat::{is_hf_path, HfError};
use crate::http::{accepts_html, respond_problem, see_other_with_cookies, wants_json};
use crate::oidc_checks;
use crate::problem::{Problem, ProblemKind};
use crate::session;
use crate::state::AppState;

/// Prefix of every API token.
pub const TOKEN_PREFIX: &str = "kipu_";
/// Hex characters after the prefix: 32 random bytes.
const TOKEN_HEX_LEN: usize = 64;
/// Longest `next` path accepted, in bytes, exclusive.
const MAX_NEXT_BYTES: usize = 512;
const UNAUTHENTICATED_DETAIL: &str = "Sign in, or send a valid API token with the request.";
const TOKEN_REFUSED_DETAIL: &str =
    "The API token is missing, malformed, expired or revoked, or its owner is not active.";
const SCOPE_DETAIL: &str = "This API token does not have the scope that this action needs.";
const INTERNAL_DETAIL: &str = "The server could not check your sign-in. Try again later.";

/// A signed-in caller: the active account, and how it signed in.
#[derive(Debug, Clone)]
pub struct Principal {
    /// The active account that the request acts for.
    pub account: Account,
    /// How the account authenticated.
    pub credential: Credential,
    /// Its roles in organizations and on repositories, read once when the request arrived.
    pub grants: AccountGrants,
}

impl Principal {
    /// Whether the caller may use `scope`. A web session may use every scope.
    #[must_use]
    pub fn has_scope(&self, scope: &str) -> bool {
        match &self.credential {
            Credential::Session => true,
            Credential::Token { scopes, .. } => scopes.iter().any(|granted| granted == scope),
        }
    }

    /// The navigation viewer for this caller, with the CSRF value for its sign-out form.
    #[must_use]
    pub fn viewer<'a>(&'a self, csrf: &'a str) -> Viewer<'a> {
        Viewer {
            handle: &self.account.handle,
            instance_admin: self.account.instance_admin,
            csrf,
        }
    }
}

/// How a principal authenticated.
#[derive(Debug, Clone)]
pub enum Credential {
    /// A web session from the sign-in form.
    Session,
    /// An API token, with the scopes and namespaces it was created with.
    Token {
        /// Scopes granted to the token, such as `models:read`.
        scopes: Vec<String>,
        /// Namespaces the token is limited to; empty means no restriction.
        namespaces: Vec<String>,
    },
}

/// The caller of one request. The [`authenticate`] middleware sets it on every request, and
/// `None` means anonymous.
#[derive(Debug, Clone)]
pub struct Auth(pub Option<Principal>);

/// Middleware: work out the caller and store it as an [`Auth`] extension. A bad bearer token is
/// answered here, before any handler runs. While setup is pending the caller is anonymous and no
/// store is consulted.
pub async fn authenticate(
    State(state): State<AppState>,
    mut request: Request,
    next: Next,
) -> Response {
    if !state.setup.is_complete() {
        request.extensions_mut().insert(Auth(None));
        return next.run(request).await;
    }
    let outcome = resolve(&state, request.uri().path(), request.headers()).await;
    match outcome {
        Ok(auth) => {
            request.extensions_mut().insert(auth);
            next.run(request).await
        }
        Err(response) => response,
    }
}

/// The caller for a request, or the response that refuses it.
async fn resolve(state: &AppState, path: &str, headers: &HeaderMap) -> Result<Auth, Response> {
    let now = timestamp::now_rfc3339();
    let outcome = match headers
        .get(header::AUTHORIZATION)
        .filter(|v| is_bearer_scheme(v))
    {
        Some(value) => bearer_auth(state, &now, value).await,
        None => session_auth(state, &now, headers)
            .await
            .map_err(Failure::Store),
    };
    outcome.map_err(|failure| failure.into_response(state, path, headers))
}

/// Why a request could not be authenticated.
enum Failure {
    /// The bearer header is malformed, unknown, expired or owned by an inactive account.
    TokenRefused,
    /// The store failed while the caller was being checked.
    Store(MetaError),
}

impl Failure {
    /// The response for this failure: a bearer refusal is always JSON, and a store failure is
    /// logged without any secret and answered with a generic problem.
    fn into_response(self, state: &AppState, path: &str, headers: &HeaderMap) -> Response {
        match self {
            Self::TokenRefused if is_hf_path(path) => {
                with_bearer_challenge(HfError::bad_token().into_response())
            }
            Self::TokenRefused => bearer_challenge(state, TOKEN_REFUSED_DETAIL),
            Self::Store(err) => {
                tracing::error!(error = %err, "authentication lookup failed");
                respond_problem(state, path, headers, ProblemKind::Internal, INTERNAL_DETAIL)
            }
        }
    }
}

/// A 401 problem with the `WWW-Authenticate: Bearer` challenge.
fn bearer_challenge(state: &AppState, detail: &str) -> Response {
    let problem = Problem::new(
        &state.config.server.base_url,
        ProblemKind::Unauthenticated,
        detail,
    );
    with_bearer_challenge(problem.into_response())
}

/// The response with the `WWW-Authenticate: Bearer` challenge added.
pub(crate) fn with_bearer_challenge(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// Authenticate with the bearer token in `value`, or refuse it.
async fn bearer_auth(state: &AppState, now: &str, value: &HeaderValue) -> Result<Auth, Failure> {
    let token = bearer_token(value).ok_or(Failure::TokenRefused)?;
    let stored = state
        .meta
        .get_live_token(&token_hash(token), now)
        .await
        .map_err(Failure::Store)?
        .ok_or(Failure::TokenRefused)?;
    let account = token_owner(state, &stored)
        .await
        .map_err(Failure::Store)?
        .ok_or(Failure::TokenRefused)?;
    let grants = state
        .meta
        .account_grants(account.id)
        .await
        .map_err(Failure::Store)?;
    record_use(state, &stored, now).await;
    Ok(Auth(Some(Principal {
        account,
        grants,
        credential: Credential::Token {
            scopes: stored.scopes,
            namespaces: stored.namespaces,
        },
    })))
}

/// Whether the header uses the `Bearer` scheme. Other schemes, such as `Basic` added by a proxy,
/// are not ours to judge and are ignored.
fn is_bearer_scheme(value: &HeaderValue) -> bool {
    value
        .to_str()
        .ok()
        .and_then(|text| text.split_whitespace().next())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("bearer"))
}

/// The token in a `Bearer` authorization value, when its shape is right.
fn bearer_token(value: &HeaderValue) -> Option<&str> {
    let text = value.to_str().ok()?;
    let (scheme, token) = text.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && is_token_shape(token)).then_some(token)
}

/// Whether `token` is `kipu_` followed by 64 hex characters.
fn is_token_shape(token: &str) -> bool {
    token
        .strip_prefix(TOKEN_PREFIX)
        .is_some_and(|hex| hex.len() == TOKEN_HEX_LEN && hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Lowercase hex SHA-256 of a whole token string, which is the only form the store keeps.
fn token_hash(token: &str) -> String {
    Digest::sha256_of(token.as_bytes()).hex()
}

/// The account that owns a token. An owner that is not an account id, or an account without
/// access, yields `None`.
async fn token_owner(state: &AppState, token: &Token) -> Result<Option<Account>, MetaError> {
    let Ok(owner) = EntityId::parse_as(IdKind::Account, &token.owner_id) else {
        return Ok(None);
    };
    with_access(state, state.meta.get_account(owner).await?).await
}

/// The account when it is active and, for somebody of the sign-in service, when the service
/// vouched for them in the last day.
async fn with_access(
    state: &AppState,
    account: Option<Account>,
) -> Result<Option<Account>, MetaError> {
    match account.filter(is_active) {
        Some(account) if !oidc_checks::has_lapsed(state, &account).await? => Ok(Some(account)),
        _ => Ok(None),
    }
}

/// Note that a token was used. A failure to record it does not refuse the request.
async fn record_use(state: &AppState, token: &Token, now: &str) {
    if let Err(err) = state.meta.touch_token(token.id, now).await {
        tracing::warn!(error = %err, "could not record the last use of a token");
    }
}

/// Authenticate with the session cookie, if one is present and live.
async fn session_auth(state: &AppState, now: &str, headers: &HeaderMap) -> Result<Auth, MetaError> {
    let Some(value) = session::from_headers(headers) else {
        return Ok(Auth(None));
    };
    let Some(stored) = state
        .meta
        .get_live_session(&session::hash_cookie_value(&value), now)
        .await?
    else {
        return Ok(Auth(None));
    };
    let account = state.meta.get_account(stored.account_id).await?;
    let Some(account) = with_access(state, account).await? else {
        return Ok(Auth(None));
    };
    let grants = state.meta.account_grants(account.id).await?;
    Ok(Auth(Some(Principal {
        account,
        credential: Credential::Session,
        grants,
    })))
}

fn is_active(account: &Account) -> bool {
    account.state == AccountState::Active
}

/// The principal of a request that must be signed in. A browser is sent to the sign-in page with
/// the requested path as `next`. Anything else gets a 401 problem with a bearer challenge.
pub fn require_signed_in(
    auth: &Auth,
    path_and_query: &str,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<Principal, Response> {
    match &auth.0 {
        Some(principal) => Ok(principal.clone()),
        None if accepts_html(headers) && !wants_json(path_and_query, headers) => {
            let location = format!("/login?next={}", percent_encode(path_and_query));
            Err(see_other_with_cookies(&location, &[]))
        }
        None => Err(bearer_challenge(state, UNAUTHENTICATED_DETAIL)),
    }
}

/// `Ok` when the principal holds `scope`, otherwise a 403 problem.
pub fn require_scope(principal: &Principal, scope: &str, state: &AppState) -> Result<(), Response> {
    if principal.has_scope(scope) {
        return Ok(());
    }
    Err(Problem::new(
        &state.config.server.base_url,
        ProblemKind::Forbidden,
        SCOPE_DETAIL,
    )
    .into_response())
}

/// The `next` value if it is a safe same-site path, otherwise `/`.
///
/// Accepted: one leading `/`, not `//`, printable ASCII only (so no whitespace, control characters
/// or non-ASCII), no backslash, no `:` before the first `?`, and under 512 bytes.
#[must_use]
pub fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(path) if is_safe_path(path) => path.to_owned(),
        _ => "/".to_owned(),
    }
}

fn is_safe_path(path: &str) -> bool {
    is_local_path(path) && path.bytes().all(|b| b.is_ascii_graphic()) && !has_scheme(path)
}

/// A path on this server: one leading slash, no second slash and no backslash.
fn is_local_path(path: &str) -> bool {
    path.len() < MAX_NEXT_BYTES
        && path.starts_with('/')
        && !path.starts_with("//")
        && !path.contains('\\')
}

/// Whether a colon appears before the query, as in a `scheme:` prefix.
fn has_scheme(path: &str) -> bool {
    path.split('?')
        .next()
        .is_some_and(|before| before.contains(':'))
}

/// Percent-encode `text` for a query value: letters, digits and `-_.~` are kept, all else escaped.
#[must_use]
pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal(scopes: &[&str]) -> Principal {
        Principal {
            account: Account {
                id: EntityId::generate(IdKind::Account),
                handle: "ada".to_owned(),
                display_name: "Ada".to_owned(),
                email: "ada@example.org".to_owned(),
                password_hash: "$argon2id$x".to_owned(),
                instance_admin: true,
                state: AccountState::Active,
                created_at: "2026-12-16T10:00:00Z".to_owned(),
            },
            credential: Credential::Token {
                scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
                namespaces: Vec::new(),
            },
            grants: AccountGrants::default(),
        }
    }

    #[test]
    fn a_session_may_use_every_scope() {
        let session = Principal {
            credential: Credential::Session,
            ..principal(&[])
        };
        assert!(session.has_scope("tokens:manage"));
    }

    #[test]
    fn a_token_has_only_its_granted_scopes() {
        let token = principal(&["models:read"]);
        assert!(token.has_scope("models:read"));
        assert!(!token.has_scope("models:write"));
        assert!(!token.has_scope("models:read "));
    }

    #[test]
    fn viewer_carries_handle_admin_flag_and_csrf() {
        let who = principal(&[]);
        let viewer = who.viewer("csrf-value");
        assert_eq!(viewer.handle, "ada");
        assert!(viewer.instance_admin);
        assert_eq!(viewer.csrf, "csrf-value");
    }

    #[test]
    fn safe_paths_are_kept() {
        for path in [
            "/",
            "/models",
            "/models/ada/x?tab=files",
            "/a/b%2Fc?next=https://x",
        ] {
            assert_eq!(safe_next(Some(path)), path, "{path}");
        }
    }

    #[test]
    fn unsafe_paths_fall_back_to_the_root() {
        let long = format!("/{}", "a".repeat(511));
        let cases = [
            "//evil.example",
            "https://evil.example",
            "/\\evil",
            "\\\\evil",
            "javascript:alert(1)",
            "/ path",
            "/\tpath",
            "/\npath",
            "/\u{7f}",
            "/caf\u{e9}",
            "relative",
            "",
            "/a:b",
            "/a:b?c",
            long.as_str(),
        ];
        for case in cases {
            assert_eq!(safe_next(Some(case)), "/", "{case:?} was accepted");
        }
        assert_eq!(safe_next(None), "/");
    }

    #[test]
    fn a_path_of_511_bytes_is_the_longest_accepted() {
        let path = format!("/{}", "a".repeat(510));
        assert_eq!(path.len(), 511);
        assert_eq!(safe_next(Some(&path)), path);
    }

    #[test]
    fn percent_encoding_keeps_unreserved_and_escapes_the_rest() {
        assert_eq!(
            percent_encode("/a b?x=1&y=é"),
            "%2Fa%20b%3Fx%3D1%26y%3D%C3%A9"
        );
        assert_eq!(percent_encode("Az09-_.~"), "Az09-_.~");
    }

    #[test]
    fn only_the_bearer_scheme_is_ours_to_judge() {
        for ours in ["Bearer x", "bearer x", "BEARER", "Bearer"] {
            assert!(
                is_bearer_scheme(&HeaderValue::from_str(ours).unwrap()),
                "{ours}"
            );
        }
        for theirs in ["Basic dXNlcjpwYXNz", "Digest a=b", "Negotiate abc", ""] {
            assert!(
                !is_bearer_scheme(&HeaderValue::from_str(theirs).unwrap()),
                "{theirs}"
            );
        }
    }

    #[test]
    fn bearer_values_must_be_the_exact_token_shape() {
        let good = format!("Bearer kipu_{}", "a".repeat(64));
        assert!(bearer_token(&HeaderValue::from_str(&good).unwrap()).is_some());
        let lower = format!("bearer kipu_{}", "0".repeat(64));
        assert!(bearer_token(&HeaderValue::from_str(&lower).unwrap()).is_some());
        for bad in [
            "Basic dXNlcjpwYXNz".to_owned(),
            "Bearer kipu_short".to_owned(),
            format!("Bearer kipu_{}", "g".repeat(64)),
            format!("Bearer tok_{}", "a".repeat(64)),
            format!("Bearer kipu_{}", "a".repeat(65)),
            "Bearer".to_owned(),
        ] {
            assert!(
                bearer_token(&HeaderValue::from_str(&bad).unwrap()).is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn token_hash_is_sha256_of_the_full_string() {
        let token = format!("kipu_{}", "ab".repeat(32));
        assert_eq!(
            token_hash(&token),
            Digest::sha256_of(token.as_bytes()).hex()
        );
        assert_ne!(token_hash(&token), token_hash("kipu_other"));
    }
}
