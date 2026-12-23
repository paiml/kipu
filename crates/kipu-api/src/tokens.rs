// SPDX-License-Identifier: Apache-2.0
//! Personal access tokens for browsers: the token page, creating a token, revoking one, and the
//! form reader that every settings form uses.
//!
//! A new secret is `kipu_` and 64 lowercase hex characters. Only its SHA-256 is stored, so the
//! secret appears once, in the response to the request that created the token, and in no log,
//! audit row or later page.

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::from_fn;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Router};
use kipu_core::names::normalize_namespace;
use kipu_core::{timestamp, Digest, EntityId, IdKind};
use kipu_meta::{MetaError, NewToken, Token};
use kipu_web::account::{tokens_page, FormNotice, NewTokenView, TokenRow, TOKEN_SCOPES};
use serde_json::json;

use crate::auth::{Auth, Principal, TOKEN_PREFIX};
use crate::csrf;
use crate::http::{html_with_optional_cookie, respond_problem, see_other_with_cookies};
use crate::problem::ProblemKind;
use crate::session;
use crate::settings::{
    audit, browser_post, browser_principal, field_pairs, internal_failure, no_store, store_failure,
    BrowserPost, EMPTY_DETAIL,
};
use crate::state::AppState;
use crate::validate::FieldError;

/// Longest lifetime a token may be given, in days. The token page offers lifetimes up to this.
pub const MAX_TOKEN_DAYS: u32 = 365;
/// Most tokens that one account may hold at once.
pub const MAX_TOKENS_PER_ACCOUNT: usize = 50;
/// Longest token name, in characters.
const MAX_NAME_CHARS: usize = 64;
/// Most namespaces that one token may be limited to.
const MAX_NAMESPACES: usize = 20;
/// Largest settings form body accepted, in bytes.
pub const MAX_FORM_BYTES: usize = 16 * 1024;
/// Random bytes in the secret of a new token.
pub(crate) const SECRET_BYTES: usize = 32;
const SECONDS_PER_DAY: i64 = 86_400;
const TOKENS_PATH: &str = "/settings/tokens";
const NAME_MESSAGE: &str = "Use 1 to 64 characters, without control characters.";
const NAME_TAKEN: &str = "You already have a token with this name.";
const LIMIT_REACHED: &str = "You can hold at most 50 tokens. Revoke one before creating another.";
const SCOPE_MESSAGE: &str = "Choose at least one scope from the list.";
const NAMESPACE_MESSAGE: &str = "Use comma-separated namespace names that are valid handles.";
const NAMESPACE_LIMIT: &str = "Use at most 20 namespaces.";
const DAYS_MESSAGE: &str = "Enter a whole number of days from 1 to 365.";
const NOT_FOUND_DETAIL: &str = "That token does not exist, or it is not yours.";

/// Why a settings form body could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormError {
    /// The body is larger than [`MAX_FORM_BYTES`], or it could not be read.
    Unreadable,
    /// A `%` escape is not two hex digits, or a decoded name or value is not UTF-8.
    Malformed,
}

/// The decoded fields of a form body, in the order they were sent. A name may repeat.
#[derive(Clone, PartialEq, Eq)]
pub struct Fields(Vec<(String, String)>);

impl Fields {
    /// The first value sent for `name`, if the form has that field.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every value sent for `name`, in form order.
    #[must_use]
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

impl std::fmt::Debug for Fields {
    /// Shows the field names only, so that passwords never reach a log.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(key, _)| key.as_str()))
            .finish()
    }
}

/// Read a form body of at most `limit` bytes.
pub(crate) async fn read_form_up_to(body: Body, limit: usize) -> Result<Fields, FormError> {
    let bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| FormError::Unreadable)?;
    parse_pairs(&bytes)
}

/// Parse an `application/x-www-form-urlencoded` body. Pairs are split on `&`, names from values
/// on the first `=`, `+` means a space, and `%XX` is a byte. Empty pairs are skipped. A body over
/// the size limit, a malformed escape and text that is not UTF-8 are all refused.
pub fn parse_form(bytes: &[u8]) -> Result<Fields, FormError> {
    if bytes.len() > MAX_FORM_BYTES {
        return Err(FormError::Unreadable);
    }
    parse_pairs(bytes)
}

fn parse_pairs(bytes: &[u8]) -> Result<Fields, FormError> {
    bytes
        .split(|byte| *byte == b'&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let mut parts = pair.splitn(2, |byte| *byte == b'=');
            let name = decode(parts.next().unwrap_or_default())?;
            let value = decode(parts.next().unwrap_or_default())?;
            Ok((name, value))
        })
        .collect::<Result<Vec<_>, FormError>>()
        .map(Fields)
}

/// One name or value, decoded: `+` is a space, `%XX` is the byte, and the result is UTF-8.
fn decode(raw: &[u8]) -> Result<String, FormError> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut rest = raw.iter();
    while let Some(&byte) = rest.next() {
        match byte {
            b'+' => bytes.push(b' '),
            b'%' => bytes.push(escaped_byte(&mut rest)?),
            other => bytes.push(other),
        }
    }
    String::from_utf8(bytes).map_err(|_| FormError::Malformed)
}

/// The byte written as two hex digits after a `%`.
fn escaped_byte(rest: &mut std::slice::Iter<'_, u8>) -> Result<u8, FormError> {
    let high = hex_value(rest.next())?;
    let low = hex_value(rest.next())?;
    Ok((high << 4) | low)
}

/// The value of one hex digit, in either case.
fn hex_value(digit: Option<&u8>) -> Result<u8, FormError> {
    let byte = *digit.ok_or(FormError::Malformed)?;
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(FormError::Malformed),
    }
}

/// A token request that passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTokenRequest {
    /// Trimmed name, 1 to 64 characters.
    pub name: String,
    /// Scopes, each one of [`TOKEN_SCOPES`], without repeats.
    pub scopes: Vec<String>,
    /// Normalized namespaces, without repeats; empty means all namespaces.
    pub namespaces: Vec<String>,
    /// Lifetime in days, 1 to [`MAX_TOKEN_DAYS`].
    pub days: u32,
}

/// Check every field of a token request. Every invalid field is reported, not just the first.
pub fn validate_request(fields: &Fields) -> Result<NewTokenRequest, Vec<FieldError>> {
    let mut errors = Vec::new();
    let name = keep(validate_name(fields.get("name")), &mut errors);
    let scopes = keep(validate_scopes(&fields.all("scope")), &mut errors);
    let namespaces = keep(validate_namespaces(fields.get("namespaces")), &mut errors);
    let days = keep(validate_days(fields.get("expires_days")), &mut errors);
    match (name, scopes, namespaces, days) {
        (Some(name), Some(scopes), Some(namespaces), Some(days)) => Ok(NewTokenRequest {
            name,
            scopes,
            namespaces,
            days,
        }),
        _ => Err(errors),
    }
}

/// Keep a valid value, or record its error and return `None`.
fn keep<T>(result: Result<T, FieldError>, errors: &mut Vec<FieldError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            errors.push(error);
            None
        }
    }
}

/// The token name, trimmed: 1 to 64 characters with no control characters.
pub fn validate_name(raw: Option<&str>) -> Result<String, FieldError> {
    let name = raw.unwrap_or_default().trim();
    let length = name.chars().count();
    if (1..=MAX_NAME_CHARS).contains(&length) && !name.chars().any(char::is_control) {
        Ok(name.to_owned())
    } else {
        Err(FieldError::new("name", NAME_MESSAGE))
    }
}

/// At least one scope, and each one must be listed in [`TOKEN_SCOPES`]. Repeats are dropped.
pub fn validate_scopes(given: &[&str]) -> Result<Vec<String>, FieldError> {
    let all_known = given.iter().all(|scope| TOKEN_SCOPES.contains(scope));
    if given.is_empty() || !all_known {
        return Err(FieldError::new("scope", SCOPE_MESSAGE));
    }
    let mut scopes: Vec<String> = Vec::with_capacity(given.len());
    for scope in given {
        let text = (*scope).to_owned();
        if !scopes.contains(&text) {
            scopes.push(text);
        }
    }
    Ok(scopes)
}

/// Comma-separated namespaces. Each is trimmed and normalized, blank items are skipped, repeats
/// are dropped, and at most [`MAX_NAMESPACES`] may remain. An empty list means all namespaces.
pub fn validate_namespaces(raw: Option<&str>) -> Result<Vec<String>, FieldError> {
    let mut namespaces: Vec<String> = Vec::new();
    let parts = raw.unwrap_or_default().split(',').map(str::trim);
    for part in parts.filter(|part| !part.is_empty()) {
        let namespace = normalize_namespace(part)
            .map_err(|_| FieldError::new("namespaces", NAMESPACE_MESSAGE))?;
        if !namespaces.contains(&namespace) {
            namespaces.push(namespace);
        }
    }
    if namespaces.len() > MAX_NAMESPACES {
        return Err(FieldError::new("namespaces", NAMESPACE_LIMIT));
    }
    Ok(namespaces)
}

/// A whole number of days from 1 to [`MAX_TOKEN_DAYS`]. Only ASCII digits are accepted, so a sign
/// is refused.
pub fn validate_days(raw: Option<&str>) -> Result<u32, FieldError> {
    let text = raw.unwrap_or_default().trim();
    let digits_only = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    match text.parse::<u32>() {
        Ok(days) if digits_only && (1..=MAX_TOKEN_DAYS).contains(&days) => Ok(days),
        _ => Err(FieldError::new("expires_days", DAYS_MESSAGE)),
    }
}

/// The request as validated, or every reason it is refused. An account that already holds
/// [`MAX_TOKENS_PER_ACCOUNT`] tokens is refused with a name error.
fn checked_request(fields: &Fields, held: usize) -> Result<NewTokenRequest, Vec<FieldError>> {
    let parsed = validate_request(fields);
    let limit = (held >= MAX_TOKENS_PER_ACCOUNT).then(|| FieldError::new("name", LIMIT_REACHED));
    match (parsed, limit) {
        (Ok(request), None) => Ok(request),
        (parsed, limit) => {
            let mut errors = parsed.err().unwrap_or_default();
            errors.extend(limit);
            Err(errors)
        }
    }
}

/// A new secret: the prefix and 32 random bytes as lowercase hex.
fn new_secret() -> String {
    format!("{TOKEN_PREFIX}{}", csrf::random_token(SECRET_BYTES))
}

/// The lowercase hex SHA-256 of a whole secret, which is the only form that is stored.
pub(crate) fn secret_hash(secret: &str) -> String {
    Digest::sha256_of(secret.as_bytes()).hex()
}

/// What a tokens page shows: the caller, its tokens, a just-made secret, and form errors.
struct TokensView<'a> {
    principal: &'a Principal,
    tokens: &'a [Token],
    created: Option<NewTokenView<'a>>,
    errors: &'a [(&'a str, &'a str)],
}

/// The tokens page with `status`. A CSRF value is minted when the request has none.
fn tokens_response(view: &TokensView<'_>, status: StatusCode, headers: &HeaderMap) -> Response {
    let (csrf, set_cookie) = csrf::csrf_for_page(headers);
    let ids: Vec<String> = view
        .tokens
        .iter()
        .map(|token| token.id.to_string())
        .collect();
    let rows: Vec<TokenRow<'_>> = view
        .tokens
        .iter()
        .zip(&ids)
        .map(|(token, id)| token_row(token, id))
        .collect();
    let viewer = view.principal.viewer(&csrf);
    let notice = FormNotice {
        success: None,
        errors: view.errors,
    };
    let html = tokens_page(
        &viewer,
        &rows,
        view.created.as_ref(),
        &notice,
        MAX_TOKEN_DAYS,
    )
    .into_string();
    html_with_optional_cookie(status, html, set_cookie)
}

/// The row that the page shows for a stored token. `id` is the token's text id.
fn token_row<'a>(token: &'a Token, id: &'a str) -> TokenRow<'a> {
    TokenRow {
        id,
        name: &token.name,
        scopes: &token.scopes,
        namespaces: &token.namespaces,
        created_at: &token.created_at,
        expires_at: &token.expires_at,
        last_used_at: token.last_used_at.as_deref(),
    }
}

/// Routes for the token page, token creation and revocation.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/settings/tokens", get(list_page).post(create_submit))
        .route("/settings/tokens/{id}/revoke", post(revoke_submit))
        .layer(from_fn(no_store))
}

/// `GET /settings/tokens`: the caller's tokens and the create form. Lists every token the account
/// holds, newest first, and never a secret.
pub async fn list_page(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    match state.meta.list_tokens(&owner_of(&principal)).await {
        Ok(tokens) => {
            let view = TokensView {
                principal: &principal,
                tokens: &tokens,
                created: None,
                errors: &[],
            };
            tokens_response(&view, StatusCode::OK, &headers)
        }
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// The account id that owns the caller's tokens, as text.
fn owner_of(principal: &Principal) -> String {
    principal.account.id.to_string()
}

/// `POST /settings/tokens`: creates a token and shows its secret once, with status 200. Invalid
/// requests create nothing and show the form again with status 422.
pub(crate) async fn create_submit(post: BrowserPost) -> Response {
    let BrowserPost {
        state,
        principal,
        fields,
        uri,
        headers,
    } = post;
    let owner = owner_of(&principal);
    let existing = match state.meta.list_tokens(&owner).await {
        Ok(tokens) => tokens,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let request = match checked_request(&fields, existing.len()) {
        Ok(request) => request,
        Err(errors) => return refused(&principal, &headers, &existing, &errors),
    };
    let Some(expires_at) = session::plus_seconds(
        &timestamp::now_rfc3339(),
        i64::from(request.days) * SECONDS_PER_DAY,
    ) else {
        return internal_failure(&state, &uri, &headers);
    };
    let secret = new_secret();
    let new = NewToken {
        owner_id: owner.clone(),
        name: request.name,
        token_hash: secret_hash(&secret),
        scopes: request.scopes,
        namespaces: request.namespaces,
        expires_at,
    };
    match state.meta.create_token(new).await {
        Ok(token) => created(&state, &uri, &headers, &principal, &secret, &token).await,
        Err(MetaError::NameTaken) => {
            let taken = [FieldError::new("name", NAME_TAKEN)];
            refused(&principal, &headers, &existing, &taken)
        }
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// The page for a request that was refused: the caller's tokens, the errors, status 422.
fn refused(
    principal: &Principal,
    headers: &HeaderMap,
    tokens: &[Token],
    errors: &[FieldError],
) -> Response {
    let pairs = field_pairs(errors);
    let view = TokensView {
        principal,
        tokens,
        created: None,
        errors: &pairs,
    };
    tokens_response(&view, StatusCode::UNPROCESSABLE_ENTITY, headers)
}

/// Audit a new token and show the page with its secret, once. The secret is in this response and
/// nowhere else.
async fn created(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
    principal: &Principal,
    secret: &str,
    token: &Token,
) -> Response {
    let owner = owner_of(principal);
    let detail = json!({
        "name": token.name,
        "scopes": token.scopes,
        "namespaces": token.namespaces,
        "expires_at": token.expires_at,
    })
    .to_string();
    if let Err(err) = audit(
        state,
        &owner,
        "token.create",
        format!("token:{}", token.id),
        detail,
    )
    .await
    {
        return store_failure(state, uri, headers, &err);
    }
    let tokens = match state.meta.list_tokens(&owner).await {
        Ok(tokens) => tokens,
        Err(err) => return store_failure(state, uri, headers, &err),
    };
    let view = TokensView {
        principal,
        tokens: &tokens,
        created: Some(NewTokenView {
            name: &token.name,
            secret,
        }),
        errors: &[],
    };
    tokens_response(&view, StatusCode::OK, headers)
}

/// `POST /settings/tokens/{id}/revoke`: revokes one of the caller's tokens and returns to the
/// list. An id that is malformed, unknown or another account's gets 404.
pub async fn revoke_submit(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let (principal, _fields) = match browser_post(&state, &auth, &uri, &headers, body).await {
        Ok(found) => found,
        Err(response) => return response,
    };
    let Ok(token_id) = EntityId::parse_as(IdKind::Token, &id) else {
        return not_found(&state, &uri, &headers);
    };
    let owner = owner_of(&principal);
    match state.meta.revoke_token(&owner, token_id).await {
        Ok(true) => revoked(&state, &uri, &headers, &owner, token_id).await,
        Ok(false) => not_found(&state, &uri, &headers),
        Err(err) => store_failure(&state, &uri, &headers, &err),
    }
}

/// Audit a revocation and redirect to the token list.
async fn revoked(
    state: &AppState,
    uri: &Uri,
    headers: &HeaderMap,
    owner: &str,
    token_id: EntityId,
) -> Response {
    let target = format!("token:{token_id}");
    match audit(
        state,
        owner,
        "token.revoke",
        target,
        EMPTY_DETAIL.to_owned(),
    )
    .await
    {
        Ok(()) => see_other_with_cookies(TOKENS_PATH, &[]),
        Err(err) => store_failure(state, uri, headers, &err),
    }
}

/// The 404 answer for a token that is not the caller's, or does not exist.
fn not_found(state: &AppState, uri: &Uri, headers: &HeaderMap) -> Response {
    respond_problem(
        state,
        uri.path(),
        headers,
        ProblemKind::NotFound,
        NOT_FOUND_DETAIL,
    )
}
