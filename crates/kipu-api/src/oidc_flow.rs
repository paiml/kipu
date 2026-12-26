// SPDX-License-Identifier: Apache-2.0
//! What is remembered between the two halves of an external sign-in.
//!
//! A [`Flow`] holds the state, nonce and PKCE verifier of one attempt, and where to send the
//! person afterwards. [`seal`] turns it into a cookie value that carries an HMAC-SHA256 tag made
//! with a key that only this process knows, so the browser can carry the value but cannot change
//! it or make one up.

use axum::http::HeaderMap;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use reqwest::Url;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};

use crate::csrf::random_bytes;
use crate::oidc_provider::OFFLINE_SCOPE;
use crate::oidc_settings::OidcConfig;

/// Name of the cookie that carries a sign-in attempt.
pub(crate) const COOKIE_NAME: &str = "kipu_oidc";
const COOKIE_PREFIX: &str = "kipu_oidc=";
const COOKIE_PATH: &str = "/login/oidc";
/// How long a sign-in attempt may take, in seconds. The cookie lives as long.
pub(crate) const LIFETIME: i64 = 600;
/// Longest cookie value accepted back from the browser, in bytes. Longer values are refused
/// before any work is done on them.
pub(crate) const MAX_COOKIE: usize = 3800;
const KEY_BYTES: usize = 32;

/// The HMAC key that seals sign-in attempts. It is made at startup and kept in memory only, so a
/// restart ends the sign-ins under way.
#[derive(Clone)]
pub(crate) struct FlowKey {
    bytes: [u8; KEY_BYTES],
}

impl FlowKey {
    /// A new key of operating-system randomness.
    #[must_use]
    pub(crate) fn generate() -> Self {
        Self {
            bytes: random_bytes(),
        }
    }

    /// The ring key for signing and checking tags.
    fn signing(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &self.bytes)
    }
}

impl std::fmt::Debug for FlowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FlowKey(..)")
    }
}

/// Why the person started the sign-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Purpose {
    /// The person signs in and gets a session.
    SignIn,
    /// The person links the identity to the account of the session that asked. `session` is the
    /// stored hash of that session.
    Link { session: String },
}

/// One sign-in attempt, from the redirect to the service until the callback.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Flow {
    /// Random value the service sends back, to tie the callback to this attempt.
    pub state: String,
    /// Random value that the service puts in the ID token, to tie the token to this attempt.
    pub nonce: String,
    /// PKCE code verifier, kept secret until the token request.
    pub verifier: String,
    /// Where to send the person after the sign-in.
    pub next: String,
    /// Why the person started the sign-in.
    pub purpose: Purpose,
    /// Unix time in seconds after which the attempt is refused.
    pub expires: i64,
}

impl std::fmt::Debug for Flow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Flow(..)")
    }
}

impl Flow {
    /// A new attempt that expires [`LIFETIME`] seconds after `now`, with fresh random values.
    #[must_use]
    pub(crate) fn start(next: String, purpose: Purpose, now: i64) -> Self {
        Self {
            state: random_text(),
            nonce: random_text(),
            verifier: random_text(),
            next,
            purpose,
            expires: now.saturating_add(LIFETIME),
        }
    }

    /// The PKCE code challenge for the verifier, method S256 (RFC 7636, section 4.2).
    #[must_use]
    pub(crate) fn challenge(&self) -> String {
        URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, self.verifier.as_bytes()))
    }
}

/// 32 random bytes as unpadded base64url text.
fn random_text() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<KEY_BYTES>())
}

/// The cookie value that carries `flow`: `payload.tag`, both unpadded base64url. The tag is the
/// HMAC-SHA256 of the payload text.
#[must_use]
pub(crate) fn seal(key: &FlowKey, flow: &Flow) -> String {
    // Serializing a struct of strings and numbers cannot fail. An empty payload would not open.
    let json = serde_json::to_vec(flow).unwrap_or_default();
    let payload = URL_SAFE_NO_PAD.encode(json);
    let tag = hmac::sign(&key.signing(), payload.as_bytes());
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag))
}

/// The attempt carried by `cookie`, when its tag is genuine, its content parses and it has not
/// expired at `now`. Anything else gives `None`.
#[must_use]
pub(crate) fn open(key: &FlowKey, cookie: &str, now: i64) -> Option<Flow> {
    if cookie.len() > MAX_COOKIE {
        return None;
    }
    let (payload, tag) = cookie.split_once('.')?;
    let tag = URL_SAFE_NO_PAD.decode(tag).ok()?;
    hmac::verify(&key.signing(), payload.as_bytes(), &tag).ok()?;
    let json = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let flow: Flow = serde_json::from_slice(&json).ok()?;
    (flow.expires > now).then_some(flow)
}

/// Set-Cookie line that stores `value` for the attempt: `HttpOnly`, `SameSite=Lax`, valid for
/// [`LIFETIME`] seconds and sent only under `/login/oidc`.
#[must_use]
pub(crate) fn set_cookie(value: &str, secure: bool) -> String {
    format!(
        "{COOKIE_NAME}={value}; HttpOnly; SameSite=Lax; Path={COOKIE_PATH}; Max-Age={LIFETIME}{}",
        crate::session::secure_suffix(secure)
    )
}

/// Set-Cookie line that expires the attempt cookie.
#[must_use]
pub(crate) fn clear_cookie(secure: bool) -> String {
    format!(
        "{COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path={COOKIE_PATH}; Max-Age=0{}",
        crate::session::secure_suffix(secure)
    )
}

/// The attempt cookie's value from the request's `Cookie` header, if one is present.
#[must_use]
pub(crate) fn from_headers(headers: &HeaderMap) -> Option<String> {
    crate::http::cookie_value(headers, COOKIE_PREFIX)
}

/// The address to send the person to. The query parameters that `endpoint` already has are kept,
/// and the parameters of an authorization request are added with their values escaped. With
/// `refresh` the scope for a refresh token is among them.
#[must_use]
pub(crate) fn authorization_url(
    endpoint: Url,
    config: &OidcConfig,
    flow: &Flow,
    redirect_uri: &str,
    refresh: bool,
) -> String {
    let mut scope = config.scopes.join(" ");
    if refresh && !config.scopes.iter().any(|scope| scope == OFFLINE_SCOPE) {
        scope = format!("{scope} {OFFLINE_SCOPE}");
    }
    let challenge = flow.challenge();
    let mut url = endpoint;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", &scope)
        .append_pair("state", &flow.state)
        .append_pair("nonce", &flow.nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    url.into()
}
