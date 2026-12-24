// SPDX-License-Identifier: Apache-2.0
//! The only code that talks to the external sign-in service: discovery, the signing keys, the
//! token exchange and the userinfo endpoint. Every answer is checked before it is used. A fault
//! says only what kind of failure it was; the details go to `tracing` without any token, secret
//! or claim.

use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use reqwest::{Certificate, Client, Response, Url};
use serde_json::Value;
use tokio::sync::Mutex as AsyncMutex;

use crate::auth::percent_encode;
use crate::error::ServeError;
use crate::oidc_grant::GrantKey;
use crate::oidc_jwt::{key_id, verify, Claims, Expected, KeySet, TokenFault};
use crate::oidc_person::{lacks_claims, Person};
use crate::oidc_settings::{is_service_address, OidcConfig};

/// How long one request to the service may take, from the start to the end of its answer.
const TIMEOUT: Duration = Duration::from_secs(10);
/// The scope that asks for a refresh token.
pub(crate) const OFFLINE_SCOPE: &str = "offline_access";
/// The largest answer that is read from the service.
const MAX_BODY: usize = 1024 * 1024;
/// How long discovery and the keys are kept before they are fetched again.
const CACHE_TTL: Duration = Duration::from_secs(3600);
/// The least time between two reloads of the keys that a token forces.
const RELOAD_GAP: Duration = Duration::from_secs(60);
/// Why a sign-in with the service failed. The page shows one sentence for each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProviderFault {
    /// The service did not answer in time, could not be reached, or answered with a server error.
    Unreachable,
    /// The service refused the code or the client.
    Refused,
    /// The service refused the code or the refresh token itself, as when somebody was removed.
    GrantEnded,
    /// The service answered, but the answer cannot be trusted.
    Untrusted,
}

/// The endpoints of the service, from its discovery document.
#[derive(Debug)]
struct Discovery {
    authorization: Url,
    token: Url,
    jwks: Url,
    userinfo: Option<Url>,
    methods: Option<Vec<String>>,
    /// Whether the service lists the scope that asks for a refresh token.
    offline: bool,
}

/// The answer of the token endpoint that the sign-in needs.
struct TokenReply {
    id: Option<String>,
    access: Option<String>,
    refresh: Option<String>,
}

/// A person who signed in, with the refresh token when the service gave one.
pub(crate) struct SignedIn {
    pub(crate) person: Person,
    pub(crate) grant: Option<String>,
}

/// The answer to a refresh token that the service still accepts.
pub(crate) struct Renewed {
    /// The person as the service describes them now, when the answer says so and can be checked.
    pub(crate) person: Option<Person>,
    /// The refresh token to use next, when it changed.
    pub(crate) grant: Option<String>,
}

/// How the client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientAuth {
    Basic,
    Post,
}

/// A value kept for a while, with the time it was fetched.
struct Timed<T> {
    value: Arc<T>,
    at: Instant,
}

/// The sign-in service as the server uses it. Built once at startup.
pub(crate) struct Provider {
    issuer: String,
    client_id: String,
    secret: String,
    groups_claim: Option<String>,
    http: Client,
    discovery: Mutex<Option<Timed<Discovery>>>,
    keys: Mutex<Option<Timed<KeySet>>>,
    /// When the last reload of the keys started. Held while a reload runs, so that one reload
    /// serves everybody who waited for it.
    reload: AsyncMutex<Option<Instant>>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// An `[oidc]` error for `key`, with a reason that never contains the value.
fn oidc_error(key: &'static str, reason: &str) -> ServeError {
    ServeError::Oidc {
        key,
        reason: reason.to_owned(),
    }
}

/// Log a fault with its reason, then return it. The reason is a fixed sentence.
fn fault(kind: ProviderFault, reason: &'static str) -> ProviderFault {
    tracing::warn!(fault = ?kind, reason, "external sign-in service");
    kind
}

/// The fault of a request that did not get an answer.
fn send_fault(err: &reqwest::Error) -> ProviderFault {
    let reason = if err.is_timeout() {
        "the request timed out"
    } else if err.is_connect() {
        "the connection failed"
    } else {
        "the request failed"
    };
    fault(ProviderFault::Unreachable, reason)
}

fn lock<T>(slot: &Mutex<T>) -> MutexGuard<'_, T> {
    slot.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The cached value, when it was fetched less than [`CACHE_TTL`] ago.
fn fresh<T>(slot: &Mutex<Option<Timed<T>>>) -> Option<Arc<T>> {
    let guard = lock(slot);
    guard
        .as_ref()
        .filter(|timed| timed.at.elapsed() < CACHE_TTL)
        .map(|timed| timed.value.clone())
}

fn store<T>(slot: &Mutex<Option<Timed<T>>>, value: Arc<T>) {
    *lock(slot) = Some(Timed {
        value,
        at: Instant::now(),
    });
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0))
}

/// Form encoding of one field: percent escapes, with a space written as `+`.
fn form_encode(text: &str) -> String {
    percent_encode(text).replace("%20", "+")
}

/// A form body from name and value pairs.
fn form_body(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(name, value)| format!("{}={}", form_encode(name), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Parse a JSON object, or refuse with `reason`.
fn parse_object(bytes: &[u8], reason: &'static str) -> Result<Claims, ProviderFault> {
    serde_json::from_slice::<Claims>(bytes).map_err(|_| fault(ProviderFault::Untrusted, reason))
}

/// Read a discovery endpoint: required or optional, text, and a service address.
fn endpoint(doc: &Claims, name: &'static str) -> Result<Option<Url>, ProviderFault> {
    let Some(value) = doc.get(name) else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| fault(ProviderFault::Untrusted, "a discovery endpoint is not text"))?;
    let url = Url::parse(text).map_err(|_| {
        fault(
            ProviderFault::Untrusted,
            "a discovery endpoint is not a URL",
        )
    })?;
    if !is_service_address(text) {
        return Err(fault(
            ProviderFault::Untrusted,
            "a discovery endpoint is not a service address",
        ));
    }
    Ok(Some(url))
}

fn required(doc: &Claims, name: &'static str) -> Result<Url, ProviderFault> {
    endpoint(doc, name)?.ok_or_else(|| {
        fault(
            ProviderFault::Untrusted,
            "the discovery document lacks an endpoint",
        )
    })
}

/// The texts that the discovery document lists under `name`, when it has such a list.
fn listed_texts(doc: &Claims, name: &str) -> Option<Vec<String>> {
    doc.get(name)?.as_array().map(|items| {
        items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect()
    })
}

/// Basic, unless the service lists POST and not Basic.
fn client_auth(methods: Option<&[String]>) -> ClientAuth {
    match methods {
        Some(list)
            if list.iter().any(|m| m == "client_secret_post")
                && !list.iter().any(|m| m == "client_secret_basic") =>
        {
            ClientAuth::Post
        }
        _ => ClientAuth::Basic,
    }
}

/// A token refused by the checks: the check that failed goes to `tracing`, not the token.
fn refused_token(err: TokenFault) -> ProviderFault {
    tracing::warn!(token = ?err, "ID token refused");
    ProviderFault::Untrusted
}

/// The whole answer, read chunk by chunk and refused as soon as it passes the limit.
async fn read_limited(mut response: Response) -> Result<Vec<u8>, ProviderFault> {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_BODY as u64)
    {
        return Err(fault(ProviderFault::Untrusted, TOO_LARGE));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| send_fault(&err))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(fault(ProviderFault::Untrusted, TOO_LARGE));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

const TOO_LARGE: &str = "the answer is larger than one mebibyte";

/// What a 4xx answer of the token endpoint means. Only the error code `invalid_grant` speaks of
/// the person; every other one is about this server's own registration or request.
async fn refusal(response: Response) -> ProviderFault {
    let body = read_limited(response).await.unwrap_or_default();
    let code = serde_json::from_slice::<Claims>(&body).ok();
    let ended =
        code.is_some_and(|doc| doc.get("error").and_then(Value::as_str) == Some("invalid_grant"));
    if ended {
        return fault(
            ProviderFault::GrantEnded,
            "the token endpoint refused the code or the refresh token",
        );
    }
    fault(
        ProviderFault::Refused,
        "the token endpoint refused the request",
    )
}

/// The tokens of a successful answer of the token endpoint.
fn token_reply(bytes: &[u8]) -> Result<TokenReply, ProviderFault> {
    let reply = parse_object(bytes, "the token answer is not a JSON object")?;
    let token = |name: &str| {
        reply
            .get(name)
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
    };
    Ok(TokenReply {
        id: token("id_token"),
        access: token("access_token"),
        refresh: token("refresh_token"),
    })
}

/// Whether the bytes hold at least one PEM certificate. The HTTP client alone accepts a file with
/// none, so the check is made here.
fn has_pem_certificate(pem: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    pem.windows(BEGIN.len()).any(|window| window == BEGIN)
}

/// The extra certificate authority, read as it is.
fn read_authority(path: &Path) -> Result<Vec<u8>, ServeError> {
    fs::read(path).map_err(|err| oidc_error("ca_file", &format!("cannot be read: {}", err.kind())))
}

impl Provider {
    /// Build the provider from its configuration. The secret and the extra certificate authority
    /// are read here; the service is not contacted until the first sign-in.
    pub(crate) fn open(config: &OidcConfig) -> Result<Self, ServeError> {
        let secret = config
            .client_secret
            .read_raw()
            .map_err(|err| oidc_error("client_secret", &err.to_string()))?;
        let secret = secret.trim_end_matches(['\r', '\n']).to_owned();
        let authority = config.ca_file.as_deref().map(read_authority).transpose()?;
        Self::build(config, &secret, authority.as_deref(), TIMEOUT)
    }

    /// Build the provider with the secret and the timeout given. [`Provider::open`] uses the
    /// secret of the configuration and the standard timeout.
    pub(crate) fn build(
        config: &OidcConfig,
        secret: &str,
        ca_pem: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Self, ServeError> {
        let mut builder = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout);
        if let Some(pem) = ca_pem {
            let certificate = Certificate::from_pem(pem)
                .ok()
                .filter(|_| has_pem_certificate(pem))
                .ok_or_else(|| oidc_error("ca_file", "is not a PEM certificate"))?;
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder
            .build()
            .map_err(|_| oidc_error("issuer", "the connection to the service cannot be set up"))?;
        Ok(Self {
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            secret: secret.to_owned(),
            groups_claim: config.groups_claim.clone(),
            http,
            discovery: Mutex::new(None),
            keys: Mutex::new(None),
            reload: AsyncMutex::new(None),
        })
    }

    /// The key that seals refresh tokens, made from the client secret.
    pub(crate) fn grant_key(&self) -> Result<GrantKey, ServeError> {
        GrantKey::derive(&self.secret)
            .ok_or_else(|| oidc_error("client_secret", "cannot be used to protect refresh tokens"))
    }

    /// The address where the person is sent to sign in.
    pub(crate) async fn authorization_endpoint(&self) -> Result<Url, ProviderFault> {
        Ok(self.discovery().await?.authorization.clone())
    }

    /// Whether the service says that it knows the scope for refresh tokens.
    pub(crate) async fn offers_refresh(&self) -> Result<bool, ProviderFault> {
        Ok(self.discovery().await?.offline)
    }

    /// Exchange the code for the ID token, check it, and read the person it names.
    pub(crate) async fn sign_in(
        &self,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
        nonce: &str,
    ) -> Result<SignedIn, ProviderFault> {
        let discovery = self.discovery().await?;
        let fields = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", redirect_uri),
        ];
        let reply = self.exchange(&discovery, &fields).await?;
        let person = self
            .identify(&discovery, &reply, Some(nonce))
            .await?
            .ok_or_else(|| fault(ProviderFault::Untrusted, "the token answer has no ID token"))?;
        Ok(SignedIn {
            person,
            grant: reply.refresh,
        })
    }

    /// Ask with a refresh token whether `subject` still has access. A success is the answer; the
    /// person comes with it when the service describes them again. [`ProviderFault::GrantEnded`]
    /// says that the access is gone.
    pub(crate) async fn renew(&self, grant: &str, subject: &str) -> Result<Renewed, ProviderFault> {
        let discovery = self.discovery().await?;
        let fields = [("grant_type", "refresh_token"), ("refresh_token", grant)];
        let reply = self.exchange(&discovery, &fields).await?;
        // The refresh token may be used up now, so its successor is returned whatever happens to
        // the description of the person.
        let person = self
            .identify(&discovery, &reply, None)
            .await
            .unwrap_or_default()
            .filter(|person| person.subject == subject);
        Ok(Renewed {
            person,
            grant: reply.refresh,
        })
    }

    /// The person in the ID token of a token answer, or `None` when it has none.
    async fn identify(
        &self,
        discovery: &Discovery,
        reply: &TokenReply,
        nonce: Option<&str>,
    ) -> Result<Option<Person>, ProviderFault> {
        let Some(token) = reply.id.as_deref() else {
            return Ok(None);
        };
        let keys = self.keys_for(discovery, token).await?;
        let expected = Expected {
            issuer: &self.issuer,
            client_id: &self.client_id,
            nonce,
            now: now_seconds(),
        };
        let id = verify(token, &keys, &expected).map_err(refused_token)?;
        let info = self
            .userinfo(discovery, &id, reply.access.as_deref())
            .await?;
        Ok(Some(Person::from_claims(
            &self.issuer,
            &id,
            info.as_ref(),
            self.groups_claim.as_deref(),
        )))
    }

    /// The endpoints from the cache, or from a fresh discovery document.
    async fn discovery(&self) -> Result<Arc<Discovery>, ProviderFault> {
        if let Some(found) = fresh(&self.discovery) {
            return Ok(found);
        }
        let found = Arc::new(self.fetch_discovery().await?);
        store(&self.discovery, found.clone());
        Ok(found)
    }

    async fn fetch_discovery(&self) -> Result<Discovery, ProviderFault> {
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.issuer.trim_end_matches('/')
        );
        let bytes = self.get(&url, None).await?;
        let doc = parse_object(&bytes, "the discovery document is not a JSON object")?;
        if doc.get("issuer").and_then(Value::as_str) != Some(self.issuer.as_str()) {
            return Err(fault(
                ProviderFault::Untrusted,
                "the discovery document names another issuer",
            ));
        }
        Ok(Discovery {
            authorization: required(&doc, "authorization_endpoint")?,
            token: required(&doc, "token_endpoint")?,
            jwks: required(&doc, "jwks_uri")?,
            userinfo: endpoint(&doc, "userinfo_endpoint")?,
            methods: listed_texts(&doc, "token_endpoint_auth_methods_supported"),
            offline: listed_texts(&doc, "scopes_supported")
                .is_some_and(|scopes| scopes.iter().any(|scope| scope == OFFLINE_SCOPE)),
        })
    }

    /// A GET of the service, with a bearer token when one is given. Only a success is read.
    async fn get(&self, url: &str, bearer: Option<&str>) -> Result<Vec<u8>, ProviderFault> {
        let mut request = self.http.get(url).header(ACCEPT, "application/json");
        if let Some(token) = bearer {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.map_err(|err| send_fault(&err))?;
        if !response.status().is_success() {
            return Err(fault(
                ProviderFault::Unreachable,
                "the service answered with an error status",
            ));
        }
        read_limited(response).await
    }

    /// The signing keys from the cache, or fetched.
    async fn keys(&self, discovery: &Discovery) -> Result<Arc<KeySet>, ProviderFault> {
        if let Some(keys) = fresh(&self.keys) {
            return Ok(keys);
        }
        self.load_keys(&discovery.jwks).await
    }

    async fn load_keys(&self, jwks: &Url) -> Result<Arc<KeySet>, ProviderFault> {
        let bytes = self.get(jwks.as_str(), None).await?;
        let set = KeySet::parse(&bytes)
            .ok_or_else(|| fault(ProviderFault::Untrusted, "the key set is refused"))?;
        let set = Arc::new(set);
        store(&self.keys, set.clone());
        Ok(set)
    }

    /// The keys that can check `token`. A key id that is not known reloads the keys.
    async fn keys_for(
        &self,
        discovery: &Discovery,
        token: &str,
    ) -> Result<Arc<KeySet>, ProviderFault> {
        let keys = self.keys(discovery).await?;
        if keys.has(key_id(token).as_deref()) {
            return Ok(keys);
        }
        self.reload_keys(&discovery.jwks, keys).await
    }

    /// Fetch the keys again, unless a reload started less than [`RELOAD_GAP`] ago. Then the keys
    /// that are cached, or the ones in hand, are used.
    async fn reload_keys(
        &self,
        jwks: &Url,
        stale: Arc<KeySet>,
    ) -> Result<Arc<KeySet>, ProviderFault> {
        let mut last = self.reload.lock().await;
        if last.is_some_and(|at| at.elapsed() < RELOAD_GAP) {
            return Ok(fresh(&self.keys).unwrap_or(stale));
        }
        *last = Some(Instant::now());
        self.load_keys(jwks).await
    }

    fn basic_header(&self) -> String {
        let credentials = format!(
            "{}:{}",
            form_encode(&self.client_id),
            form_encode(&self.secret)
        );
        format!("Basic {}", STANDARD.encode(credentials))
    }

    /// Send `fields` to the token endpoint, with the client's credentials.
    async fn exchange(
        &self,
        discovery: &Discovery,
        fields: &[(&str, &str)],
    ) -> Result<TokenReply, ProviderFault> {
        let mut pairs = fields.to_vec();
        let mut request = self
            .http
            .post(discovery.token.clone())
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        match client_auth(discovery.methods.as_deref()) {
            ClientAuth::Basic => request = request.header(AUTHORIZATION, self.basic_header()),
            ClientAuth::Post => {
                pairs.push(("client_id", self.client_id.as_str()));
                pairs.push(("client_secret", self.secret.as_str()));
            }
        }
        let response = request
            .body(form_body(&pairs))
            .send()
            .await
            .map_err(|err| send_fault(&err))?;
        let status = response.status();
        if status.is_client_error() {
            return Err(refusal(response).await);
        }
        if !status.is_success() {
            return Err(fault(
                ProviderFault::Unreachable,
                "the token endpoint answered with an error status",
            ));
        }
        token_reply(&read_limited(response).await?)
    }

    /// The userinfo claims, asked for only when the ID token lacks something they can give. Their
    /// subject must be the one of the ID token.
    async fn userinfo(
        &self,
        discovery: &Discovery,
        id: &Claims,
        access: Option<&str>,
    ) -> Result<Option<Claims>, ProviderFault> {
        let (Some(endpoint), Some(access)) = (discovery.userinfo.as_ref(), access) else {
            return Ok(None);
        };
        if !lacks_claims(id, self.groups_claim.as_deref()) {
            return Ok(None);
        }
        let bytes = self.get(endpoint.as_str(), Some(access)).await?;
        let info = parse_object(&bytes, "the userinfo answer is not a JSON object")?;
        if info.get("sub") != id.get("sub") {
            return Err(fault(
                ProviderFault::Untrusted,
                "userinfo names another subject",
            ));
        }
        Ok(Some(info))
    }
}
