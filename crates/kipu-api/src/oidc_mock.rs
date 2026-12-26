// SPDX-License-Identifier: Apache-2.0
//! A test `OpenID Connect` provider. It runs on 127.0.0.1 inside the test process, issues codes and
//! signs ID tokens, and each of its answers can be replaced by a hostile one.
//!
//! [`Mock::config`] names the mock's client secret in a file, as an operator would, so tests go
//! through the same startup path as a real configuration. [`Mock::issue`] makes the code that the
//! browser carries back, and [`Mock::replace`] answers a route with something else.

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::extract::{Form, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::percent_decode_str;
use ring::rand::SystemRandom;
use ring::signature::{
    EcdsaKeyPair, KeyPair, RsaKeyPair, ECDSA_P256_SHA256_FIXED_SIGNING, RSA_PKCS1_SHA256,
};
use serde_json::{json, Map, Value};
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use crate::csrf::random_token;
pub(crate) use crate::oidc_jwt::Alg;
use crate::oidc_settings::{NewPeople, OidcConfig};
use crate::s3_settings::CredentialRef;

/// Client id of [`Mock::start`].
pub(crate) const CLIENT_ID: &str = "kipu-test";
/// Client secret of [`Mock::start`]. It has characters that form encoding must protect.
pub(crate) const CLIENT_SECRET: &str = "t3st/secret+with=odd&chars%";

/// TEST KEY ONLY. A 2048-bit RSA private key in PKCS#8 DER, base64, made for this test suite with
/// openssl. It signs tokens of the mock provider and protects nothing.
const RSA_PKCS8_B64: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDCX65vD47OYQtU5IOn+AzAKjCSE5hUOhjiR4f3qVp0M1kc2PYNO847ZGmWeiA0bHc+k9dQTIsrghGYaN+HTIwzSp646/OcuoAkM7x8n3J/elIjcQEs1/bKiPW0/JZt5sXjKn2eaQIxDKexfVeN9IkcQZqOYWCgef9wyArRb1vVT9m6g2SAf+admS+3lEMvytRMOxF+81Va0N94MaVjoSRdGL4E7aCnw74Z0DIGsmjjlUruaG8U1eI6CvW2Cr1dwQIYzxM2zI0vGDTT0oRlE6clE7imnEBbaPUAj81kPdrmmiloj75OBh82zN8JZ+7yLMtyWPwjFTyCP6/Sxgu8qhiDAgMBAAECggEAOY43iq9iq/3UayjXS0+KBwT3KOogeyBQ6gAgZNeC71GdG4urIDQLV07ebS5whtVvYdpJMX/Y3eM/7o9vURL7mNyJr1w+4LPg6ddgAs78Cn9f/xqhLHQuob54c0UwDg79ncyhMd0KRxfmOApTeLdmOjW63Fo9UIePegfiHC4LVVgxA5ixesq0pDImWZxA8srQYvcHTYc6Wac7PfYki9CzlaJNi/N6+mbp32NpwY9FNFTUSWvHF6lf+AOPaTegIiuK5EMFlQ4bmt9Y37oDynh2+2+3Fo7aLRfI5gWtAVCb8tMP3uplCCwW/DCOj5pudHx097RAEUm/hHYBM34jYKxZQQKBgQD06qrni0k5gIyiv6uI624IfuZsOlybhwhAaOMLZqMRhytI9yo7lfPfUhgKCYvIL5KKynq6fqgNhV9KzpLz6YSJEqCHMCmH+wEdVkpshjkaMiC+x93uzc8qrMaRFsbBuuO2nW7BnyO52U9dDXdrhA+TKeoJxV/U9/D/DwpKOiIusQKBgQDLK3rP6igKclz17OzxDU2VZurRRLa0U+8urSRNSqz6c+n8RC3XIJ1Xj20bLhQzsQCoeJD11zVa5pg0PzTBOZ28LEfnVqmOBA87mGefFHz5ppX3i3OC6uTFyrc6eBRu84dYMvie70xdE7pP4SxnREi7zZNHq5hstWyqrTXmg+7PcwKBgQCnma86pGaHoyCafu+z0uiJh83HYmjdRZqv+RbmRmZxKD7Gv912yTcKK/OnasDtTSDLOaSi2unF1u9PEe4eXD8GTmjsGllRZMNugA6OFYweEQ+3fq6xLMYIPhPkVeHN0UbjQPj6Jx0boUpeM0j1mnnOC3DNHvRlmQaihHhWM1IRAQKBgQCv1VZ5wM6ck/OOR1mdGYVOyv5o1M5G7Olw/RoQ5pMkQtN7p0oBCFIEKLYlstB7GDJYm9fhXDrqC+4oMZenrwSriatFNMSTi0HfsvvjOqkaqyjZT9BNupr574J6UNhmWc+F7r8rVjFB0MQLQ/bY/Mjx+G4Btim5055TbIrckMxKrwKBgBgmE2DJr66/QMWMZM4eJ8phlkNd0tLac/fOvHcJ+fvOOQ9PkSN2zJ5QMiFL4m/ldptOVxF+PHdqLgX3i4qE6OmWq2oCyJZqtyyvsuccmeeUiFef1zhPwTSrpUiEdWzq35OQE3L+NFvOVZbXD/lQNUdCm7E2epA7/c1Ygv0wD62I";
/// Modulus of [`RSA_PKCS8_B64`], base64url without padding. The public exponent is 65537.
const RSA_MODULUS_B64URL: &str = "wl-ubw-OzmELVOSDp_gMwCowkhOYVDoY4keH96ladDNZHNj2DTvOO2RplnogNGx3PpPXUEyLK4IRmGjfh0yMM0qeuOvznLqAJDO8fJ9yf3pSI3EBLNf2yoj1tPyWbebF4yp9nmkCMQynsX1XjfSJHEGajmFgoHn_cMgK0W9b1U_ZuoNkgH_mnZkvt5RDL8rUTDsRfvNVWtDfeDGlY6EkXRi-BO2gp8O-GdAyBrJo45VK7mhvFNXiOgr1tgq9XcECGM8TNsyNLxg009KEZROnJRO4ppxAW2j1AI_NZD3a5popaI--TgYfNszfCWfu8izLclj8IxU8gj-v0sYLvKoYgw";
const RSA_EXPONENT_B64URL: &str = "AQAB";
const ID_TOKEN_LIFETIME: i64 = 300;
const DEFAULT_SUBJECT: &str = "user-1";
const DEFAULT_ADVERTISED: [&str; 2] = ["client_secret_basic", "client_secret_post"];

/// The routes of the mock that a provider calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Route {
    /// `/.well-known/openid-configuration`
    Discovery,
    /// The JSON Web Key Set, at `/keys`.
    Keys,
    /// The token endpoint, at `/token`.
    Token,
    /// The userinfo endpoint, at `/userinfo`.
    UserInfo,
}

/// An answer that replaces the normal one of a route.
#[derive(Debug, Clone)]
pub(crate) enum Answer {
    /// A JSON body with status 200.
    Json(Value),
    /// A body as it is, with the status given.
    Body(StatusCode, String),
    /// A redirect to the address given, which the provider must not follow.
    Redirect(String),
    /// A body that never ends, with status 200.
    Endless,
    /// The normal answer, after waiting for this long.
    Slow(Duration),
}

/// How the provider authenticated itself at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientAuth {
    /// The `Authorization: Basic` header.
    Basic,
    /// The `client_id` and `client_secret` form fields.
    Post,
}

/// What the provider sent to the token endpoint, as the mock read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenRequest {
    /// The client authentication method used.
    pub(crate) auth: ClientAuth,
    /// The client id, decoded from the Basic header or the form.
    pub(crate) client_id: String,
    /// The client secret, decoded from the Basic header or the form.
    pub(crate) client_secret: String,
    /// The `grant_type` field.
    pub(crate) grant_type: String,
    /// The `code` field.
    pub(crate) code: String,
    /// The `code_verifier` field.
    pub(crate) code_verifier: String,
    /// The `redirect_uri` field.
    pub(crate) redirect_uri: String,
}

type Fields = HashMap<String, String>;

/// A key that signs, with the key id it is published under.
struct Signer {
    kid: String,
    alg: Alg,
    pkcs8: Vec<u8>,
}

/// A code that the browser carries back: the signed ID token and the claims of userinfo.
struct Issued {
    id_token: String,
    userinfo: Value,
}

/// Everything the mock remembers, behind one std lock that is never held across an await.
#[derive(Default)]
struct Book {
    generation: u64,
    signers: Vec<Signer>,
    advertised: Vec<String>,
    codes: HashMap<String, Issued>,
    tokens: HashMap<String, Value>,
    /// The claims of the person that each refresh token stands for.
    grants: HashMap<String, Value>,
    answers: HashMap<Route, Answer>,
    hits: HashMap<Route, usize>,
    last_token: Option<TokenRequest>,
}

struct Shared {
    issuer: String,
    client_id: String,
    client_secret: String,
    book: Mutex<Book>,
}

impl Shared {
    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a request to `route` and return the answer that replaces the normal one, if any.
    fn take_answer(&self, route: Route) -> Option<Answer> {
        let mut book = self.book();
        *book.hits.entry(route).or_default() += 1;
        book.answers.get(&route).cloned()
    }

    fn discovery_document(&self) -> Value {
        let advertised = self.book().advertised.clone();
        let issuer = &self.issuer;
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/keys"),
            "userinfo_endpoint": format!("{issuer}/userinfo"),
            "token_endpoint_auth_methods_supported": advertised,
            "id_token_signing_alg_values_supported": ["RS256", "ES256"],
            "response_types_supported": ["code"],
            "subject_types_supported": ["public"],
            "scopes_supported": ["openid", "profile", "email", "offline_access"],
        })
    }

    fn key_set(&self) -> Value {
        let book = self.book();
        let keys: Vec<Value> = book.signers.iter().map(Signer::jwk).collect();
        json!({ "keys": keys })
    }

    /// The token endpoint: checks the client and the code, and answers with the ID token.
    fn exchange(&self, headers: &HeaderMap, fields: &Fields) -> Response {
        let request = token_request(headers, fields);
        let mut book = self.book();
        book.last_token = Some(request.clone());
        if request.client_id != self.client_id || request.client_secret != self.client_secret {
            return error_reply(StatusCode::UNAUTHORIZED, "invalid_client");
        }
        let issued = match request.grant_type.as_str() {
            "authorization_code" => book.codes.remove(&request.code),
            "refresh_token" => {
                let grant = fields.get("refresh_token").map_or("", String::as_str);
                let claims = book.grants.remove(grant);
                claims.map(|claims| self.issue_again(&book, claims))
            }
            _ => return error_reply(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
        };
        let Some(issued) = issued else {
            return error_reply(StatusCode::BAD_REQUEST, "invalid_grant");
        };
        let refresh = random_token(16);
        book.grants.insert(refresh.clone(), issued.userinfo.clone());
        let access = random_token(16);
        book.tokens.insert(access.clone(), issued.userinfo);
        Json(json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ID_TOKEN_LIFETIME,
            "id_token": issued.id_token,
            "refresh_token": refresh,
        }))
        .into_response()
    }

    /// A new ID token for a refresh token. It carries no nonce, since no browser asked for it.
    fn issue_again(&self, book: &Book, mut claims: Value) -> Issued {
        claims["nonce"] = Value::Null;
        let id = Value::Object(id_claims(&self.issuer, &self.client_id, "", claims));
        let id_token = book
            .signers
            .iter()
            .find(|signer| signer.alg == Alg::Rs256)
            .map(|signer| sign_jwt(signer, &id))
            .unwrap_or_default();
        Issued {
            id_token,
            userinfo: id,
        }
    }

    fn userinfo_reply(&self, headers: &HeaderMap) -> Response {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        let book = self.book();
        match bearer.and_then(|token| book.tokens.get(token)) {
            Some(claims) => Json(claims.clone()).into_response(),
            None => error_reply(StatusCode::UNAUTHORIZED, "invalid_token"),
        }
    }
}

/// Answer `route` with the replacement set for it, or else with what `fallback` makes.
async fn respond(shared: &Shared, route: Route, fallback: impl FnOnce() -> Response) -> Response {
    let answer = shared.take_answer(route);
    if let Some(Answer::Slow(wait)) = &answer {
        tokio::time::sleep(*wait).await;
        return fallback();
    }
    match answer.and_then(canned) {
        Some(response) => response,
        None => fallback(),
    }
}

/// The response of a replacement answer. `None` for a slow answer, which waits and then falls back.
fn canned(answer: Answer) -> Option<Response> {
    Some(match answer {
        Answer::Json(value) => Json(value).into_response(),
        Answer::Body(status, text) => (status, text).into_response(),
        Answer::Redirect(to) => (StatusCode::FOUND, [(header::LOCATION, to)]).into_response(),
        Answer::Endless => endless(),
        Answer::Slow(_) => return None,
    })
}

/// A body that never ends. It is made of blanks, so that no parser accepts it early.
fn endless() -> Response {
    let chunk = Bytes::from_static(&[b' '; 4096]);
    let stream = futures::stream::repeat(Ok::<Bytes, Infallible>(chunk));
    Response::new(Body::from_stream(stream))
}

fn error_reply(status: StatusCode, code: &str) -> Response {
    (status, Json(json!({ "error": code }))).into_response()
}

fn router(shared: Arc<Shared>) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/keys", get(keys))
        .route("/token", post(token))
        .route("/userinfo", get(userinfo))
        .with_state(shared)
}

async fn discovery(State(shared): State<Arc<Shared>>) -> Response {
    respond(&shared, Route::Discovery, || {
        Json(shared.discovery_document()).into_response()
    })
    .await
}

async fn keys(State(shared): State<Arc<Shared>>) -> Response {
    respond(&shared, Route::Keys, || {
        Json(shared.key_set()).into_response()
    })
    .await
}

async fn token(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
    Form(fields): Form<Fields>,
) -> Response {
    respond(&shared, Route::Token, || shared.exchange(&headers, &fields)).await
}

async fn userinfo(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    respond(&shared, Route::UserInfo, || shared.userinfo_reply(&headers)).await
}

/// Read the client and the grant from a token request, Basic header first.
fn token_request(headers: &HeaderMap, fields: &Fields) -> TokenRequest {
    let field = |name: &str| fields.get(name).cloned().unwrap_or_default();
    let (auth, client_id, client_secret) = match basic_credentials(headers) {
        Some((id, secret)) => (ClientAuth::Basic, id, secret),
        None => (ClientAuth::Post, field("client_id"), field("client_secret")),
    };
    TokenRequest {
        auth,
        client_id,
        client_secret,
        grant_type: field("grant_type"),
        code: field("code"),
        code_verifier: field("code_verifier"),
        redirect_uri: field("redirect_uri"),
    }
}

/// The id and secret of a Basic header, each decoded from form encoding.
fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = value.strip_prefix("Basic ")?;
    let decoded = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((form_decode(id), form_decode(secret)))
}

/// Undo `application/x-www-form-urlencoded` encoding: `+` is a space, then percent escapes.
fn form_decode(text: &str) -> String {
    percent_decode_str(&text.replace('+', " "))
        .decode_utf8_lossy()
        .into_owned()
}

impl Signer {
    /// The JWK that publishes this key.
    fn jwk(&self) -> Value {
        match self.alg {
            Alg::Rs256 => json!({
                "kty": "RSA", "alg": "RS256", "use": "sig", "kid": self.kid,
                "n": RSA_MODULUS_B64URL, "e": RSA_EXPONENT_B64URL,
            }),
            Alg::Es256 => {
                let rng = SystemRandom::new();
                let key =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8, &rng)
                        .expect("the mock's ES256 key is valid");
                let point = key.public_key().as_ref();
                json!({
                    "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": self.kid,
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
                })
            }
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self.alg {
            Alg::Rs256 => {
                let key = RsaKeyPair::from_pkcs8(&self.pkcs8).expect("the mock's RSA key is valid");
                let mut signature = vec![0; key.public().modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
                    .expect("RSA signing");
                signature
            }
            Alg::Es256 => {
                let key =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.pkcs8, &rng)
                        .expect("the mock's ES256 key is valid");
                key.sign(&rng, message)
                    .expect("ECDSA signing")
                    .as_ref()
                    .to_vec()
            }
        }
    }
}

/// The keys of one generation: an RSA key and an ES256 key, under new key ids.
fn fresh_signers(generation: u64) -> Vec<Signer> {
    let rng = SystemRandom::new();
    let es = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .expect("generate an ES256 key");
    let rsa = STANDARD
        .decode(RSA_PKCS8_B64)
        .expect("the test RSA key is base64");
    vec![
        Signer {
            kid: format!("rsa-{generation}"),
            alg: Alg::Rs256,
            pkcs8: rsa,
        },
        Signer {
            kid: format!("es-{generation}"),
            alg: Alg::Es256,
            pkcs8: es.as_ref().to_vec(),
        },
    ]
}

/// A compact JWS with the header, the claims and the signature.
fn sign_jwt(signer: &Signer, claims: &Value) -> String {
    let header = json!({ "alg": signer.alg.name(), "kid": signer.kid, "typ": "JWT" });
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = signer.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn now_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| i64::try_from(elapsed.as_secs()).unwrap_or(0))
}

/// The claims of an ID token: sensible defaults, then `extra`. A claim given as `null` is left out.
fn id_claims(issuer: &str, client_id: &str, nonce: &str, extra: Value) -> Map<String, Value> {
    let now = now_seconds();
    let mut claims = Map::new();
    claims.insert("iss".into(), json!(issuer));
    claims.insert("aud".into(), json!(client_id));
    claims.insert("sub".into(), json!(DEFAULT_SUBJECT));
    claims.insert("iat".into(), json!(now));
    claims.insert("exp".into(), json!(now + ID_TOKEN_LIFETIME));
    claims.insert("nonce".into(), json!(nonce));
    if let Value::Object(extra) = extra {
        for (name, value) in extra {
            if value.is_null() {
                claims.remove(&name);
            } else {
                claims.insert(name, value);
            }
        }
    }
    claims
}

async fn bind(addr: SocketAddr) -> TcpListener {
    for _ in 0..200 {
        if let Ok(listener) = TcpListener::bind(addr).await {
            return listener;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    TcpListener::bind(addr)
        .await
        .expect("the test provider can bind its port")
}

fn spawn_server(listener: TcpListener, shared: Arc<Shared>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _ = axum::serve(listener, router(shared)).await;
    })
}

/// The client secret in a file with a trailing newline, as an editor leaves it.
fn secret_file(secret: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("a temporary file for the secret");
    writeln!(file, "{secret}").expect("write the secret file");
    file
}

/// A running test provider. It stops when it is dropped.
pub(crate) struct Mock {
    shared: Arc<Shared>,
    addr: SocketAddr,
    secret: NamedTempFile,
    server: Mutex<Option<JoinHandle<()>>>,
}

impl Mock {
    /// Start a provider with [`CLIENT_ID`] and [`CLIENT_SECRET`] on a free loopback port.
    pub(crate) async fn start() -> Self {
        Self::start_as(CLIENT_ID, CLIENT_SECRET).await
    }

    /// Start a provider that accepts this client id and secret.
    pub(crate) async fn start_as(client_id: &str, client_secret: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the test provider");
        let addr = listener.local_addr().expect("the address of the listener");
        let book = Book {
            signers: fresh_signers(0),
            advertised: DEFAULT_ADVERTISED.map(str::to_owned).to_vec(),
            ..Book::default()
        };
        let shared = Arc::new(Shared {
            issuer: format!("http://{addr}"),
            client_id: client_id.to_owned(),
            client_secret: client_secret.to_owned(),
            book: Mutex::new(book),
        });
        let server = spawn_server(listener, shared.clone());
        Self {
            shared,
            addr,
            secret: secret_file(client_secret),
            server: Mutex::new(Some(server)),
        }
    }

    /// The issuer, which is the address of the provider: `http://127.0.0.1:port`.
    pub(crate) fn issuer(&self) -> &str {
        &self.shared.issuer
    }

    /// An `[oidc]` table that points at this provider. The secret is read from a file.
    pub(crate) fn config(&self) -> OidcConfig {
        OidcConfig {
            issuer: self.issuer().to_owned(),
            client_id: self.shared.client_id.clone(),
            client_secret: CredentialRef::File(self.secret.path().to_path_buf()),
            check_minutes: 5,
            name: "Test service".to_owned(),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            accounts: NewPeople::Existing,
            groups_claim: None,
            groups: BTreeMap::new(),
            ca_file: None,
        }
    }

    /// Issue a code for a sign-in that carries `nonce`. The ID token has the claims given, merged
    /// over the defaults, and userinfo gives the same claims.
    pub(crate) fn issue(&self, nonce: &str, claims: Value) -> String {
        self.issue_with(nonce, Alg::Rs256, claims, None)
    }

    /// Issue a code whose ID token is signed with `alg`. `userinfo` replaces the claims that the
    /// userinfo endpoint gives for the access token.
    pub(crate) fn issue_with(
        &self,
        nonce: &str,
        alg: Alg,
        claims: Value,
        userinfo: Option<Value>,
    ) -> String {
        let id = id_claims(self.issuer(), &self.shared.client_id, nonce, claims);
        let mut guard = self.shared.book();
        let book = &mut *guard;
        let Some(signer) = book.signers.iter().find(|signer| signer.alg == alg) else {
            return String::new();
        };
        let id_token = sign_jwt(signer, &Value::Object(id.clone()));
        let code = random_token(16);
        let userinfo = userinfo.unwrap_or(Value::Object(id));
        book.codes
            .insert(code.clone(), Issued { id_token, userinfo });
        code
    }

    /// What the provider sent to the token endpoint last, even when the mock refused it.
    pub(crate) fn last_token_request(&self) -> Option<TokenRequest> {
        self.shared.book().last_token.clone()
    }

    /// Answer `route` with `answer` from now on.
    pub(crate) fn replace(&self, route: Route, answer: Answer) {
        self.shared.book().answers.insert(route, answer);
    }

    /// Give `route` its normal answer again.
    pub(crate) fn restore(&self, route: Route) {
        self.shared.book().answers.remove(&route);
    }

    /// How many requests `route` has received, refused or not.
    pub(crate) fn hits(&self, route: Route) -> usize {
        self.shared.book().hits.get(&route).copied().unwrap_or(0)
    }

    /// Remove a person: their refresh tokens are refused from now on.
    pub(crate) fn remove_person(&self, subject: &str) {
        self.shared
            .book()
            .grants
            .retain(|_, claims| claims["sub"] != subject);
    }

    /// Change one claim of a person, as the next refresh gives it.
    pub(crate) fn change_claim(&self, subject: &str, name: &str, value: &Value) {
        for claims in self.shared.book().grants.values_mut() {
            if claims["sub"] == subject {
                claims[name] = value.clone();
            }
        }
    }

    /// Publish a new generation of keys. Tokens signed with the old ones no longer verify.
    pub(crate) fn rotate_keys(&self) {
        let mut book = self.shared.book();
        book.generation += 1;
        book.signers = fresh_signers(book.generation);
    }

    /// Set the authentication methods that the discovery document lists.
    pub(crate) fn advertise(&self, methods: &[&str]) {
        self.shared.book().advertised = methods.iter().map(|method| (*method).to_owned()).collect();
    }

    /// The discovery document that the mock gives now, to be edited and used as a replacement.
    pub(crate) fn discovery_document(&self) -> Value {
        self.shared.discovery_document()
    }

    /// Stop answering: the port refuses connections until [`Mock::start_again`].
    pub(crate) async fn stop(&self) {
        let handle = self.server_slot().take();
        if let Some(handle) = handle {
            handle.abort();
            let _ = handle.await;
        }
    }

    /// Answer on the same address again, as before [`Mock::stop`].
    pub(crate) async fn start_again(&self) {
        let running = self.server_slot().is_some();
        if running {
            return;
        }
        let listener = bind(self.addr).await;
        let handle = spawn_server(listener, self.shared.clone());
        *self.server_slot() = Some(handle);
    }

    fn server_slot(&self) -> MutexGuard<'_, Option<JoinHandle<()>>> {
        self.server.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        if let Some(handle) = self.server_slot().take() {
            handle.abort();
        }
    }
}
