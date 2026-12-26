// SPDX-License-Identifier: Apache-2.0
//! In-process HTTP tests: the setup gate, the unlock and setup flow, headers, storage and the
//! real TCP listener. Each test runs against a fresh temporary data directory.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use argon2::password_hash::{PasswordHash, PasswordVerifier};
use argon2::Argon2;
use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use axum::Router;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

use crate::config::{Config, StorageKind};
use crate::routes::router;
use crate::setup::{self, bootstrap_admin, token_path, SetupError};
use crate::state::AppState;

pub(crate) const PASSWORD: &str = "correct horse battery";
pub(crate) const HTML: &str = "text/html";
pub(crate) const JSON: &str = "application/json";

/// A running instance on a fresh data directory.
pub(crate) struct Fixture {
    pub(crate) dir: TempDir,
    pub(crate) state: AppState,
    pub(crate) app: Router,
}

impl Fixture {
    pub(crate) fn data_dir(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn token(&self) -> String {
        fs::read_to_string(token_path(&self.data_dir()))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn token_file_exists(&self) -> bool {
        token_path(&self.data_dir()).exists()
    }
}

pub(crate) async fn fixture() -> Fixture {
    fixture_with_config(|_| {}).await
}

/// A fresh instance whose public address is `base_url`.
pub(crate) async fn fixture_with_base_url(base_url: &str) -> Fixture {
    fixture_with_config(|config| config.server.base_url = base_url.to_owned()).await
}

/// A fresh instance on a new data directory, after `adjust` has changed its configuration.
pub(crate) async fn fixture_with_config(adjust: impl FnOnce(&mut Config)) -> Fixture {
    let dir = TempDir::new().unwrap();
    let mut config = Config::defaults(dir.path().join("data"));
    adjust(&mut config);
    let state = AppState::open(config).await.unwrap();
    let app = router(state.clone());
    Fixture { dir, state, app }
}

pub(crate) async fn send(app: &Router, request: Request<Body>) -> Response {
    app.clone().oneshot(request).await.unwrap()
}

pub(crate) async fn text_of(response: Response) -> String {
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

pub(crate) fn get(path: &str, accept: Option<&str>) -> Request<Body> {
    let mut builder = Request::builder().method("GET").uri(path);
    if let Some(accept) = accept {
        builder = builder.header(header::ACCEPT, accept);
    }
    builder.body(Body::empty()).unwrap()
}

fn post_form(path: &str, cookie: Option<&str>, fields: &[(&str, &str)]) -> Request<Body> {
    let mut builder = Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, format!("kipu_csrf={cookie}"));
    }
    builder.body(Body::from(encode(fields))).unwrap()
}

/// Percent-encode a form body; everything outside the unreserved set is escaped.
pub(crate) fn encode(fields: &[(&str, &str)]) -> String {
    fields
        .iter()
        .map(|(key, value)| format!("{}={}", encode_part(key), encode_part(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode_part(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The CSRF value that a response sets in its `kipu_csrf` cookie.
pub(crate) fn cookie_of(response: &Response) -> Option<String> {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|line| line.strip_prefix("kipu_csrf="))
        .and_then(|rest| rest.split(';').next())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

/// Load the unlock form and submit the token, returning the wizard's CSRF value.
async fn unlock(fx: &Fixture) -> (Response, String) {
    let form = send(&fx.app, get("/unlock", Some(HTML))).await;
    let csrf = cookie_of(&form).unwrap();
    let token = fx.token();
    let fields = [("token", token.as_str()), ("csrf", csrf.as_str())];
    let response = send(&fx.app, post_form("/unlock", Some(&csrf), &fields)).await;
    let next = cookie_of(&response).unwrap_or_default();
    (response, next)
}

/// Submit the wizard with the given handle and password, using the wizard's CSRF value.
async fn submit_setup(fx: &Fixture, csrf: &str, handle: &str, password: &str) -> Response {
    let token = fx.token();
    let fields = [
        ("token", token.as_str()),
        ("csrf", csrf),
        ("handle", handle),
        ("email", "ada@example.org"),
        ("password", password),
        ("password_confirm", password),
        ("anonymous_access", "on"),
    ];
    send(&fx.app, post_form("/setup", Some(csrf), &fields)).await
}

/// A server with `ada` as administrator and a second local backend called `archive`. The
/// returned directory is that backend and must outlive the test.
pub(crate) async fn two_backends() -> (Fixture, TempDir) {
    let archive = TempDir::new().unwrap();
    let root = archive.path().to_path_buf();
    let fx = fixture_with_config(move |config| {
        config
            .storage
            .insert("archive".to_owned(), StorageKind::Local { root });
    })
    .await;
    complete_setup(&fx, "ada", PASSWORD).await;
    (fx, archive)
}

/// Complete setup over HTTP with the default choices.
pub(crate) async fn complete_setup(fx: &Fixture, handle: &str, password: &str) -> Response {
    let (_, csrf) = unlock(fx).await;
    submit_setup(fx, &csrf, handle, password).await
}

fn assert_security_headers(response: &Response) {
    let headers = response.headers();
    assert!(headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .contains("default-src 'none'"));
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(headers[header::REFERRER_POLICY], "same-origin");
}

#[tokio::test]
async fn healthz_is_reachable_while_locked() {
    let fx = fixture().await;
    let response = send(&fx.app, get("/healthz", None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = serde_json::from_str(&text_of(response).await).unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn html_root_is_503_with_the_locked_page_while_locked() {
    let fx = fixture().await;
    let response = send(&fx.app, get("/", Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(response.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with(HTML));
    let body = text_of(response).await;
    assert!(body.contains("Setup required"));
    assert!(body.contains("href=\"/unlock\""));
}

#[tokio::test]
async fn api_path_is_503_problem_json_while_locked() {
    let fx = fixture().await;
    let response = send(&fx.app, get("/api/v1/models", Some(JSON))).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let body: Value = serde_json::from_str(&text_of(response).await).unwrap();
    assert!(body["type"]
        .as_str()
        .unwrap()
        .ends_with("/problems/setup-required"));
    assert_eq!(body["status"], 503);
    assert!(body["request_id"].as_str().unwrap().starts_with("req_"));
}

#[tokio::test]
async fn html_only_when_html_is_accepted_and_json_otherwise() {
    let fx = fixture().await;
    let wildcard = send(&fx.app, get("/", Some("*/*"))).await;
    assert_eq!(
        wildcard.headers()[header::CONTENT_TYPE],
        "application/problem+json"
    );
    let html = send(&fx.app, get("/", Some(HTML))).await;
    assert!(html.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with(HTML));
}

#[tokio::test]
async fn static_stylesheet_is_served_while_locked() {
    let fx = fixture().await;
    let response = send(&fx.app, get("/static/style.css", None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .starts_with("text/css"));
    assert_eq!(
        response.headers()[header::X_CONTENT_TYPE_OPTIONS],
        "nosniff"
    );
    assert!(response.headers().contains_key(header::CACHE_CONTROL));
}

#[tokio::test]
async fn unknown_paths_and_the_design_page_are_locked_too() {
    let fx = fixture().await;
    let unknown = send(&fx.app, get("/no/such/page", Some(HTML))).await;
    assert_eq!(unknown.status(), StatusCode::SERVICE_UNAVAILABLE);
    let design = send(&fx.app, get("/_design", Some(HTML))).await;
    assert_eq!(design.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn token_file_and_its_directory_are_private() {
    let fx = fixture().await;
    let file_mode = fs::metadata(token_path(&fx.data_dir())).unwrap();
    let dir_mode = fs::metadata(fx.data_dir().join("secrets")).unwrap();
    assert_eq!(file_mode.permissions().mode() & 0o777, 0o600);
    assert_eq!(dir_mode.permissions().mode() & 0o777, 0o700);
    assert_eq!(fx.token().len(), 64);
}

#[tokio::test]
async fn wrong_token_never_unlocks_and_reveals_nothing() {
    let fx = fixture().await;
    let form = send(&fx.app, get("/unlock", Some(HTML))).await;
    let csrf = cookie_of(&form).unwrap();
    let fields = [("token", "not-the-token"), ("csrf", csrf.as_str())];
    let response = send(&fx.app, post_form("/unlock", Some(&csrf), &fields)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = text_of(response).await;
    assert!(body.contains("not valid"));
    assert!(!body.contains("name=\"handle\""));
    assert!(!fx.state.setup.is_complete());
    assert!(fx.token_file_exists());
}

#[tokio::test]
async fn wrong_token_on_setup_is_refused_and_leaves_setup_pending() {
    let fx = fixture().await;
    let form = send(&fx.app, get("/unlock", Some(HTML))).await;
    let csrf = cookie_of(&form).unwrap();
    let fields = [
        ("token", "wrong"),
        ("csrf", csrf.as_str()),
        ("handle", "ada"),
        ("email", "ada@example.org"),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let response = send(&fx.app, post_form("/setup", Some(&csrf), &fields)).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(!fx.state.setup.is_complete());
    let home = send(&fx.app, get("/", Some(HTML))).await;
    assert_eq!(home.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn missing_or_mismatched_csrf_is_rejected_with_403() {
    let fx = fixture().await;
    let token = fx.token();
    let no_cookie = [("token", token.as_str()), ("csrf", "abc")];
    let response = send(&fx.app, post_form("/unlock", None, &no_cookie)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let mismatch = [("token", token.as_str()), ("csrf", "other")];
    let response = send(&fx.app, post_form("/unlock", Some("abc"), &mismatch)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let no_field = [("token", token.as_str())];
    let response = send(&fx.app, post_form("/unlock", Some("abc"), &no_field)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!fx.state.setup.is_complete());
}

#[tokio::test]
async fn setup_with_bad_csrf_is_rejected_with_403() {
    let fx = fixture().await;
    let token = fx.token();
    let fields = [
        ("token", token.as_str()),
        ("csrf", "x"),
        ("handle", "ada"),
        ("email", "ada@example.org"),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let response = send(&fx.app, post_form("/setup", Some("y"), &fields)).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(!fx.state.setup.is_complete());
}

#[tokio::test]
async fn happy_path_unlock_setup_then_home_is_200() {
    let fx = fixture().await;
    let (unlocked, csrf) = unlock(&fx).await;
    assert_eq!(unlocked.status(), StatusCode::OK);
    let wizard = text_of(unlocked).await;
    assert!(wizard.contains("name=\"handle\""));
    assert!(wizard.contains("name=\"default_visibility\""));

    let response = submit_setup(&fx, &csrf, "ada", PASSWORD).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/");
    assert!(!fx.token_file_exists());
    assert!(fx.state.setup.is_complete());

    let home = send(&fx.app, get("/", Some(HTML))).await;
    assert_eq!(home.status(), StatusCode::OK);
    assert!(text_of(home).await.contains("No models yet"));
}

#[tokio::test]
async fn unlock_and_setup_are_404_after_completion() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    assert_eq!(
        send(&fx.app, get("/unlock", Some(HTML))).await.status(),
        StatusCode::NOT_FOUND
    );
    let fields = [("token", "anything"), ("csrf", "after")];
    let again = send(&fx.app, post_form("/unlock", Some("after"), &fields)).await;
    assert_eq!(again.status(), StatusCode::NOT_FOUND);
    let setup_fields = [
        ("token", "anything"),
        ("csrf", "after"),
        ("handle", "grace"),
        ("email", "grace@example.org"),
        ("password", PASSWORD),
        ("password_confirm", PASSWORD),
    ];
    let setup_again = send(&fx.app, post_form("/setup", Some("after"), &setup_fields)).await;
    assert_eq!(setup_again.status(), StatusCode::NOT_FOUND);
    assert!(fx
        .state
        .meta
        .get_account_by_handle("grace")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn weak_password_is_rejected_and_nothing_is_created() {
    let fx = fixture().await;
    let (_, csrf) = unlock(&fx).await;
    let response = submit_setup(&fx, &csrf, "ada", "elevenchars").await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text_of(response).await.contains("at least 12 characters"));
    assert!(!fx.state.setup.is_complete());
    assert!(fx.token_file_exists());
    assert!(fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn mismatched_confirmation_is_rejected() {
    let fx = fixture().await;
    let (_, csrf) = unlock(&fx).await;
    let token = fx.token();
    let fields = [
        ("token", token.as_str()),
        ("csrf", csrf.as_str()),
        ("handle", "ada"),
        ("email", "ada@example.org"),
        ("password", PASSWORD),
        ("password_confirm", "correct horse batter"),
    ];
    let response = send(&fx.app, post_form("/setup", Some(&csrf), &fields)).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(text_of(response).await.contains("do not match"));
    assert!(!fx.state.setup.is_complete());
}

#[tokio::test]
async fn reserved_handle_is_rejected() {
    let fx = fixture().await;
    let (_, csrf) = unlock(&fx).await;
    let response = submit_setup(&fx, &csrf, "admin", PASSWORD).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!fx.state.setup.is_complete());
}

#[tokio::test]
async fn security_headers_are_on_every_kind_of_response() {
    let fx = fixture().await;
    let locked_html = send(&fx.app, get("/", Some(HTML))).await;
    let locked_json = send(&fx.app, get("/api/v1/models", Some(JSON))).await;
    let asset = send(&fx.app, get("/static/style.css", None)).await;
    let missing = send(&fx.app, get("/nope", Some(JSON))).await;
    let healthz = send(&fx.app, get("/healthz", None)).await;
    for response in [&locked_html, &locked_json, &asset, &missing, &healthz] {
        assert_security_headers(response);
    }
    complete_setup(&fx, "ada", PASSWORD).await;
    let home = send(&fx.app, get("/", Some(HTML))).await;
    assert_security_headers(&home);
}

#[tokio::test]
async fn password_is_stored_as_argon2id_and_never_in_the_database_files() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let account = fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap();
    assert!(account.password_hash.starts_with("$argon2id$"));
    let parsed = PasswordHash::new(&account.password_hash).unwrap();
    assert!(Argon2::default()
        .verify_password(PASSWORD.as_bytes(), &parsed)
        .is_ok());
    for file in database_files(&fx.data_dir()) {
        let bytes = fs::read(&file).unwrap();
        assert!(
            !contains(&bytes, PASSWORD.as_bytes()),
            "plaintext in {}",
            file.display()
        );
    }
}

/// Every file whose name starts with `kipu.db`, which covers the WAL and shared-memory files.
pub(crate) fn database_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("kipu.db"))
        })
        .collect()
}

pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test]
async fn bootstrap_marks_setup_complete_and_refuses_a_second_run() {
    let fx = fixture().await;
    let password_file = fx.dir.path().join("pw");
    fs::write(&password_file, format!("{PASSWORD}\n")).unwrap();
    let meta = fx.state.meta.as_ref();
    bootstrap_admin(meta, &fx.state.config, "ada", &password_file)
        .await
        .unwrap();
    assert!(fx.state.meta.is_setup_complete().await.unwrap());
    assert!(!fx.token_file_exists());
    let again = bootstrap_admin(meta, &fx.state.config, "ada", &password_file).await;
    assert!(matches!(again, Err(SetupError::AlreadyComplete)));
}

#[tokio::test]
async fn startup_bootstrap_from_config_skips_the_wizard() {
    let dir = TempDir::new().unwrap();
    let password_file = dir.path().join("pw");
    fs::write(&password_file, PASSWORD).unwrap();
    let mut config = Config::defaults(dir.path().join("data"));
    config.bootstrap = Some(crate::config::BootstrapConfig {
        handle: "ada".to_owned(),
        password_file,
    });
    let state = AppState::open(config).await.unwrap();
    assert!(state.setup.is_complete());
    assert!(!token_path(&dir.path().join("data")).exists());
    let app = router(state);
    assert_eq!(
        send(&app, get("/", Some(HTML))).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn startup_bootstrap_is_skipped_silently_once_setup_is_complete() {
    let dir = TempDir::new().unwrap();
    let password_file = dir.path().join("pw");
    fs::write(&password_file, PASSWORD).unwrap();
    let mut config = Config::defaults(dir.path().join("data"));
    config.bootstrap = Some(crate::config::BootstrapConfig {
        handle: "ada".to_owned(),
        password_file: password_file.clone(),
    });
    AppState::open(config.clone()).await.unwrap();
    fs::remove_file(&password_file).unwrap();
    assert!(AppState::open(config).await.is_ok());
}

#[tokio::test]
async fn restart_reuses_the_pending_token_file() {
    let dir = TempDir::new().unwrap();
    let config = Config::defaults(dir.path().join("data"));
    AppState::open(config.clone()).await.unwrap();
    let first = fs::read_to_string(token_path(&dir.path().join("data"))).unwrap();
    AppState::open(config).await.unwrap();
    let second = fs::read_to_string(token_path(&dir.path().join("data"))).unwrap();
    assert_eq!(first, second);
}

#[tokio::test]
async fn completed_setup_settings_are_stored() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let meta = fx.state.meta.as_ref();
    assert_eq!(
        meta.get_setting("anonymous_browsing")
            .await
            .unwrap()
            .as_deref(),
        Some("on")
    );
    assert_eq!(
        meta.get_setting("org_creation").await.unwrap().as_deref(),
        Some("admins")
    );
    assert_eq!(
        meta.get_setting("default_visibility")
            .await
            .unwrap()
            .as_deref(),
        Some("private")
    );
    assert_eq!(
        meta.list_audit(5).await.unwrap()[0].action,
        setup::SETUP_COMPLETED_ACTION
    );
}

#[tokio::test]
async fn design_gallery_is_served_after_setup() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = send(&fx.app, get("/_design", Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn health_check_answers_over_a_real_tcp_socket() {
    let fx = fixture().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(crate::serve_on(listener, fx.state.clone(), async {
        let _ = stopped.await;
    }));

    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.unwrap();
    assert!(raw.starts_with("HTTP/1.1 200 OK"), "{raw}");
    assert!(raw.contains("\"status\":\"ok\""), "{raw}");

    let _ = stop.send(());
    server.await.unwrap().unwrap();
}
