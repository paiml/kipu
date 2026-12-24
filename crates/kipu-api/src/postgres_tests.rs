// SPDX-License-Identifier: Apache-2.0
//! The server's own router on PostgreSQL, against a real server. `scripts/postgres-conformance.sh`
//! starts one and creates a database `kipu_api_<scenario>` for each scenario below. Every test
//! builds its own server on its database, so the tests can run side by side.

use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use kipu_client::PushOptions;
use kipu_core::OrgRole;
use serde_json::{json, Value};
use tempfile::TempDir;

use crate::access_tests::{
    account, audit_of, delete_access, join, put_access, see, set_visibility, FULL,
};
use crate::auth_tests::{account_id, make_token, session_value_of, sign_in};
use crate::browser_tests::{browser, page};
use crate::config::{Config, StorageKind};
use crate::database_settings::{DatabaseConfig, PostgresSettings};
use crate::e2e_tests::{client_for, pull_demo};
use crate::error::ServeError;
use crate::routes::router;
use crate::state::AppState;
use crate::tests::{complete_setup, send, Fixture, PASSWORD};
use crate::transfer_tests::{api, call, commit, commit_body, create, manifest, upload, FAR_FUTURE};

/// Commits sent at once to one branch in the race test.
const WRITERS: usize = 20;
/// How long a job may run before the test gives up on it.
const WAIT: Duration = Duration::from_secs(60);

/// The configuration of the server on the database of `scenario`, with the data directory at
/// `data_dir`. The address comes from `KIPU_TEST_POSTGRES_URL`, which names the server only.
fn config_for(scenario: &str, data_dir: &Path) -> Config {
    let base = std::env::var("KIPU_TEST_POSTGRES_URL").expect("KIPU_TEST_POSTGRES_URL is set");
    let mut config = Config::defaults(data_dir.to_path_buf());
    config.database = DatabaseConfig::Postgres(PostgresSettings {
        url: format!("{base}/kipu_api_{scenario}"),
        password: None,
    });
    config
}

/// A server on the PostgreSQL database of `scenario`, with a fresh data directory. `adjust`
/// changes the configuration before the server opens.
async fn pg_fixture(scenario: &str, adjust: impl FnOnce(&mut Config)) -> Fixture {
    let dir = TempDir::new().unwrap();
    let mut config = config_for(scenario, &dir.path().join("data"));
    adjust(&mut config);
    let state = AppState::open(config)
        .await
        .expect("open the server on PostgreSQL");
    let app = router(state.clone());
    Fixture { dir, state, app }
}

/// A PostgreSQL server with `ada` set up, and a token of hers with every test scope.
async fn ada_on(scenario: &str, adjust: impl FnOnce(&mut Config)) -> (Fixture, String) {
    let fx = pg_fixture(scenario, adjust).await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &FULL, FAR_FUTURE).await;
    (fx, token)
}

/// Create `ada/name` as a private model and commit one file `f` holding `data` on main.
async fn push_one(fx: &Fixture, token: &str, name: &str, data: &[u8]) {
    let author = account_id(fx, "ada").await;
    assert_eq!(
        create(fx, token, name, "private").await,
        StatusCode::CREATED
    );
    assert_eq!(upload(fx, token, name, data).await, StatusCode::CREATED);
    let m = manifest(author, &[("f", data)], Vec::new());
    let (status, value) = commit(fx, token, name, &commit_body(&m, None)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

/// Start a job with `body` and wait until it has ended. Returns the ended run.
async fn run_job(fx: &Fixture, token: &str, body: &Value) -> Value {
    let (status, started) = call(
        fx,
        api("POST", "/api/v1/admin/jobs", Some(token), Some(body)),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{started}");
    let id = started["id"].as_u64().expect("a run has a number");
    let deadline = Instant::now() + WAIT;
    loop {
        let path = format!("/api/v1/admin/jobs/{id}");
        let (status, run) = call(fx, api("GET", &path, Some(token), None)).await;
        assert_eq!(status, StatusCode::OK, "{run}");
        if run["state"] != "running" {
            return run;
        }
        assert!(Instant::now() < deadline, "run {id} did not end: {run}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Deterministic bytes of length `len`.
fn filler(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn setup_and_sign_in_work_on_postgres() {
    let fx = pg_fixture("setup", |_| {}).await;
    let done = complete_setup(&fx, "ada", PASSWORD).await;
    assert!(
        done.status().is_redirection(),
        "setup answered {}",
        done.status()
    );
    let signed = sign_in(&fx, "ada", PASSWORD, None).await;
    assert!(
        session_value_of(&signed).is_some(),
        "the right password signs in"
    );
    let refused = sign_in(&fx, "ada", "not the password", None).await;
    assert!(
        session_value_of(&refused).is_none(),
        "a wrong password does not"
    );
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &FULL, FAR_FUTURE).await;
    let (status, who) = call(&fx, api("GET", "/api/v1/whoami", Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK, "{who}");
    assert_eq!(who["handle"], "ada");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn push_then_pull_returns_the_same_bytes_on_postgres() {
    let (fx, token) = ada_on("push_pull", |_| {}).await;
    let (client, _cache) = client_for(&fx, &token).await;
    client
        .create_model("ada", "demo", Some("public"))
        .await
        .unwrap();
    let project = TempDir::new().unwrap();
    fs::write(project.path().join("README.md"), "# demo\n").unwrap();
    fs::write(project.path().join("weights.bin"), filler(3 * 1024 * 1024)).unwrap();
    let options = PushOptions {
        message: "first".to_owned(),
        ..PushOptions::default()
    };
    let pushed = client
        .push("ada", "demo", project.path(), &options)
        .await
        .unwrap();
    assert_eq!(pushed.files, 2);
    let (pulled, checkout) = pull_demo(&client).await;
    assert_eq!(pulled.revision, pushed.revision);
    for name in ["README.md", "weights.bin"] {
        let want = fs::read(project.path().join(name)).unwrap();
        assert_eq!(
            fs::read(checkout.path().join(name)).unwrap(),
            want,
            "{name}"
        );
    }
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn organizations_and_teams_work_on_postgres() {
    let (fx, token) = ada_on("orgs", |_| {}).await;
    let (status, body) = call(
        &fx,
        api(
            "POST",
            "/api/v1/orgs",
            Some(&token),
            Some(&json!({"handle": "acme"})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = call(
        &fx,
        api(
            "POST",
            "/api/v1/orgs/acme/teams",
            Some(&token),
            Some(&json!({"name": "core"})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let ada_id = account_id(&fx, "ada").await;
    let (grace_id, _) = account(&fx, "grace").await;
    join(&fx, "acme", grace_id, OrgRole::Member, ada_id).await;
    let path = "/api/v1/orgs/acme/teams/core/members/grace";
    let (status, body) = call(&fx, api("PUT", path, Some(&token), None)).await;
    assert!(status.is_success(), "{status} {body}");
    let members = "/api/v1/orgs/acme/teams/core/members";
    let (status, body) = call(&fx, api("GET", members, Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.to_string().contains("grace"), "{body}");
    let stranger = "/api/v1/orgs/acme/teams/core/members/nobody";
    let (status, _) = call(&fx, api("PUT", stranger, Some(&token), None)).await;
    assert!(!status.is_success(), "a stranger is not added to a team");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn access_and_visibility_work_on_postgres() {
    let (fx, token) = ada_on("access", |_| {}).await;
    push_one(&fx, &token, "m", b"private bytes").await;
    let model = ("ada", "m");
    let (_, grace) = account(&fx, "grace").await;
    assert_eq!(see(&fx, None, model).await, StatusCode::NOT_FOUND);
    assert_eq!(see(&fx, Some(&grace), model).await, StatusCode::NOT_FOUND);
    assert!(set_visibility(&fx, &token, model, "public")
        .await
        .is_success());
    assert_eq!(see(&fx, None, model).await, StatusCode::OK);
    assert!(set_visibility(&fx, &token, model, "private")
        .await
        .is_success());
    assert_eq!(see(&fx, None, model).await, StatusCode::NOT_FOUND);
    let (status, body) = put_access(&fx, &token, model, ("account", "grace"), "read").await;
    assert!(status.is_success(), "{body}");
    assert_eq!(see(&fx, Some(&grace), model).await, StatusCode::OK);
    let (status, body) = delete_access(&fx, &token, model, ("account", "grace")).await;
    assert!(status.is_success(), "{body}");
    assert_eq!(see(&fx, Some(&grace), model).await, StatusCode::NOT_FOUND);
    let events = audit_of(&fx, "model.visibility").await;
    assert_ne!(events.len(), 0, "the visibility change is audited");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn gc_runs_as_a_confirmed_job_on_postgres() {
    let (fx, token) = ada_on("gc", |_| {}).await;
    push_one(&fx, &token, "keep", b"reachable bytes").await;
    let dry = run_job(&fx, &token, &json!({"kind": "gc", "confirm": false})).await;
    assert_eq!(dry["state"], "succeeded", "{dry}");
    let real = run_job(&fx, &token, &json!({"kind": "gc", "confirm": true})).await;
    assert_eq!(real["state"], "succeeded", "{real}");
    let path = "/api/v1/models/ada/keep/tree/main";
    let (status, tree) = call(&fx, api("GET", path, Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK, "{tree}");
    assert_eq!(tree["entries"].as_array().map(Vec::len), Some(1), "{tree}");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn a_model_moves_to_another_backend_on_postgres() {
    let archive = TempDir::new().unwrap();
    let root = archive.path().to_path_buf();
    let (fx, token) = ada_on("move", move |config| {
        config
            .storage
            .insert("archive".to_owned(), StorageKind::Local { root });
    })
    .await;
    push_one(&fx, &token, "m", b"move me").await;
    let body = json!({"kind": "move", "model": "ada/m", "to": "archive"});
    let run = run_job(&fx, &token, &body).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    let repo = fx.state.meta.get_repo("ada", "m").await.unwrap();
    assert_eq!(repo.expect("the model exists").storage_backend, "archive");
    assert_eq!(audit_of(&fx, "model.move").await.len(), 1);
    let path = "/api/v1/models/ada/m/tree/main";
    let (status, tree) = call(&fx, api("GET", path, Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK, "{tree}");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn the_audit_page_lists_events_on_postgres() {
    let (fx, token) = ada_on("audit", |_| {}).await;
    push_one(&fx, &token, "m", b"audited").await;
    let ada = browser(&fx, "ada").await;
    let (status, html) = page(&fx, &ada, "/admin/audit").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("model.create"), "the page lists the creation");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn concurrent_commits_to_one_branch_have_one_winner_on_postgres() {
    let (fx, token) = ada_on("concurrent", |_| {}).await;
    assert_eq!(
        create(&fx, &token, "race", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(
        upload(&fx, &token, "race", b"raced").await,
        StatusCode::CREATED
    );
    let author = account_id(&fx, "ada").await;
    let mut writers = Vec::new();
    for i in 0..WRITERS {
        let mut m = manifest(author, &[("f", b"raced")], Vec::new());
        m.message = format!("writer {i}");
        let body = commit_body(&m, None);
        let request = api(
            "POST",
            "/api/v1/models/ada/race/commit",
            Some(&token),
            Some(&body),
        );
        let app = fx.app.clone();
        writers.push(tokio::spawn(
            async move { send(&app, request).await.status() },
        ));
    }
    let mut statuses = Vec::new();
    for writer in writers {
        statuses.push(writer.await.unwrap());
    }
    let winners = statuses
        .iter()
        .filter(|s| **s == StatusCode::CREATED)
        .count();
    assert_eq!(winners, 1, "{statuses:?}");
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::CREATED || *s == StatusCode::CONFLICT),
        "every loser is a stale head: {statuses:?}"
    );
    let path = "/api/v1/models/ada/race/commits";
    let (status, log) = call(&fx, api("GET", path, Some(&token), None)).await;
    assert_eq!(status, StatusCode::OK, "{log}");
    assert_eq!(log["commits"].as_array().map(Vec::len), Some(1), "{log}");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn a_second_server_on_the_same_database_is_refused() {
    let (fx, token) = ada_on("second", |_| {}).await;
    let dir = TempDir::new().unwrap();
    let config = config_for("second", &dir.path().join("data"));
    match AppState::open(config).await {
        Err(ServeError::DatabaseInUse) => {}
        Err(other) => panic!("the second server failed differently: {other}"),
        Ok(_) => panic!("a second server took the database"),
    }
    let (status, who) = call(&fx, api("GET", "/api/v1/whoami", Some(&token), None)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the first server still answers: {who}"
    );
}
