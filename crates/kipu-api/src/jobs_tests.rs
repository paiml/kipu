// SPDX-License-Identifier: Apache-2.0
//! Tests for the job routes: who may start and read runs, the request checks, the busy answer,
//! runs that end with their reports, the audit events, the daily run and the interruption of
//! runs that a restart leaves behind.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use kipu_core::timestamp;
use kipu_core::Digest;
use kipu_meta::{AuditEvent, Job, JobKind, JobState};
use serde_json::{json, Value};

use crate::auth_tests::make_token;
use crate::config::{Config, DEFAULT_STORAGE};
use crate::lifecycle_tests::{audit_count, push, req, users, users_with, Users};
use crate::maintenance;
use crate::session::plus_seconds;
use crate::state::AppState;
use crate::tests::Fixture;
use crate::transfer_tests::{create, upload, FAR_FUTURE};

const RUNS: &str = "/api/v1/admin/jobs";
/// Longest a run may take before a test gives up on it.
const WAIT: Duration = Duration::from_secs(120);
const DAY: i64 = 24 * 60 * 60;
const ORPHAN: &[u8] = b"uploaded and never committed";
const DAMAGED: &[u8] = b"bytes that go missing";

/// Start a run through the route with `token` and return the answer.
async fn start(u: &Users, token: Option<&str>, body: &Value) -> (StatusCode, Value) {
    req(&u.fx, "POST", RUNS, token, Some(body)).await
}

/// Start a run as the administrator and return its number, which must be a 202.
async fn start_ok(u: &Users, body: &Value) -> u64 {
    let (status, value) = start(u, Some(&u.ada), body).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{value}");
    value["id"].as_u64().expect("a run has a number")
}

/// Poll the route until run `id` has ended, and return its answer.
async fn wait_for_end(u: &Users, id: u64) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let path = format!("{RUNS}/{id}");
        let (status, value) = req(&u.fx, "GET", &path, Some(&u.ada), None).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        if value["state"] != "running" {
            return value;
        }
        assert!(Instant::now() < deadline, "run {id} did not end: {value}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Poll the store until run `id` has ended.
async fn settle(fx: &Fixture, id: u64) -> Job {
    let deadline = Instant::now() + WAIT;
    loop {
        let job = fx
            .state
            .meta
            .get_job(id)
            .await
            .unwrap()
            .expect("the run exists");
        if job.state != JobState::Running {
            return job;
        }
        assert!(Instant::now() < deadline, "run {id} did not end");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Record a run that started at `at` and has ended, through the store.
async fn record_finished(fx: &Fixture, kind: JobKind, at: &str) -> u64 {
    let id = fx
        .state
        .meta
        .start_job(kind, "{}", "system", at)
        .await
        .unwrap()
        .expect("no run is running");
    assert!(fx
        .state
        .meta
        .finish_job(id, JobState::Succeeded, "{}", at)
        .await
        .unwrap());
    id
}

/// The most recent garbage collection, through the store.
async fn latest_gc(state: &AppState) -> Job {
    state
        .meta
        .latest_job(JobKind::Gc)
        .await
        .unwrap()
        .expect("a garbage collection was recorded")
}

/// Audit events with `action`, oldest first.
async fn events(fx: &Fixture, action: &str) -> Vec<AuditEvent> {
    let mut all = fx.state.meta.list_audit(500).await.unwrap();
    all.reverse();
    all.into_iter().filter(|e| e.action == action).collect()
}

/// Upload an orphan into a fresh model `m`: the bytes are stored and no revision lists them.
pub(crate) async fn orphan(u: &Users) -> Digest {
    assert_eq!(
        create(&u.fx, &u.ada, "m", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(
        upload(&u.fx, &u.ada, "m", ORPHAN).await,
        StatusCode::CREATED
    );
    Digest::blake3_of(ORPHAN)
}

/// How many runs are recorded.
pub(crate) async fn run_count(fx: &Fixture) -> usize {
    fx.state.meta.list_jobs(10).await.unwrap().len()
}

async fn default_backend_has(fx: &Fixture, digest: &Digest) -> bool {
    let backend = fx
        .state
        .blobs
        .get(DEFAULT_STORAGE)
        .expect("default backend");
    backend.head(digest).await.unwrap().is_some()
}

#[tokio::test]
async fn anonymous_callers_are_refused_and_start_nothing() {
    let u = users().await;
    let (status, value) = start(&u, None, &json!({"kind": "gc"})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    let (status, _) = req(&u.fx, "GET", RUNS, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = req(&u.fx, "GET", &format!("{RUNS}/1"), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(run_count(&u.fx).await, 0);
}

#[tokio::test]
async fn an_ordinary_member_gets_the_answer_of_a_missing_route() {
    let u = users().await;
    let (status, value) = start(&u, Some(&u.grace), &json!({"kind": "gc"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let (status, _) = req(&u.fx, "GET", RUNS, Some(&u.grace), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = req(&u.fx, "GET", &format!("{RUNS}/1"), Some(&u.grace), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(run_count(&u.fx).await, 0);
}

#[tokio::test]
async fn a_token_without_the_jobs_scope_is_forbidden() {
    let u = users().await;
    let scoped_away = make_token(&u.fx, &u.ada_id.to_string(), &["models:read"], FAR_FUTURE).await;
    let (status, value) = start(&u, Some(&scoped_away), &json!({"kind": "gc"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    let (status, _) = req(&u.fx, "GET", RUNS, Some(&scoped_away), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(run_count(&u.fx).await, 0);
}

#[tokio::test]
async fn invalid_requests_are_refused_with_the_reason_and_start_nothing() {
    let u = users().await;
    let cases = [
        (json!({"kind": "purge"}), "kind must be gc or fsck."),
        (json!({}), ""),
        (
            json!({"kind": "gc", "quick": true}),
            "storage and quick are options of fsck.",
        ),
        (
            json!({"kind": "gc", "storage": "default"}),
            "storage and quick are options of fsck.",
        ),
        (
            json!({"kind": "fsck", "confirm": true}),
            "confirm is an option of gc.",
        ),
        (
            json!({"kind": "fsck", "storage": "nowhere"}),
            "storage names a backend that this server does not have.",
        ),
        (json!({"kind": "gc", "force": true}), ""),
    ];
    for (body, detail) in cases {
        let (status, value) = start(&u, Some(&u.ada), &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {value}");
        assert!(value["type"]
            .as_str()
            .unwrap()
            .ends_with("/invalid-request"));
        if !detail.is_empty() {
            assert_eq!(value["detail"], detail, "{body}");
        }
    }
    assert_eq!(run_count(&u.fx).await, 0);
}

#[tokio::test]
async fn a_second_run_is_refused_with_409_while_one_runs() {
    let u = users().await;
    let now = timestamp::now_rfc3339();
    let running =
        u.fx.state
            .meta
            .start_job(JobKind::Gc, "{}", "ada", &now)
            .await
            .unwrap()
            .expect("the first run starts");
    let (status, value) = start(&u, Some(&u.ada), &json!({"kind": "fsck"})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert!(value["type"].as_str().unwrap().ends_with("/job-running"));
    let (_, list) = req(&u.fx, "GET", RUNS, Some(&u.ada), None).await;
    let runs = list["jobs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["id"], running);
    let (status, value) = req(
        &u.fx,
        "GET",
        &format!("{RUNS}/{running}"),
        Some(&u.ada),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (value["state"].as_str(), value["report"].is_null()),
        (Some("running"), true)
    );
}

#[tokio::test]
async fn an_unknown_run_is_not_found_and_a_bad_number_too() {
    let u = users().await;
    for path in [format!("{RUNS}/99"), format!("{RUNS}/nope")] {
        let (status, value) = req(&u.fx, "GET", &path, Some(&u.ada), None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}: {value}");
    }
}

#[tokio::test]
async fn a_gc_and_an_fsck_reach_their_end_and_their_reports_come_back() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"kept")]).await;
    let gc_id = start_ok(&u, &json!({"kind": "gc"})).await;
    let gc = wait_for_end(&u, gc_id).await;
    assert_eq!(gc["state"], "succeeded", "{gc}");
    assert!(gc["report"]["gc"].is_object(), "{gc}");
    assert_eq!(gc["request"]["kind"], "gc");
    let fsck_id = start_ok(&u, &json!({"kind": "fsck", "quick": true})).await;
    let fsck = wait_for_end(&u, fsck_id).await;
    assert_eq!(fsck["state"], "succeeded", "{fsck}");
    assert_eq!(fsck["report"]["fsck"]["quick"], true);
    let (_, list) = req(&u.fx, "GET", RUNS, Some(&u.ada), None).await;
    let ids: Vec<u64> = list["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|job| job["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids, [fsck_id, gc_id]);
}

#[tokio::test]
async fn a_run_that_only_looks_leaves_no_audit_event() {
    let u = users_with(|c| c.gc.grace_days = 0).await;
    let digest = orphan(&u).await;
    let id = start_ok(&u, &json!({"kind": "gc"})).await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["report"]["gc"]["confirmed"], false, "{run}");
    assert!(
        default_backend_has(&u.fx, &digest).await,
        "a look removes nothing"
    );
    assert_eq!(audit_count(&u.fx, "gc.run").await, 0);
}

#[tokio::test]
async fn a_confirmed_run_that_removed_something_is_audited_once_under_the_administrator() {
    let u = users_with(|c| c.gc.grace_days = 0).await;
    let digest = orphan(&u).await;
    let id = start_ok(&u, &json!({"kind": "gc", "confirm": true})).await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert!(
        !default_backend_has(&u.fx, &digest).await,
        "the orphan is removed"
    );
    let recorded = events(&u.fx, "gc.run").await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].actor, u.ada_id.to_string());
    assert_eq!(recorded[0].target, format!("job {id}"));
}

#[tokio::test]
async fn a_check_that_found_damage_is_audited_once_and_a_clean_one_is_not() {
    let u = users().await;
    push(&u, "m", "private", &[("f", DAMAGED)]).await;
    let clean_id = start_ok(&u, &json!({"kind": "fsck"})).await;
    let clean = wait_for_end(&u, clean_id).await;
    assert_eq!(
        clean["report"]["fsck"]["storages"][0]["missing"], 0,
        "{clean}"
    );
    assert_eq!(audit_count(&u.fx, "fsck.run").await, 0);

    let backend =
        u.fx.state
            .blobs
            .get(DEFAULT_STORAGE)
            .expect("default backend");
    backend.delete(&Digest::blake3_of(DAMAGED)).await.unwrap();
    let id = start_ok(&u, &json!({"kind": "fsck"})).await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    let storage = &run["report"]["fsck"]["storages"][0];
    assert_eq!(storage["missing"], 1, "{run}");
    assert_eq!(storage["problems"][0]["kind"], "missing");
    assert_eq!(storage["problems"][0]["models"][0], "ada/m");
    let recorded = events(&u.fx, "fsck.run").await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].actor, u.ada_id.to_string());
}

#[tokio::test]
async fn start_when_due_starts_one_run_when_none_exists() {
    let u = users().await;
    assert!(maintenance::start_when_due(&u.fx.state).await.unwrap());
    assert!(!maintenance::start_when_due(&u.fx.state).await.unwrap());
    let runs = u.fx.state.meta.list_jobs(10).await.unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].started_by, "system");
    settle(&u.fx, runs[0].id).await;
    assert!(!maintenance::start_when_due(&u.fx.state).await.unwrap());
    assert_eq!(u.fx.state.meta.list_jobs(10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn start_when_due_waits_while_the_last_run_is_recent() {
    let u = users().await;
    let now = timestamp::now_rfc3339();
    let one_hour_ago = plus_seconds(&now, -3600).unwrap();
    record_finished(&u.fx, JobKind::Gc, &one_hour_ago).await;
    assert!(!maintenance::start_when_due(&u.fx.state).await.unwrap());
    assert_eq!(u.fx.state.meta.list_jobs(10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn start_when_due_starts_once_the_last_run_is_a_day_old() {
    let u = users().await;
    let now = timestamp::now_rfc3339();
    let old = plus_seconds(&now, -(DAY + 60)).unwrap();
    record_finished(&u.fx, JobKind::Gc, &old).await;
    assert!(maintenance::start_when_due(&u.fx.state).await.unwrap());
    let latest = latest_gc(&u.fx.state).await;
    assert_ne!(latest.started_at, old);
    settle(&u.fx, latest.id).await;
}

#[tokio::test]
async fn the_daily_run_follows_gc_automatic() {
    let manual = users().await;
    assert!(maintenance::start_when_due(&manual.fx.state).await.unwrap());
    let run = latest_gc(&manual.fx.state).await;
    assert!(!maintenance::info_of(&run).request.confirm);
    settle(&manual.fx, run.id).await;

    let automatic = users_with(|c| c.gc.automatic = true).await;
    assert!(maintenance::start_when_due(&automatic.fx.state)
        .await
        .unwrap());
    let run = latest_gc(&automatic.fx.state).await;
    assert!(maintenance::info_of(&run).request.confirm);
    settle(&automatic.fx, run.id).await;
}

#[tokio::test]
async fn jobs_left_running_are_interrupted_when_the_server_opens_again() {
    let u = users().await;
    let now = timestamp::now_rfc3339();
    let id =
        u.fx.state
            .meta
            .start_job(JobKind::Gc, "{}", "ada", &now)
            .await
            .unwrap()
            .expect("the run starts");
    let reopened = AppState::open(Config::defaults(u.fx.data_dir()))
        .await
        .unwrap();
    let job = reopened
        .meta
        .get_job(id)
        .await
        .unwrap()
        .expect("the run is kept");
    assert_eq!(job.state, JobState::Interrupted);
    assert_eq!(maintenance::info_of(&job).state, "interrupted");
}
