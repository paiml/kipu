// SPDX-License-Identifier: Apache-2.0
//! Tests for starting maintenance jobs, reading one run and listing the runs, against the mock.

use kipu_core::wire_jobs::JobRequest;

use crate::mock_fixtures::{assert_problem, Fixture};

/// A fixture whose account is an instance administrator.
async fn admin() -> Fixture {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.admin = true);
    fx
}

fn gc(confirm: bool) -> JobRequest {
    JobRequest {
        kind: "gc".to_owned(),
        confirm,
        ..JobRequest::default()
    }
}

fn fsck(storage: Option<&str>, quick: bool) -> JobRequest {
    JobRequest {
        kind: "fsck".to_owned(),
        storage: storage.map(str::to_owned),
        quick,
        ..JobRequest::default()
    }
}

#[tokio::test]
async fn starting_a_job_answers_the_new_run_still_running() {
    let fx = admin().await;
    let started = fx
        .client()
        .start_job(&fsck(Some("main"), true))
        .await
        .expect("start");
    assert_eq!(started.id, 1);
    assert_eq!(started.state, "running");
    assert_eq!(started.request, fsck(Some("main"), true));
    assert_eq!(started.started_by, "alice");
    assert!(started.finished_at.is_none());
    assert!(started.report.is_none());
}

#[tokio::test]
async fn a_run_can_be_read_back_by_its_number() {
    let fx = admin().await;
    let started = fx.client().start_job(&gc(true)).await.expect("start");
    let read = fx.client().job(started.id).await.expect("job");
    assert_eq!(read, started);
    assert_eq!(read.request, gc(true));
}

#[tokio::test]
async fn an_unknown_run_is_not_found() {
    let fx = admin().await;
    let err = fx.client().job(42).await.expect_err("no such job");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn the_list_holds_the_runs_that_were_started() {
    let fx = admin().await;
    let empty = fx.client().list_jobs().await.expect("list");
    assert_eq!(empty.jobs.len(), 0);
    let started = fx.client().start_job(&gc(false)).await.expect("start");
    let listed = fx.client().list_jobs().await.expect("list");
    assert_eq!(listed.jobs, vec![started]);
}

#[tokio::test]
async fn a_second_start_while_a_run_is_running_is_busy() {
    let fx = admin().await;
    fx.client().start_job(&gc(false)).await.expect("start");
    let err = fx
        .client()
        .start_job(&fsck(None, false))
        .await
        .expect_err("busy");
    assert_problem(err, 409, "busy");
}

#[tokio::test]
async fn an_unknown_job_kind_is_refused() {
    let fx = admin().await;
    let request = JobRequest {
        kind: "compact".to_owned(),
        ..JobRequest::default()
    };
    let err = fx.client().start_job(&request).await.expect_err("kind");
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn only_instance_administrators_may_run_or_read_jobs() {
    let fx = Fixture::new().await;
    let err = fx
        .client()
        .start_job(&gc(false))
        .await
        .expect_err("not an admin");
    assert_problem(err, 403, "forbidden");
    let err = fx.client().list_jobs().await.expect_err("not an admin");
    assert_problem(err, 403, "forbidden");
    let err = fx.client().job(1).await.expect_err("not an admin");
    assert_problem(err, 403, "forbidden");
}
