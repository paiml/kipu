// SPDX-License-Identifier: Apache-2.0
//! Tests for the Maintenance pages: who may open and post, the CSRF check, what each start leads
//! to, the busy and refused answers, unknown runs, and that only the confirm button removes.

use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::timestamp;
use kipu_core::Digest;
use kipu_meta::{JobKind, JobState};

use crate::auth_tests::{add_grace, get_with};
use crate::browser_tests::{browser, page, post_form, post_with_csrf, FORM};
use crate::config::DEFAULT_STORAGE;
use crate::jobs_tests::{orphan, run_count};
use crate::lifecycle_tests::users_with;
use crate::tests::{
    complete_setup, encode, fixture, send, text_of, two_backends, Fixture, HTML, PASSWORD,
};

const PAGE: &str = "/admin/jobs";
/// Longest a run may take before a test gives up on it.
const WAIT: Duration = Duration::from_secs(120);

/// The number of the run that a start redirected to, from its `/admin/jobs/{id}` location.
fn run_id_of(location: &str) -> u64 {
    location
        .rsplit('/')
        .next()
        .and_then(|id| id.parse().ok())
        .expect("the redirect names a run")
}

/// Wait until run `id` has ended in the store.
async fn wait_until_ended(fx: &Fixture, id: u64) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        let job = fx
            .state
            .meta
            .get_job(id)
            .await
            .unwrap()
            .expect("the run exists");
        if job.state != JobState::Running {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("run {id} did not end");
}

/// Record a garbage collection as running, through the store, and leave it running.
async fn running_run(fx: &Fixture) -> u64 {
    let now = timestamp::now_rfc3339();
    fx.state
        .meta
        .start_job(JobKind::Gc, "{}", "system", &now)
        .await
        .unwrap()
        .expect("no run is running yet")
}

/// Whether the default backend still holds `digest`.
async fn stored(fx: &Fixture, digest: &Digest) -> bool {
    let backend = fx
        .state
        .blobs
        .get(DEFAULT_STORAGE)
        .expect("default backend");
    backend.head(digest).await.unwrap().is_some()
}

#[tokio::test]
async fn anonymous_visitors_are_sent_to_sign_in_and_start_nothing() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let response = send(&fx.app, get_with(PAGE, None, Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let request = Request::builder()
        .method("POST")
        .uri(PAGE)
        .header(header::CONTENT_TYPE, FORM)
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&[("kind", "gc"), ("csrf", "x")])))
        .unwrap();
    let response = send(&fx.app, request).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(run_count(&fx).await, 0);
}

#[tokio::test]
async fn a_member_is_refused_on_the_tab_the_run_and_the_start() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    let member = browser(&fx, "grace").await;
    let (status, _) = page(&fx, &member, PAGE).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = post_form(&fx, &member, PAGE, &[("kind", "gc")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = page(&fx, &member, &format!("{PAGE}/1")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(run_count(&fx).await, 0);
}

#[tokio::test]
async fn a_post_with_a_wrong_csrf_value_starts_nothing() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = browser(&fx, "ada").await;
    let (status, _, _) =
        post_with_csrf(&fx, &ada, PAGE, &[("kind", "gc")], Some("not-the-token")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(run_count(&fx).await, 0);
}

#[tokio::test]
async fn the_tab_shows_the_panels_and_is_not_cached() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = browser(&fx, "ada").await;
    let response = send(&fx.app, get_with(PAGE, Some(&ada.header()), Some(HTML))).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = text_of(response).await;
    for text in [
        "Look for unused files",
        "Remove unused files",
        "Integrity check",
        "Check integrity",
    ] {
        assert!(body.contains(text), "missing {text}");
    }
    assert!(!body.contains("All storage"));
}

#[tokio::test]
async fn the_storage_choice_appears_only_with_more_than_one_backend() {
    let (fx, _archive) = two_backends().await;
    let ada = browser(&fx, "ada").await;
    let (status, body) = page(&fx, &ada, PAGE).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("All storage"));
}

#[tokio::test]
async fn a_look_leads_to_its_run_and_removes_nothing() {
    let u = users_with(|config| config.gc.grace_days = 0).await;
    let digest = orphan(&u).await;
    let ada = browser(&u.fx, "ada").await;
    let (status, location, _) = post_form(&u.fx, &ada, PAGE, &[("kind", "gc")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let id = run_id_of(&location);
    assert_eq!(location, format!("{PAGE}/{id}"));
    wait_until_ended(&u.fx, id).await;
    let (status, body) = page(&u.fx, &ada, &location).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(&format!("Run {id}")));
    assert!(stored(&u.fx, &digest).await);
}

#[tokio::test]
async fn only_the_confirm_button_removes_what_is_due() {
    let u = users_with(|config| config.gc.grace_days = 0).await;
    let digest = orphan(&u).await;
    let ada = browser(&u.fx, "ada").await;
    let (_, look, _) = post_form(&u.fx, &ada, PAGE, &[("kind", "gc")]).await;
    wait_until_ended(&u.fx, run_id_of(&look)).await;
    assert!(stored(&u.fx, &digest).await);
    let (status, remove, _) =
        post_form(&u.fx, &ada, PAGE, &[("kind", "gc"), ("confirm", "1")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    wait_until_ended(&u.fx, run_id_of(&remove)).await;
    assert!(!stored(&u.fx, &digest).await);
}

#[tokio::test]
async fn an_integrity_check_leads_to_its_run_and_the_list_links_it() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = browser(&fx, "ada").await;
    let (status, location, _) =
        post_form(&fx, &ada, PAGE, &[("kind", "fsck"), ("quick", "on")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let id = run_id_of(&location);
    wait_until_ended(&fx, id).await;
    let (status, body) = page(&fx, &ada, &location).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(&format!("Run {id}")));
    let (_, list) = page(&fx, &ada, PAGE).await;
    assert!(list.contains(&format!("href=\"{PAGE}/{id}\"")));
}

#[tokio::test]
async fn a_busy_server_answers_409_with_the_banner_and_starts_nothing() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = browser(&fx, "ada").await;
    running_run(&fx).await;
    let (status, _, body) = post_form(&fx, &ada, PAGE, &[("kind", "gc")]).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("Another maintenance job is still running."));
    assert_eq!(run_count(&fx).await, 1);
}

#[tokio::test]
async fn an_unknown_backend_or_kind_answers_422_with_the_form() {
    let (fx, _archive) = two_backends().await;
    let ada = browser(&fx, "ada").await;
    let (status, _, body) =
        post_form(&fx, &ada, PAGE, &[("kind", "fsck"), ("storage", "nowhere")]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("storage names a backend that this server does not have."));
    let (status, _, body) = post_form(&fx, &ada, PAGE, &[("kind", "purge")]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("kind must be gc or fsck."));
    assert_eq!(run_count(&fx).await, 0);
}

#[tokio::test]
async fn an_unknown_run_is_the_not_found_page() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = browser(&fx, "ada").await;
    for path in [format!("{PAGE}/999"), format!("{PAGE}/abc")] {
        let (status, body) = page(&fx, &ada, &path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(body.contains("No such maintenance run."));
    }
}
