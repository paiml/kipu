// SPDX-License-Identifier: Apache-2.0
//! Tests for moving a model to another backend, through the job route and the settings form. The
//! files stay readable while the move runs, a push during the move is not lost, a failed copy
//! leaves the model where it was, and only a completed move is audited.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use kipu_core::{timestamp, Digest};
use kipu_meta::{BackendSwitch, BlobRecord, JobKind};
use kipu_storage::bytes_stream;
use serde_json::{json, Value};
use tempfile::TempDir;

use crate::access_tests::audit_of;
use crate::blob_locks::BlobLock;
use crate::browser_tests::{browser, page, post_form};
use crate::config::{Config, StorageKind, DEFAULT_STORAGE};
use crate::lifecycle_tests::{commit_files, fetch, push, req, users, users_with, Users};
use crate::moves::{ALREADY, COPY_FAILED};
use crate::tests::Fixture;
use crate::transfer_tests::upload;

const ARCHIVE: &str = "archive";
const RUNS: &str = "/api/v1/admin/jobs";
/// Longest a test waits for a run or a copy before it gives up.
const WAIT: Duration = Duration::from_secs(60);
const ONE: &[u8] = b"first file of the model";
const TWO: &[u8] = b"second file of the model";
const THREE: &[u8] = b"third file of the model";
const FOUR: &[u8] = b"a file pushed during the move";
const NOT_FOUND_DETAIL: &str = "No such job, or you cannot see it.";
const STORAGE_DETAIL: &str = "storage names a backend that this server does not have.";
const MOVE_ON_GC_DETAIL: &str = "model and to are options of move.";

/// A server with `ada` as administrator, `grace` as an ordinary account and a second backend
/// called `archive`. The directory of that backend is returned and must outlive the test.
async fn setup_with(adjust: impl FnOnce(&mut Config)) -> (Users, TempDir) {
    let archive = TempDir::new().unwrap();
    let root = archive.path().to_path_buf();
    let u = users_with(move |config| {
        adjust(config);
        config
            .storage
            .insert(ARCHIVE.to_owned(), StorageKind::Local { root });
    })
    .await;
    (u, archive)
}

async fn setup() -> (Users, TempDir) {
    setup_with(|_| {}).await
}

/// Create `ada/name` with the files `ONE`, `TWO` and `THREE` on the default backend.
async fn push_three(u: &Users, name: &str) -> Digest {
    push(u, name, "private", &[("f", ONE), ("g", TWO), ("h", THREE)]).await
}

fn resolve(name: &str, file: &str) -> String {
    format!("/models/ada/{name}/resolve/main/{file}")
}

/// The status and body of a GET of `file` in `ada/name`, as the administrator, with a byte range
/// when `range` is set.
async fn read(u: &Users, name: &str, file: &str, range: Option<&str>) -> (StatusCode, String) {
    let header: Vec<(&str, &str)> = range.map(|r| ("range", r)).into_iter().collect();
    let path = resolve(name, file);
    let (status, _, body) = fetch(&u.fx, &path, Some(&u.ada), &header).await;
    (status, body)
}

/// The file reads whole and its first five bytes read by range, both as `data` says.
async fn assert_reads(u: &Users, name: &str, file: &str, data: &[u8]) {
    let (status, body) = read(u, name, file, None).await;
    assert_eq!((status, body.as_bytes()), (StatusCode::OK, data));
    let (status, body) = read(u, name, file, Some("bytes=0-4")).await;
    let head = std::str::from_utf8(&data[..5]).unwrap();
    assert_eq!((status, body.as_str()), (StatusCode::PARTIAL_CONTENT, head));
}

/// The backend that holds the files of `ada/name`.
async fn backend_of(u: &Users, name: &str) -> String {
    let repo = u.fx.state.meta.get_repo("ada", name).await.unwrap();
    repo.expect("the model exists").storage_backend
}

/// Whether the backend holds the bytes of `data`.
async fn on_backend(u: &Users, backend: &str, data: &[u8]) -> bool {
    let store = u.fx.state.blobs.get(backend).unwrap();
    store
        .head(&Digest::blake3_of(data))
        .await
        .unwrap()
        .is_some()
}

/// Start a move of `ada/name` to `to` through the route and return the answer.
async fn start_move(u: &Users, name: &str, to: &str) -> (StatusCode, Value) {
    let body = json!({"kind": "move", "model": format!("ada/{name}"), "to": to});
    req(&u.fx, "POST", RUNS, Some(&u.ada), Some(&body)).await
}

/// Start a move that must be accepted, and return its run number.
async fn start_ok(u: &Users, name: &str) -> u64 {
    let (status, value) = start_move(u, name, ARCHIVE).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{value}");
    value["id"].as_u64().expect("a run has a number")
}

/// Poll the route until run `id` has ended, and return its answer.
async fn wait_for_end(u: &Users, id: u64) -> Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let (status, value) = req(&u.fx, "GET", &format!("{RUNS}/{id}"), Some(&u.ada), None).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        if value["state"] != "running" {
            return value;
        }
        assert!(Instant::now() < deadline, "run {id} did not end: {value}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The move report of a run that has ended.
fn moved(run: &Value) -> &Value {
    &run["report"]["move"]
}

/// Wait until every file in `files` is on the archive, which shows that the move has read its
/// list of files and copied the ones it could.
async fn wait_for_copies(u: &Users, files: &[&[u8]]) {
    let deadline = Instant::now() + WAIT;
    for data in files {
        while !on_backend(u, ARCHIVE, data).await {
            assert!(Instant::now() < deadline, "a file was never copied");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// Start a move of `ada/name` whose copy of `THREE` waits for a lock that the test holds. Returns
/// the run number and the lock; `ONE` and `TWO` are already on the archive when this returns.
async fn pause_move(u: &Users, name: &str) -> (u64, BlobLock) {
    let held =
        u.fx.state
            .blob_locks
            .lock(ARCHIVE, Digest::blake3_of(THREE))
            .await;
    let id = start_ok(u, name).await;
    wait_for_copies(u, &[ONE, TWO]).await;
    (id, held)
}

/// The number of runs recorded.
async fn run_count(fx: &Fixture) -> usize {
    fx.state.meta.list_jobs(10).await.unwrap().len()
}

/// Start a garbage collection that removes what is due and wait until it ends.
async fn collect_now(u: &Users) -> Value {
    let body = json!({"kind": "gc", "confirm": true});
    let (status, value) = req(&u.fx, "POST", RUNS, Some(&u.ada), Some(&body)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{value}");
    wait_for_end(u, value["id"].as_u64().unwrap()).await
}

/// The file of a backend whose name is the hex digest of `data`, found under the data directory.
fn file_of(dir: &Path, data: &[u8]) -> Option<PathBuf> {
    let name = Digest::blake3_of(data).hex();
    for entry in fs::read_dir(dir).ok()? {
        let path = entry.ok()?.path();
        if path.is_dir() {
            if let Some(found) = file_of(&path, data) {
                return Some(found);
            }
        } else if path.file_name().is_some_and(|file| file == name.as_str()) {
            return Some(path);
        }
    }
    None
}

#[tokio::test]
async fn a_move_copies_every_file_and_the_model_reads_the_same_afterwards() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    assert_reads(&u, "m", "f", ONE).await;
    let id = start_ok(&u, "m").await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(moved(&run)["copied"]["files"], 3);
    assert_eq!(moved(&run)["present"]["files"], 0);
    assert_eq!(backend_of(&u, "m").await, ARCHIVE);
    assert_reads(&u, "m", "f", ONE).await;
    assert_reads(&u, "m", "g", TWO).await;
    assert_reads(&u, "m", "h", THREE).await;
    assert!(on_backend(&u, ARCHIVE, THREE).await);
}

#[tokio::test]
async fn the_files_stay_readable_while_the_move_waits_and_the_run_refuses_a_second_one() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let (id, held) = pause_move(&u, "m").await;
    assert_eq!(backend_of(&u, "m").await, DEFAULT_STORAGE);
    assert_reads(&u, "m", "f", ONE).await;
    assert_reads(&u, "m", "g", TWO).await;
    assert_reads(&u, "m", "h", THREE).await;
    let (status, value) = start_move(&u, "m", ARCHIVE).await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    drop(held);
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_reads(&u, "m", "h", THREE).await;
}

#[tokio::test]
async fn a_push_during_the_move_is_copied_by_a_second_round() {
    let (u, _archive) = setup().await;
    let revision = push_three(&u, "m").await;
    let (id, held) = pause_move(&u, "m").await;
    commit_files(&u, "m", &[("k", FOUR)], Some(revision)).await;
    drop(held);
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(moved(&run)["copied"]["files"], 4);
    assert_eq!(backend_of(&u, "m").await, ARCHIVE);
    assert!(on_backend(&u, ARCHIVE, FOUR).await);
    assert_reads(&u, "m", "k", FOUR).await;
}

#[tokio::test]
async fn the_old_copy_stays_until_gc_and_gc_keeps_what_another_model_uses() {
    let (u, _archive) = setup_with(|config| config.gc.grace_days = 0).await;
    push_three(&u, "m").await;
    push(&u, "other", "private", &[("f", ONE)]).await;
    let id = start_ok(&u, "m").await;
    assert_eq!(wait_for_end(&u, id).await["state"], "succeeded");
    assert!(on_backend(&u, DEFAULT_STORAGE, TWO).await);
    let run = collect_now(&u).await;
    let storages = run["report"]["gc"]["storages"].as_array().unwrap();
    let default = storages
        .iter()
        .find(|s| s["storage"] == DEFAULT_STORAGE)
        .expect("the default backend is collected");
    assert_eq!(default["removed"]["files"], 2, "{run}");
    assert!(!on_backend(&u, DEFAULT_STORAGE, TWO).await);
    assert!(!on_backend(&u, DEFAULT_STORAGE, THREE).await);
    assert!(on_backend(&u, DEFAULT_STORAGE, ONE).await);
    assert_reads(&u, "m", "g", TWO).await;
}

#[tokio::test]
async fn files_the_new_backend_already_has_are_not_copied_again() {
    let (u, _archive) = setup().await;
    let body =
        json!({"namespace": "ada", "name": "a", "visibility": "private", "storage": ARCHIVE});
    let (status, value) = req(&u.fx, "POST", "/api/v1/models", Some(&u.ada), Some(&body)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    commit_files(&u, "a", &[("f", ONE)], None).await;
    push_three(&u, "m").await;
    let id = start_ok(&u, "m").await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(moved(&run)["present"]["files"], 1);
    assert_eq!(moved(&run)["copied"]["files"], 2);
}

#[tokio::test]
async fn a_missing_source_file_stops_the_move_and_the_model_stays() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let store = u.fx.state.blobs.get(DEFAULT_STORAGE).unwrap();
    store.delete(&Digest::blake3_of(TWO)).await.unwrap();
    let id = start_ok(&u, "m").await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "failed", "{run}");
    assert_eq!(moved(&run)["error"], COPY_FAILED);
    assert_eq!(backend_of(&u, "m").await, DEFAULT_STORAGE);
    assert_reads(&u, "m", "f", ONE).await;
    let audit = audit_of(&u.fx, "model.move").await;
    assert_eq!(audit.len(), 0);
}

#[tokio::test]
async fn a_corrupt_source_file_stops_the_move_and_the_model_stays() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let path = file_of(&u.fx.data_dir(), TWO).expect("the file is on the default backend");
    fs::write(path, vec![b'x'; TWO.len()]).unwrap();
    let id = start_ok(&u, "m").await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "failed", "{run}");
    assert_eq!(moved(&run)["error"], COPY_FAILED);
    assert_eq!(backend_of(&u, "m").await, DEFAULT_STORAGE);
    assert!(!on_backend(&u, ARCHIVE, TWO).await);
}

#[tokio::test]
async fn a_soft_deleted_model_moves_and_stays_deleted() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let (status, value) = req(&u.fx, "DELETE", "/api/v1/models/ada/m", Some(&u.ada), None).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let id = start_ok(&u, "m").await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(backend_of(&u, "m").await, ARCHIVE);
    let repo = u.fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    assert!(repo.deleted_at.is_some());
}

#[tokio::test]
async fn a_purged_file_is_not_copied_and_the_move_completes() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let digest = Digest::blake3_of(THREE);
    let store = u.fx.state.blobs.get(DEFAULT_STORAGE).unwrap();
    store.delete(&digest).await.unwrap();
    let now = timestamp::now_rfc3339();
    assert!(u
        .fx
        .state
        .meta
        .purge_blob(digest, "court order", &now, false)
        .await
        .unwrap());
    let (purged, _) = read(&u, "m", "h", None).await;
    assert_eq!(purged, StatusCode::GONE);
    let id = start_ok(&u, "m").await;
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(moved(&run)["copied"]["files"], 2);
    assert!(!on_backend(&u, ARCHIVE, THREE).await);
    assert_eq!(read(&u, "m", "h", None).await.0, purged);
}

/// Purge the file `h` of `ada/m`, which holds `THREE`, through the route.
async fn purge_three(u: &Users) -> StatusCode {
    let body = json!({"path": "h", "reason": "takedown", "confirm": true});
    let path = "/api/v1/models/ada/m/purge";
    req(&u.fx, "POST", path, Some(&u.ada), Some(&body)).await.0
}

#[tokio::test]
async fn a_file_purged_after_the_move_listed_it_does_not_come_back() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let (id, held) = pause_move(&u, "m").await;
    assert_eq!(purge_three(&u).await, StatusCode::OK);
    drop(held);
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(moved(&run)["copied"]["files"], 2);
    assert!(!on_backend(&u, ARCHIVE, THREE).await);
    assert_eq!(read(&u, "m", "h", None).await.0, StatusCode::GONE);
}

#[tokio::test]
async fn a_purge_also_removes_a_copy_that_finished_while_it_waited() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let digest = Digest::blake3_of(THREE);
    let state = &u.fx.state;
    let held = state.blob_locks.lock(DEFAULT_STORAGE, digest).await;
    let copy_then_release = async {
        // Long enough for the purge to list the backends and wait for the lock.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let archive = state.blobs.get(ARCHIVE).unwrap();
        archive
            .put(&digest, bytes_stream(THREE.to_vec()))
            .await
            .unwrap();
        let mut record = state.meta.blob_on(digest, DEFAULT_STORAGE).await.unwrap();
        let mut record = record.take().expect("the purge has not run yet");
        ARCHIVE.clone_into(&mut record.backend);
        state.meta.put_blob_record(record).await.unwrap();
        drop(held);
    };
    let (status, ()) = tokio::join!(purge_three(&u), copy_then_release);
    assert_eq!(status, StatusCode::OK);
    assert!(!on_backend(&u, DEFAULT_STORAGE, THREE).await);
    assert!(!on_backend(&u, ARCHIVE, THREE).await);
}

#[tokio::test]
async fn an_upload_that_a_move_ended_is_not_reported_as_stored() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let state = &u.fx.state;
    let repo = state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    let digest = Digest::blake3_of(FOUR);
    let held = state.blob_locks.lock(DEFAULT_STORAGE, digest).await;
    let move_then_release = async {
        // Long enough for the upload to reach the lock.
        tokio::time::sleep(Duration::from_millis(200)).await;
        for data in [ONE, TWO, THREE] {
            let record = BlobRecord {
                blake3: Digest::blake3_of(data),
                sha256: None,
                size: data.len() as u64,
                backend: ARCHIVE.to_owned(),
            };
            state.meta.put_blob_record(record).await.unwrap();
        }
        let switched = state
            .meta
            .switch_backend(repo.id, DEFAULT_STORAGE, ARCHIVE)
            .await
            .unwrap();
        assert_eq!(switched, BackendSwitch::Switched);
        drop(held);
    };
    let (status, ()) = tokio::join!(upload(&u.fx, &u.ada, "m", FOUR), move_then_release);
    assert_eq!(status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn an_ordinary_member_gets_the_answer_of_the_other_job_routes() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let (gc_status, gc_value) = req(
        &u.fx,
        "POST",
        RUNS,
        Some(&u.grace),
        Some(&json!({"kind": "gc"})),
    )
    .await;
    let (move_status, move_value) = req(
        &u.fx,
        "POST",
        RUNS,
        Some(&u.grace),
        Some(&json!({"kind": "move", "model": "ada/m", "to": ARCHIVE})),
    )
    .await;
    assert_eq!(
        (gc_status, move_status),
        (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND)
    );
    assert_eq!(gc_value["detail"], NOT_FOUND_DETAIL);
    assert_eq!(move_value["type"], gc_value["type"]);
    assert_eq!(move_value["detail"], gc_value["detail"]);
    let member = browser(&u.fx, "grace").await;
    let form = "/models/ada/m/settings/storage";
    let (form_status, _, _) = post_form(&u.fx, &member, form, &[("to", ARCHIVE)]).await;
    let (jobs_status, _, _) = post_form(&u.fx, &member, "/admin/jobs", &[("kind", "gc")]).await;
    assert_eq!(form_status, jobs_status);
    assert_eq!(run_count(&u.fx).await, 0);
    assert_eq!(backend_of(&u, "m").await, DEFAULT_STORAGE);
}

#[tokio::test]
async fn an_unknown_target_is_refused_and_starts_nothing() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let (status, value) = start_move(&u, "m", "nowhere").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["detail"], STORAGE_DETAIL);
    let (status, value) = req(
        &u.fx,
        "POST",
        RUNS,
        Some(&u.ada),
        Some(&json!({"kind": "gc", "model": "ada/m"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(value["detail"], MOVE_ON_GC_DETAIL);
    let ada = browser(&u.fx, "ada").await;
    let (form_status, _, body) = post_form(
        &u.fx,
        &ada,
        "/models/ada/m/settings/storage",
        &[("to", "nowhere")],
    )
    .await;
    assert_eq!(form_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains(STORAGE_DETAIL), "{body}");
    assert_eq!(run_count(&u.fx).await, 0);
}

#[tokio::test]
async fn a_model_already_on_the_target_is_not_moved_and_is_not_audited() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let (status, value) = start_move(&u, "m", DEFAULT_STORAGE).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{value}");
    let run = wait_for_end(&u, value["id"].as_u64().unwrap()).await;
    assert_eq!(run["state"], "failed", "{run}");
    assert_eq!(moved(&run)["error"], ALREADY);
    assert_eq!(backend_of(&u, "m").await, DEFAULT_STORAGE);
    let audit = audit_of(&u.fx, "model.move").await;
    assert_eq!(audit.len(), 0);
}

#[tokio::test]
async fn the_settings_form_starts_the_move_and_goes_to_its_run() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let ada = browser(&u.fx, "ada").await;
    let (status, location, _) = post_form(
        &u.fx,
        &ada,
        "/models/ada/m/settings/storage",
        &[("to", ARCHIVE)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let id: u64 = location.trim_start_matches("/admin/jobs/").parse().unwrap();
    let run = wait_for_end(&u, id).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(backend_of(&u, "m").await, ARCHIVE);
    let audit = audit_of(&u.fx, "model.move").await;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].1["to"], ARCHIVE);
    assert_eq!(audit[0].1["files"], 3);
}

#[tokio::test]
async fn an_interrupted_run_leaves_the_model_where_it_was_and_the_next_run_reuses_the_copy() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let now = timestamp::now_rfc3339();
    let started =
        u.fx.state
            .meta
            .start_job(JobKind::Move, "{}", "ada", &now)
            .await
            .unwrap();
    let id = started.expect("no run is running");
    let archive = u.fx.state.blobs.get(ARCHIVE).unwrap();
    archive
        .put(&Digest::blake3_of(ONE), bytes_stream(ONE.to_vec()))
        .await
        .unwrap();
    let record = BlobRecord {
        blake3: Digest::blake3_of(ONE),
        sha256: Some(Digest::sha256_of(ONE)),
        size: ONE.len() as u64,
        backend: ARCHIVE.to_owned(),
    };
    u.fx.state.meta.put_blob_record(record).await.unwrap();
    u.fx.state.meta.interrupt_jobs(&now).await.unwrap();
    let (status, value) = req(&u.fx, "GET", &format!("{RUNS}/{id}"), Some(&u.ada), None).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        (value["state"].as_str(), value["report"].is_null()),
        (Some("interrupted"), true)
    );
    assert_eq!(backend_of(&u, "m").await, DEFAULT_STORAGE);
    assert_reads(&u, "m", "f", ONE).await;
    let next = start_ok(&u, "m").await;
    let run = wait_for_end(&u, next).await;
    assert_eq!(run["state"], "succeeded", "{run}");
    assert_eq!(moved(&run)["present"]["files"], 1);
    assert_eq!(moved(&run)["copied"]["files"], 2);
}

#[tokio::test]
async fn the_settings_page_offers_the_move_only_when_another_backend_exists() {
    let (u, _archive) = setup().await;
    push_three(&u, "m").await;
    let ada = browser(&u.fx, "ada").await;
    let (status, html) = page(&u.fx, &ada, "/models/ada/m/settings").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Move to other storage"), "{html}");
    let single = users().await;
    push_three(&single, "m").await;
    let ada = browser(&single.fx, "ada").await;
    let (status, html) = page(&single.fx, &ada, "/models/ada/m/settings").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!html.contains("Move to other storage"), "{html}");
}
