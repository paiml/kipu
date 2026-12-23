// SPDX-License-Identifier: Apache-2.0
//! Tests for garbage collection: what a run removes and what it keeps. Models, branches and
//! deletions go through the real routes, and the stores are the real ones of the running server.

use axum::http::StatusCode;
use kipu_core::wire_jobs::{GcReport, GcStorage};
use kipu_core::{Digest, EntityId, IdKind};
use kipu_meta::{NewUpload, UploadState};
use kipu_storage::bytes_stream;
use serde_json::json;

use crate::config::StorageKind;
use crate::gc::collect;
use crate::lifecycle_tests::{commit_files, fetch, push, req, users_with, Users};
use crate::staging::session_dir;
use crate::transfer_tests::{commit, manifest, upload, FAR_FUTURE};

const DEFAULT: &str = "default";
/// A time long before any run, used to age the marks of revisions and blobs.
const OLD: &str = "2020-01-01T00:00:00Z";

/// Users on a server whose grace period is `grace_days` days.
async fn graced(grace_days: i64) -> Users {
    users_with(|config| config.gc.grace_days = grace_days).await
}

/// Run a garbage collection now, with or without confirmation.
async fn run(u: &Users, confirm: bool) -> GcReport {
    collect(&u.fx.state, confirm).await.unwrap()
}

/// The part of the report that describes the backend `name`.
fn storage_of<'a>(report: &'a GcReport, name: &str) -> &'a GcStorage {
    report
        .storages
        .iter()
        .find(|storage| storage.storage == name)
        .expect("the backend is in the report")
}

/// Whether the backend `name` holds bytes with this content.
async fn stored(u: &Users, name: &str, data: &[u8]) -> bool {
    let store = u.fx.state.blobs.get(name).expect("the backend exists");
    store
        .head(&Digest::blake3_of(data))
        .await
        .unwrap()
        .is_some()
}

/// Put bytes straight into a backend, without a row or a location in the database.
async fn put_untracked(u: &Users, name: &str, data: &[u8]) {
    let store = u.fx.state.blobs.get(name).expect("the backend exists");
    store
        .put(&Digest::blake3_of(data), bytes_stream(data.to_vec()))
        .await
        .unwrap();
}

/// Upload `files` and commit them as the first revision of the new branch `branch` of `name`.
async fn push_branch(u: &Users, name: &str, branch: &str, files: &[(&str, &[u8])]) {
    for (_, data) in files {
        assert_eq!(upload(&u.fx, &u.ada, name, data).await, StatusCode::CREATED);
    }
    let body = json!({
        "ref": format!("refs/heads/{branch}"),
        "expected_head": null,
        "manifest": manifest(u.ada_id, files, Vec::new()),
    });
    let (status, value) = commit(&u.fx, &u.ada, name, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

/// Delete branch `branch` of `name` through the route.
async fn delete_branch(u: &Users, name: &str, branch: &str) {
    let path = format!("/api/v1/models/ada/{name}/refs/heads/{branch}");
    let (status, value) = req(&u.fx, "DELETE", &path, Some(&u.ada), None).await;
    assert!(status.is_success(), "{status} {value}");
}

/// Record that every unused revision and every unused blob of the default backend was found
/// unused in 2020, as if the server had run long ago.
async fn found_long_ago(u: &Users) {
    u.fx.state.meta.mark_revisions(OLD).await.unwrap();
    u.fx.state.meta.mark_blobs(DEFAULT, &[], OLD).await.unwrap();
}

/// Record an upload session of `data` for model `name` on the default backend, lapsing at
/// `expires_at`. Returns the session id.
async fn session_for(u: &Users, name: &str, data: &[u8], expires_at: &str) -> EntityId {
    let repo =
        u.fx.state
            .meta
            .get_repo("ada", name)
            .await
            .unwrap()
            .expect("the model exists");
    let id = EntityId::generate(IdKind::Upload);
    let spec = NewUpload {
        id,
        repo_id: repo.id,
        account_id: u.ada_id,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
        size: data.len() as u64,
        backend: DEFAULT.to_owned(),
        expires_at: expires_at.to_owned(),
    };
    u.fx.state.meta.create_upload(spec).await.unwrap();
    id
}

#[tokio::test]
async fn what_a_reachable_revision_lists_is_never_removed() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    push_branch(&u, "m", "feature", &[("g", b"notes")]).await;
    let report = run(&u, true).await;
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 0);
    assert!(stored(&u, DEFAULT, b"weights").await);
    assert!(stored(&u, DEFAULT, b"notes").await);
    let (status, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "weights"));
}

#[tokio::test]
async fn a_run_without_confirm_removes_nothing() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    push_branch(&u, "m", "feature", &[("g", b"notes")]).await;
    delete_branch(&u, "m", "feature").await;
    put_untracked(&u, DEFAULT, b"loose").await;
    let report = run(&u, false).await;
    assert!(!report.confirmed);
    let storage = storage_of(&report, DEFAULT);
    assert_eq!((storage.due.files, storage.removed.files), (2, 0));
    assert_eq!(report.revisions_removed, 0);
    assert!(stored(&u, DEFAULT, b"notes").await);
    assert!(stored(&u, DEFAULT, b"loose").await);
}

#[tokio::test]
async fn a_deleted_branch_keeps_its_files_until_the_grace_period_is_over() {
    let u = graced(7).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    push_branch(&u, "m", "feature", &[("g", b"notes")]).await;
    delete_branch(&u, "m", "feature").await;
    let report = run(&u, true).await;
    let storage = storage_of(&report, DEFAULT);
    assert_eq!(
        (
            storage.waiting.files,
            storage.due.files,
            storage.removed.files
        ),
        (1, 0, 0)
    );
    assert!(report.revisions_waiting >= 1);
    assert_eq!(report.revisions_removed, 0);
    assert!(stored(&u, DEFAULT, b"notes").await);
}

#[tokio::test]
async fn a_deleted_branch_goes_once_its_marks_are_older_than_the_grace_period() {
    let u = graced(7).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    push_branch(&u, "m", "feature", &[("g", b"notes")]).await;
    delete_branch(&u, "m", "feature").await;
    found_long_ago(&u).await;
    let report = run(&u, true).await;
    let storage = storage_of(&report, DEFAULT);
    assert_eq!(
        (
            storage.due.files,
            storage.removed.files,
            storage.removed.bytes
        ),
        (1, 1, 5)
    );
    assert!(report.revisions_removed >= 1);
    assert!(!stored(&u, DEFAULT, b"notes").await);
    assert!(stored(&u, DEFAULT, b"weights").await);
}

#[tokio::test]
async fn a_file_shared_with_another_model_stays() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    push_branch(&u, "m", "feature", &[("g", b"shared")]).await;
    push(&u, "n", "private", &[("f", b"shared")]).await;
    delete_branch(&u, "m", "feature").await;
    let report = run(&u, true).await;
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 0);
    assert!(stored(&u, DEFAULT, b"shared").await);
}

#[tokio::test]
async fn untracked_bytes_put_straight_into_the_store_are_removed() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    put_untracked(&u, DEFAULT, b"loose").await;
    let report = run(&u, true).await;
    let storage = storage_of(&report, DEFAULT);
    assert_eq!((storage.removed.files, storage.removed.bytes), (1, 5));
    assert!(!stored(&u, DEFAULT, b"loose").await);
    assert!(stored(&u, DEFAULT, b"weights").await);
}

#[tokio::test]
async fn a_blob_whose_lock_is_held_is_kept_until_the_lock_is_released() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    put_untracked(&u, DEFAULT, b"loose").await;
    let held =
        u.fx.state
            .blob_locks
            .lock(DEFAULT, Digest::blake3_of(b"loose"))
            .await;
    let report = run(&u, true).await;
    assert_eq!(storage_of(&report, DEFAULT).kept, 1);
    assert!(stored(&u, DEFAULT, b"loose").await);
    drop(held);
    let report = run(&u, true).await;
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 1);
    assert!(!stored(&u, DEFAULT, b"loose").await);
}

#[tokio::test]
async fn a_lapsed_upload_is_cleaned_up_with_its_staged_parts() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    let id = session_for(&u, "m", b"pending", "2020-01-02T00:00:00Z").await;
    let dir = session_dir(&u.fx.state.data_dir, id);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("1.part"), b"pend").unwrap();
    let report = run(&u, true).await;
    assert_eq!(report.uploads_expired, 1);
    assert!(!dir.exists());
    let session = u.fx.state.meta.get_upload(id).await.unwrap();
    assert_eq!(session.map(|s| s.state), Some(UploadState::Aborted));
}

#[tokio::test]
async fn an_open_upload_protects_the_bytes_it_will_bring() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    put_untracked(&u, DEFAULT, b"pending").await;
    let id = session_for(&u, "m", b"pending", FAR_FUTURE).await;
    let report = run(&u, true).await;
    assert_eq!(report.uploads_expired, 0);
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 0);
    assert!(stored(&u, DEFAULT, b"pending").await);
    let session = u.fx.state.meta.get_upload(id).await.unwrap();
    assert_eq!(session.map(|s| s.state), Some(UploadState::Open));
}

#[tokio::test]
async fn each_backend_is_collected_on_its_own() {
    let u = users_with(|config| {
        config.gc.grace_days = 0;
        let root = config.data_dir.join("archive");
        config
            .storage
            .insert("archive".to_owned(), StorageKind::Local { root });
    })
    .await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    put_untracked(&u, "archive", b"weights").await;
    let report = run(&u, true).await;
    let archive = storage_of(&report, "archive");
    assert_eq!((archive.removed.files, archive.error.is_none()), (1, true));
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 0);
    assert!(!stored(&u, "archive", b"weights").await);
    assert!(stored(&u, DEFAULT, b"weights").await);
}

#[tokio::test]
async fn a_soft_deleted_model_keeps_its_files_and_a_hard_deleted_one_loses_them() {
    let u = graced(0).await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    let (status, value) = req(&u.fx, "DELETE", "/api/v1/models/ada/m", Some(&u.ada), None).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    run(&u, true).await;
    assert!(stored(&u, DEFAULT, b"weights").await);
    let (status, _) = req(
        &u.fx,
        "DELETE",
        "/api/v1/admin/models/ada/m",
        Some(&u.ada),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let report = run(&u, true).await;
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 1);
    assert!(!stored(&u, DEFAULT, b"weights").await);
}

#[tokio::test]
async fn a_removed_file_can_be_pushed_again_and_pulled() {
    let u = graced(0).await;
    let main = push(&u, "m", "private", &[("f", b"weights")]).await;
    push_branch(&u, "m", "feature", &[("g", b"notes")]).await;
    delete_branch(&u, "m", "feature").await;
    let report = run(&u, true).await;
    assert_eq!(storage_of(&report, DEFAULT).removed.files, 1);
    assert!(!stored(&u, DEFAULT, b"notes").await);
    commit_files(&u, "m", &[("g", b"notes")], Some(main)).await;
    assert!(stored(&u, DEFAULT, b"notes").await);
    let (status, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/g", Some(&u.ada), &[]).await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "notes"));
}
