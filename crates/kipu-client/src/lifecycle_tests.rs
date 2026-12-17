// SPDX-License-Identifier: Apache-2.0
//! Tests for tags, visibility, deletion, restore, hard deletion and purging, against the mock.

use kipu_core::manifest::Mode;
use kipu_core::wire::PurgeResponse;
use kipu_core::Digest;

use crate::mock_fixtures::{assert_problem, Fixture};
use crate::{Client, ClientConfig, PurgeTarget, RefKind};

/// A fixture with `alice/model` created and a two-file revision seeded on `main`.
async fn model() -> (Fixture, Digest) {
    let fx = Fixture::new().await;
    fx.client()
        .create_model("alice", "model", None)
        .await
        .expect("create");
    let revision = fx.mock.seed_revision(&[
        ("a.txt", b"aaa", Mode::File),
        ("run.sh", b"#!/bin/sh", Mode::Exec),
    ]);
    (fx, revision)
}

/// Create `bob/model`, a repository the mock account does not own.
async fn bobs_model(fx: &Fixture) {
    fx.client()
        .create_model("bob", "model", None)
        .await
        .expect("create");
}

async fn soft_delete(fx: &Fixture) {
    fx.client()
        .delete_model("alice", "model")
        .await
        .expect("soft delete");
}

fn anonymous(fx: &Fixture) -> Client {
    Client::new(ClientConfig {
        endpoint: fx.mock.endpoint().to_owned(),
        token: None,
        cache_dir: fx.cache.path().to_path_buf(),
    })
    .expect("client")
}

fn a_txt() -> PurgeTarget {
    PurgeTarget::Path {
        path: "a.txt".to_owned(),
        revision: None,
    }
}

async fn purge_a_txt(fx: &Fixture, confirm: bool) -> PurgeResponse {
    fx.client()
        .purge_file("alice", "model", a_txt(), "leaked key", confirm)
        .await
        .expect("purge")
}

fn blob_stored(fx: &Fixture, digest: &Digest) -> bool {
    fx.mock.with(|state| state.blobs.contains_key(digest))
}

#[tokio::test]
async fn a_tag_points_at_the_revision_and_lists_as_a_ref() {
    let (fx, revision) = model().await;
    let client = fx.client();
    let info = client
        .create_tag("alice", "model", "v1.0", revision)
        .await
        .expect("tag");
    assert_eq!(info.name, "refs/tags/v1.0");
    assert_eq!(info.revision, revision);
    let refs = client.refs("alice", "model").await.expect("refs");
    assert!(refs
        .refs
        .iter()
        .any(|r| r.name == "refs/tags/v1.0" && r.revision == revision));
}

#[tokio::test]
async fn a_second_tag_with_the_same_name_is_name_taken() {
    let (fx, revision) = model().await;
    let client = fx.client();
    client
        .create_tag("alice", "model", "v1.0", revision)
        .await
        .expect("first tag");
    let err = client
        .create_tag("alice", "model", "v1.0", revision)
        .await
        .expect_err("duplicate");
    assert_problem(err, 409, "name-taken");
}

#[tokio::test]
async fn a_tag_at_an_unknown_revision_is_not_found() {
    let (fx, _) = model().await;
    let nowhere = Digest::blake3_of(&b"nowhere"[..]);
    let err = fx
        .client()
        .create_tag("alice", "model", "v1.0", nowhere)
        .await
        .expect_err("no such revision");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn a_tag_name_with_an_empty_segment_is_invalid() {
    let (fx, revision) = model().await;
    let err = fx
        .client()
        .create_tag("alice", "model", "a//b", revision)
        .await
        .expect_err("bad name");
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn a_tag_in_another_namespace_is_forbidden() {
    let (fx, revision) = model().await;
    bobs_model(&fx).await;
    let err = fx
        .client()
        .create_tag("bob", "model", "v1.0", revision)
        .await
        .expect_err("not the owner");
    assert_problem(err, 403, "forbidden");
}

#[tokio::test]
async fn deleting_a_tag_removes_it_including_a_name_with_a_slash() {
    let (fx, revision) = model().await;
    let client = fx.client();
    client
        .create_tag("alice", "model", "release/1", revision)
        .await
        .expect("tag");
    client
        .delete_ref("alice", "model", RefKind::Tag, "release/1")
        .await
        .expect("delete tag");
    let refs = client.refs("alice", "model").await.expect("refs");
    assert!(!refs.refs.iter().any(|r| r.name == "refs/tags/release/1"));
}

#[tokio::test]
async fn deleting_the_default_branch_is_refused() {
    let (fx, _) = model().await;
    let err = fx
        .client()
        .delete_ref("alice", "model", RefKind::Branch, "main")
        .await
        .expect_err("default branch");
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn deleting_a_missing_tag_is_not_found() {
    let (fx, _) = model().await;
    let err = fx
        .client()
        .delete_ref("alice", "model", RefKind::Tag, "ghost")
        .await
        .expect_err("no such tag");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn visibility_changes_to_view_only_and_the_model_shows_it() {
    let (fx, _) = model().await;
    let client = fx.client();
    let summary = client
        .set_visibility("alice", "model", "view_only")
        .await
        .expect("patch");
    assert_eq!(summary.visibility, "view_only");
    let again = client.get_model("alice", "model").await.expect("get");
    assert_eq!(again.visibility, "view_only");
}

#[tokio::test]
async fn an_unknown_visibility_keyword_is_invalid() {
    let (fx, _) = model().await;
    let err = fx
        .client()
        .set_visibility("alice", "model", "gated")
        .await
        .expect_err("unknown keyword");
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn changing_the_visibility_of_another_namespace_is_forbidden() {
    let (fx, _) = model().await;
    bobs_model(&fx).await;
    let err = fx
        .client()
        .set_visibility("bob", "model", "public")
        .await
        .expect_err("not the owner");
    assert_problem(err, 403, "forbidden");
}

#[tokio::test]
async fn soft_delete_answers_the_deleted_state_and_hides_the_model() {
    let (fx, _) = model().await;
    let client = fx.client();
    let answer = client
        .delete_model("alice", "model")
        .await
        .expect("soft delete");
    assert_eq!(answer.state, "soft_deleted");
    assert!(answer.deleted_at.is_some());
    assert!(answer.restorable_until.is_some());
    let err = client
        .get_model("alice", "model")
        .await
        .expect_err("hidden");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn soft_deleting_a_missing_model_is_not_found() {
    let fx = Fixture::new().await;
    let err = fx
        .client()
        .delete_model("alice", "nothing")
        .await
        .expect_err("no such model");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn restore_brings_a_soft_deleted_model_back() {
    let (fx, _) = model().await;
    soft_delete(&fx).await;
    let client = fx.client();
    let answer = client
        .restore_model("alice", "model")
        .await
        .expect("restore");
    assert_eq!(answer.state, "active");
    assert_eq!(answer.deleted_at, None);
    assert_eq!(answer.restorable_until, None);
    client.get_model("alice", "model").await.expect("back");
}

#[tokio::test]
async fn restoring_an_active_model_is_not_found() {
    let (fx, _) = model().await;
    let err = fx
        .client()
        .restore_model("alice", "model")
        .await
        .expect_err("not deleted");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn deleted_models_lists_the_soft_deleted_models_of_the_caller() {
    let (fx, _) = model().await;
    let client = fx.client();
    client
        .create_model("alice", "other", None)
        .await
        .expect("create");
    soft_delete(&fx).await;
    client
        .delete_model("alice", "other")
        .await
        .expect("soft delete");
    let listed = client.deleted_models().await.expect("deleted");
    let names: Vec<&str> = listed.models.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["model", "other"]);
}

#[tokio::test]
async fn deleted_models_without_a_token_is_unauthenticated() {
    let (fx, _) = model().await;
    let err = anonymous(&fx).deleted_models().await.expect_err("no token");
    assert_problem(err, 401, "unauthenticated");
}

#[tokio::test]
async fn an_administrator_hard_deletes_a_soft_deleted_model_and_frees_the_name() {
    let (fx, _) = model().await;
    fx.mock.with(|state| state.admin = true);
    soft_delete(&fx).await;
    let client = fx.client();
    client
        .hard_delete_model("alice", "model")
        .await
        .expect("hard delete");
    client
        .create_model("alice", "model", None)
        .await
        .expect("the name is free again");
}

#[tokio::test]
async fn hard_delete_by_a_non_administrator_is_not_found() {
    let (fx, _) = model().await;
    soft_delete(&fx).await;
    let err = fx
        .client()
        .hard_delete_model("alice", "model")
        .await
        .expect_err("not an administrator");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn hard_delete_of_an_active_model_is_not_found() {
    let (fx, _) = model().await;
    fx.mock.with(|state| state.admin = true);
    let err = fx
        .client()
        .hard_delete_model("alice", "model")
        .await
        .expect_err("still active");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn a_purge_preview_names_the_file_and_removes_nothing() {
    let (fx, _) = model().await;
    let digest = Digest::blake3_of(&b"aaa"[..]);
    let answer = purge_a_txt(&fx, false).await;
    assert!(!answer.purged);
    assert_eq!((answer.blake3, answer.size), (digest, 3));
    assert_eq!(answer.repositories, ["alice/model"]);
    assert!(blob_stored(&fx, &digest));
}

#[tokio::test]
async fn a_confirmed_purge_removes_the_bytes_from_the_store() {
    let (fx, _) = model().await;
    let digest = Digest::blake3_of(&b"aaa"[..]);
    let answer = purge_a_txt(&fx, true).await;
    assert!(answer.purged);
    assert!(!blob_stored(&fx, &digest));
}

#[tokio::test]
async fn a_purge_by_digest_names_the_blob() {
    let (fx, _) = model().await;
    let digest = Digest::blake3_of(&b"#!/bin/sh"[..]);
    let target = PurgeTarget::Blake3(digest.hex());
    let answer = fx
        .client()
        .purge_file("alice", "model", target, "leaked script", false)
        .await
        .expect("purge by digest");
    assert_eq!((answer.blake3, answer.purged), (digest, false));
}

#[tokio::test]
async fn a_blank_purge_reason_is_invalid() {
    let (fx, _) = model().await;
    let err = fx
        .client()
        .purge_file("alice", "model", a_txt(), "   ", false)
        .await
        .expect_err("blank reason");
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn a_purge_reason_over_500_characters_is_invalid() {
    let (fx, _) = model().await;
    let reason = "x".repeat(501);
    let err = fx
        .client()
        .purge_file("alice", "model", a_txt(), &reason, false)
        .await
        .expect_err("too long");
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn purging_a_missing_path_is_not_found() {
    let (fx, _) = model().await;
    let target = PurgeTarget::Path {
        path: "nope.txt".to_owned(),
        revision: None,
    };
    let err = fx
        .client()
        .purge_file("alice", "model", target, "leaked key", false)
        .await
        .expect_err("no such file");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn purging_in_another_namespace_is_forbidden() {
    let (fx, _) = model().await;
    bobs_model(&fx).await;
    let err = fx
        .client()
        .purge_file("bob", "model", a_txt(), "leaked key", false)
        .await
        .expect_err("not the owner");
    assert_problem(err, 403, "forbidden");
}
