// SPDX-License-Identifier: Apache-2.0
//! Tests for the push algorithm: commits, parts, resume, retries, unchanged trees and refusals.

use std::path::Path;

use kipu_core::manifest::Mode;
use kipu_core::Digest;

use crate::mock_fixtures::{
    assert_problem, make_executable, part_puts, payload, write_files, Fixture,
};
use crate::push::{parse_current_head, PushOptions, PushReport};
use crate::ClientError;

fn options() -> PushOptions {
    PushOptions {
        message: "test push".to_owned(),
        ..PushOptions::default()
    }
}

async fn push_dir(fx: &Fixture, dir: &Path) -> Result<PushReport, ClientError> {
    fx.client().push("alice", "model", dir, &options()).await
}

fn commit_count(fx: &Fixture) -> usize {
    fx.mock
        .count(|line| line.starts_with("POST ") && line.ends_with("/commit"))
}

fn preupload_count(fx: &Fixture) -> usize {
    fx.mock.count(|line| line.ends_with("/preupload"))
}

#[tokio::test]
async fn a_small_tree_is_committed_with_its_modes_digests_and_message() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    let weights = payload(3000, 1);
    write_files(
        work.path(),
        &[
            ("README.md", b"hello"),
            ("weights/w.bin", &weights[..]),
            ("bin/run.sh", b"#!/bin/sh\n"),
        ],
    );
    make_executable(&work.path().join("bin/run.sh"));

    let report = push_dir(&fx, work.path()).await.expect("push");

    assert_eq!((report.files, report.uploaded_files), (3, 3));
    assert_eq!(report.uploaded_bytes, 5 + 3000 + 10);
    assert_eq!((report.previous, report.unchanged), (None, false));
    let (head, entries, commit) = fx.mock.with(|state| {
        (
            state.heads.get("refs/heads/main").copied(),
            state.trees.get(&report.revision).cloned(),
            state.commits.get(&report.revision).cloned(),
        )
    });
    assert_eq!(head, Some(report.revision));
    let entries = entries.expect("the revision has a tree");
    let run = entries.iter().find(|entry| entry.path == "bin/run.sh");
    assert_eq!(run.map(|entry| entry.mode), Some(Mode::Exec));
    assert_eq!(entries.len(), 3);
    let commit = commit.expect("the revision has a commit");
    assert_eq!(commit.message, "test push");
    assert_eq!(commit.parents, Vec::<Digest>::new());
}

#[tokio::test]
async fn a_second_change_names_the_first_revision_as_its_parent() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"one")]);
    let first = push_dir(&fx, work.path()).await.expect("first push");
    write_files(work.path(), &[("a.txt", b"two")]);
    let second = push_dir(&fx, work.path()).await.expect("second push");
    assert_eq!(second.previous, Some(first.revision));
    assert!(!second.unchanged);
    let parents = fx
        .mock
        .with(|state| state.commits[&second.revision].parents.clone());
    assert_eq!(parents, vec![first.revision]);
}

#[tokio::test]
async fn a_large_file_goes_up_in_parts_of_the_server_part_size() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.faults.part_size = Some(4096));
    let work = tempfile::tempdir().expect("work dir");
    let bytes = payload(10_000, 7);
    write_files(work.path(), &[("big.bin", &bytes[..])]);

    let report = push_dir(&fx, work.path()).await.expect("push");

    assert_eq!(part_puts(&fx.mock, 1), 1);
    assert_eq!(part_puts(&fx.mock, 3), 1);
    assert_eq!(report.uploaded_bytes, 10_000);
    let stored = fx
        .mock
        .with(|state| state.blobs.get(&Digest::blake3_of(&bytes)).cloned());
    assert_eq!(stored.as_deref(), Some(&bytes[..]));
}

#[tokio::test]
async fn a_refused_part_stops_the_push_and_the_retry_sends_only_what_is_missing() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| {
        state.faults.part_size = Some(4096);
        state.faults.reject_part = Some(2);
    });
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("big.bin", &payload(10_000, 2)[..])]);

    let err = push_dir(&fx, work.path())
        .await
        .expect_err("part 2 is refused");
    assert_problem(err, 400, "invalid-request");

    fx.mock.with(|state| state.faults.reject_part = None);
    let report = push_dir(&fx, work.path()).await.expect("retry");
    assert_eq!(part_puts(&fx.mock, 1), 1, "part 1 was sent once in total");
    assert_eq!(report.uploaded_bytes, 10_000 - 4096);
}

#[tokio::test]
async fn an_unchanged_tree_is_not_uploaded_or_committed_again() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"same")]);
    let first = push_dir(&fx, work.path()).await.expect("first push");

    let again = push_dir(&fx, work.path()).await.expect("second push");

    assert!(again.unchanged);
    assert_eq!(again.revision, first.revision);
    assert_eq!(again.uploaded_bytes, 0);
    assert_eq!(preupload_count(&fx), 1, "only the first push negotiated");
    assert_eq!(commit_count(&fx), 1, "only the first push committed");
}

#[tokio::test]
async fn transient_part_failures_are_retried() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.faults.flaky_puts = 2);
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"retry me")]);

    push_dir(&fx, work.path())
        .await
        .expect("the third attempt succeeds");

    assert_eq!(part_puts(&fx.mock, 1), 3);
}

#[tokio::test]
async fn a_part_that_keeps_failing_is_given_up_after_three_retries() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.faults.flaky_puts = 10);
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"never")]);

    let err = push_dir(&fx, work.path())
        .await
        .expect_err("every attempt fails");

    assert_problem(err, 503, "storage-unavailable");
    assert_eq!(part_puts(&fx.mock, 1), 4, "one attempt and three retries");
}

#[tokio::test]
async fn a_moved_branch_is_reported_with_the_head_the_server_names() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"one")]);
    push_dir(&fx, work.path()).await.expect("first push");
    let other = Digest::blake3_of(b"someone else's revision");
    fx.mock
        .with(|state| state.faults.ref_moved_to = Some(other));
    write_files(work.path(), &[("a.txt", b"two")]);

    let err = push_dir(&fx, work.path())
        .await
        .expect_err("the branch moved");

    assert!(matches!(err, ClientError::RefMoved { current: Some(found) } if found == other));
}

#[tokio::test]
async fn a_digest_the_server_refuses_is_a_digest_mismatch_problem() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.faults.bad_digest = true);
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"x")]);
    let err = push_dir(&fx, work.path())
        .await
        .expect_err("completion refused");
    assert_problem(err, 422, "digest-mismatch");
}

#[tokio::test]
async fn a_part_answer_with_the_wrong_etag_is_a_protocol_error() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.faults.bad_etag = true);
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"x")]);
    let err = push_dir(&fx, work.path())
        .await
        .expect_err("ETag does not match");
    assert!(matches!(err, ClientError::Protocol(text) if text.contains("ETag")));
}

#[tokio::test]
async fn an_empty_directory_has_nothing_to_commit_and_sends_nothing() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    let err = push_dir(&fx, work.path()).await.expect_err("no files");
    assert!(matches!(err, ClientError::NothingToCommit));
    assert_eq!(fx.mock.count(|_| true), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn an_invalid_name_is_refused_before_any_request() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("back\\slash", b"x")]);
    let err = push_dir(&fx, work.path())
        .await
        .expect_err("backslash is not allowed");
    assert!(matches!(err, ClientError::InvalidPath(_)));
    assert_eq!(fx.mock.count(|_| true), 0);
}

#[tokio::test]
async fn a_push_moves_only_the_named_branch() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"dev work")]);
    let options = PushOptions {
        branch: "dev".to_owned(),
        ..options()
    };
    let report = fx
        .client()
        .push("alice", "model", work.path(), &options)
        .await
        .expect("push");
    let heads = fx.mock.with(|state| state.heads.clone());
    assert_eq!(heads.get("refs/heads/dev"), Some(&report.revision));
    assert!(!heads.contains_key("refs/heads/main"));
}

#[test]
fn the_digest_after_is_at_is_read_and_anything_else_is_none() {
    let head = Digest::blake3_of(b"head");
    let detail = format!("refs/heads/main is at {head}, expected blake3:00");
    assert_eq!(parse_current_head(&detail), Some(head));
    assert_eq!(parse_current_head("no digest here"), None);
    assert_eq!(
        parse_current_head("refs/heads/main is at not-a-digest, x"),
        None
    );
    assert_eq!(parse_current_head(""), None);
}
