// SPDX-License-Identifier: Apache-2.0
//! Tests for the pull algorithm: placement, cache reuse, resume, verification and path safety.

use std::fs;
use std::path::{Path, PathBuf};

use kipu_core::manifest::Mode;
use kipu_core::Digest;

use crate::cache::BlobCache;
use crate::mock_fixtures::{
    assert_problem, entry, expect_tree, payload, resolves, seed_raw, write_files, Fixture,
};
use crate::pull::PullOptions;
use crate::push::PushOptions;
use crate::ClientError;

fn forced() -> PullOptions {
    PullOptions {
        force: true,
        ..PullOptions::default()
    }
}

async fn pull_into(
    fx: &Fixture,
    revision: &str,
    dest: &Path,
) -> Result<crate::PullReport, ClientError> {
    fx.client()
        .pull("alice", "model", revision, dest, &PullOptions::default())
        .await
}

/// Destination directory inside a fresh temporary directory, which does not exist yet.
fn fresh_dest(root: &tempfile::TempDir) -> PathBuf {
    root.path().join("out")
}

#[tokio::test]
async fn a_revision_is_materialized_into_an_empty_directory_with_its_modes() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[
        ("a.txt", b"alpha", Mode::File),
        ("bin/run.sh", b"#!/bin/sh", Mode::Exec),
    ]);
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);

    let report = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("pull");

    expect_tree(&dest, &[("a.txt", b"alpha"), ("bin/run.sh", b"#!/bin/sh")]);
    assert_eq!(report.revision, revision);
    assert_eq!(
        (
            report.files,
            report.downloaded_files,
            report.from_cache_files
        ),
        (2, 2, 0)
    );
    assert_eq!(report.downloaded_bytes, 5 + 9);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dest.join("bin/run.sh"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }
}

#[tokio::test]
async fn a_branch_name_resolves_to_its_head() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("a.txt", b"x", Mode::File)]);
    let root = tempfile::tempdir().expect("temp dir");
    let report = pull_into(&fx, "main", &fresh_dest(&root))
        .await
        .expect("pull by branch");
    assert_eq!(report.revision, revision);
}

#[tokio::test]
async fn a_warm_cache_serves_a_second_pull_without_any_download() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[
        ("a.txt", b"alpha", Mode::File),
        ("b.txt", b"beta", Mode::File),
    ]);
    let root = tempfile::tempdir().expect("temp dir");
    pull_into(&fx, &revision.to_string(), &root.path().join("first"))
        .await
        .expect("cold pull");
    let before = resolves(&fx.mock);

    let report = pull_into(&fx, &revision.to_string(), &root.path().join("second"))
        .await
        .expect("warm pull");

    assert_eq!(resolves(&fx.mock), before, "no download request was made");
    assert_eq!((report.downloaded_files, report.downloaded_bytes), (0, 0));
    assert_eq!(report.from_cache_files, 2);
    expect_tree(
        &root.path().join("second"),
        &[("a.txt", b"alpha"), ("b.txt", b"beta")],
    );
}

#[tokio::test]
async fn files_already_in_place_are_left_alone() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("a.txt", b"alpha", Mode::File)]);
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);
    pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("first pull");
    let before = resolves(&fx.mock);

    let report = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("second pull");

    assert_eq!(resolves(&fx.mock), before);
    assert_eq!(report.downloaded_files, 0);
    expect_tree(&dest, &[("a.txt", b"alpha")]);
}

#[tokio::test]
async fn a_different_existing_file_is_refused_without_force() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("a.txt", b"alpha", Mode::File)]);
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);
    pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("first pull");
    replace_file(&dest.join("a.txt"), b"tampered");

    let err = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect_err("content differs");

    assert!(
        matches!(err, ClientError::Protocol(ref text) if text.contains("a.txt")),
        "{err:?}"
    );
    expect_tree(&dest, &[("a.txt", b"tampered")]);
}

#[tokio::test]
async fn force_replaces_a_different_existing_file() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("a.txt", b"alpha", Mode::File)]);
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);
    pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("first pull");
    replace_file(&dest.join("a.txt"), b"tampered");

    fx.client()
        .pull("alice", "model", &revision.to_string(), &dest, &forced())
        .await
        .expect("forced pull");

    expect_tree(&dest, &[("a.txt", b"alpha")]);
}

/// Replace a file's content even when it is a read-only hard link into the cache.
fn replace_file(path: &Path, bytes: &[u8]) {
    fs::remove_file(path).expect("remove the old file");
    fs::write(path, bytes).expect("write the new content");
}

#[tokio::test]
async fn a_corrupted_download_is_detected_and_nothing_is_kept() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("a.txt", b"alpha", Mode::File)]);
    fx.mock.with(|state| state.faults.corrupt_downloads = true);
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);
    let expected = Digest::blake3_of(b"alpha");

    let err = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect_err("bytes are altered");

    match err {
        ClientError::DigestMismatch {
            path,
            expected: named,
            actual,
        } => {
            assert_eq!(path, "a.txt");
            assert_eq!(named, expected);
            assert_ne!(actual, expected);
        }
        other => panic!("expected a digest mismatch, got {other:?}"),
    }
    let cache = BlobCache::new(fx.cache.path().to_path_buf());
    assert!(!cache.blob_path(&expected).exists());
    assert!(!cache.partial_path(&expected).exists());
    assert!(!dest.exists());
}

#[tokio::test]
async fn a_staged_prefix_resumes_with_a_range_request() {
    let fx = Fixture::new().await;
    let bytes = payload(9000, 4);
    let revision = fx
        .mock
        .seed_revision(&[("big.bin", &bytes[..], Mode::File)]);
    let digest = Digest::blake3_of(&bytes);
    let cache = BlobCache::new(fx.cache.path().to_path_buf());
    cache.ensure_staging_dir().await.expect("staging dir");
    fs::write(cache.partial_path(&digest), &bytes[..4000]).expect("stage a prefix");
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);

    let report = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("resumed pull");

    assert_eq!(fx.mock.with(|state| state.ranges), 1);
    assert_eq!(report.downloaded_bytes, 5000);
    expect_tree(&dest, &[("big.bin", &bytes[..])]);
}

#[tokio::test]
async fn a_staged_file_at_least_as_long_as_the_blob_is_discarded() {
    let fx = Fixture::new().await;
    let bytes = payload(3000, 5);
    let revision = fx.mock.seed_revision(&[("f.bin", &bytes[..], Mode::File)]);
    let cache = BlobCache::new(fx.cache.path().to_path_buf());
    cache.ensure_staging_dir().await.expect("staging dir");
    fs::write(
        cache.partial_path(&Digest::blake3_of(&bytes)),
        vec![0u8; 5000],
    )
    .expect("stage junk");
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);

    pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect("pull");

    assert_eq!(
        fx.mock.with(|state| state.ranges),
        0,
        "no range was requested"
    );
    expect_tree(&dest, &[("f.bin", &bytes[..])]);
}

#[tokio::test]
async fn a_path_that_escapes_the_destination_is_refused_before_any_download() {
    let fx = Fixture::new().await;
    let revision = seed_raw(&fx.mock, vec![entry("../x", b"evil", Mode::File)]);
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);

    let err = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect_err("../ is not allowed");

    assert!(matches!(err, ClientError::InvalidPath(_)), "{err:?}");
    assert!(!root.path().join("x").exists());
    assert_eq!(resolves(&fx.mock), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn a_path_through_a_symbolic_link_is_refused() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("sub/x.txt", b"x", Mode::File)]);
    let root = tempfile::tempdir().expect("temp dir");
    let outside = tempfile::tempdir().expect("outside dir");
    let dest = fresh_dest(&root);
    fs::create_dir_all(&dest).expect("dest");
    std::os::unix::fs::symlink(outside.path(), dest.join("sub")).expect("symlink");

    let err = pull_into(&fx, &revision.to_string(), &dest)
        .await
        .expect_err("through a link");

    assert!(matches!(err, ClientError::InvalidPath(_)), "{err:?}");
    assert!(!outside.path().join("x.txt").exists());
}

#[tokio::test]
async fn a_tree_that_lists_a_path_twice_is_a_protocol_error() {
    let fx = Fixture::new().await;
    let revision = seed_raw(
        &fx.mock,
        vec![
            entry("a.txt", b"1", Mode::File),
            entry("a.txt", b"2", Mode::File),
        ],
    );
    let root = tempfile::tempdir().expect("temp dir");
    let err = pull_into(&fx, &revision.to_string(), &fresh_dest(&root))
        .await
        .expect_err("duplicate path");
    assert!(matches!(err, ClientError::Protocol(_)), "{err:?}");
    assert_eq!(resolves(&fx.mock), 0);
}

#[tokio::test]
async fn an_unknown_revision_is_not_found() {
    let fx = Fixture::new().await;
    let root = tempfile::tempdir().expect("temp dir");
    let err = pull_into(&fx, "no-such-branch", &fresh_dest(&root))
        .await
        .expect_err("no such revision");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn a_push_pulled_back_gives_the_same_tree_and_modes() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(
        work.path(),
        &[
            ("notes.md", b"# notes"),
            ("empty.bin", b""),
            ("deep/er/w.bin", &payload(300, 8)[..]),
        ],
    );
    crate::mock_fixtures::make_executable(&work.path().join("notes.md"));
    fx.client()
        .push("alice", "model", work.path(), &PushOptions::default())
        .await
        .expect("push");
    let root = tempfile::tempdir().expect("temp dir");
    let dest = fresh_dest(&root);

    let report = pull_into(&fx, "main", &dest).await.expect("pull");

    assert_eq!(report.files, 3);
    assert_eq!(
        crate::mock_fixtures::read_tree(&dest),
        crate::mock_fixtures::read_tree(work.path())
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dest.join("notes.md"))
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }
}
