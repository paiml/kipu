// SPDX-License-Identifier: Apache-2.0
//! Tests for streaming digests: correctness across chunk boundaries, prefixes and errors.

use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use kipu_core::manifest::Mode;
use kipu_core::Digest;

use crate::hashing::{
    blake3_prefix, blocking, digest_of, for_each_chunk, hash_all, hash_file, CHUNK_BYTES,
};
use crate::mock_fixtures::payload;
use crate::scan::LocalFile;

fn temp_file(dir: &tempfile::TempDir, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, bytes).expect("write the fixture");
    path
}

#[test]
fn file_hashes_match_the_in_memory_digests_across_chunks() {
    let dir = tempfile::tempdir().expect("temp dir");
    let bytes = payload(CHUNK_BYTES * 2 + 17, 3);
    let path = temp_file(&dir, "big.bin", &bytes);
    let digests = hash_file(&path).expect("hash the file");
    assert_eq!(digests.blake3, Digest::blake3_of(&bytes));
    assert_eq!(digests.sha256, Digest::sha256_of(&bytes));
    assert_eq!(digests.size, bytes.len() as u64);
}

#[test]
fn empty_file_has_the_digests_of_no_bytes() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = temp_file(&dir, "empty", b"");
    let digests = hash_file(&path).expect("hash the file");
    assert_eq!(digests.size, 0);
    assert_eq!(digests.blake3, Digest::blake3_of(b""));
    assert_eq!(digests.sha256, Digest::sha256_of(b""));
}

#[test]
fn hashing_a_missing_file_is_an_io_error() {
    let dir = tempfile::tempdir().expect("temp dir");
    let err = hash_file(&dir.path().join("absent")).expect_err("no such file");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn prefix_hasher_can_take_the_rest_and_match_the_whole() {
    let dir = tempfile::tempdir().expect("temp dir");
    let bytes = payload(5000, 9);
    let path = temp_file(&dir, "whole", &bytes);
    let mut hasher = blake3_prefix(&path, 1234).expect("prefix");
    hasher.update(&bytes[1234..]);
    assert_eq!(digest_of(&hasher), Digest::blake3_of(&bytes));
}

#[test]
fn prefix_longer_than_the_file_hashes_what_exists() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = temp_file(&dir, "short", b"abc");
    let hasher = blake3_prefix(&path, 100).expect("prefix");
    assert_eq!(digest_of(&hasher), Digest::blake3_of(b"abc"));
}

#[test]
fn chunk_visitor_reports_every_byte() {
    let mut reader = Cursor::new(payload(CHUNK_BYTES + 5, 1));
    let mut seen = 0usize;
    let total = for_each_chunk(&mut reader, |chunk| seen += chunk.len()).expect("read");
    assert_eq!(total, (CHUNK_BYTES + 5) as u64);
    assert_eq!(seen, CHUNK_BYTES + 5);
}

#[tokio::test]
async fn hash_all_keeps_order_and_accepts_zero_parallelism() {
    let dir = tempfile::tempdir().expect("temp dir");
    let first = temp_file(&dir, "a", b"first");
    let second = temp_file(&dir, "b", b"second");
    let local = vec![
        LocalFile {
            path: "a".into(),
            fs_path: first,
            mode: Mode::File,
        },
        LocalFile {
            path: "b".into(),
            fs_path: second,
            mode: Mode::Exec,
        },
    ];
    let hashed = hash_all(local, 0).await.expect("hash both files");
    let paths: Vec<&str> = hashed.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(paths, ["a", "b"]);
    assert_eq!(hashed[1].blake3, Digest::blake3_of(b"second"));
    assert_eq!(hashed[1].mode, Mode::Exec);
}

#[tokio::test]
async fn blocking_work_failures_are_io_errors() {
    let err = blocking(|| Err::<(), _>(std::io::Error::other("boom")))
        .await
        .expect_err("the work failed");
    assert!(matches!(err, crate::ClientError::Io(_)));
}
