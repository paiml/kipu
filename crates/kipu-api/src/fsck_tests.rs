// SPDX-License-Identifier: Apache-2.0
//! Tests for the integrity check: clean stores, each kind of damage in quick and full mode,
//! untracked bytes, the models that use a damaged file, the choice of backend, the limit on
//! listed problems, a backend that cannot be listed, and the rule that nothing is changed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use kipu_core::wire_jobs::{FileTotals, FsckReport, FsckStorage};
use kipu_core::Digest;
use kipu_meta::BlobRecord;
use kipu_storage::bytes_stream;
use tempfile::TempDir;

use crate::config::{StorageKind, DEFAULT_STORAGE};
use crate::fsck::check;
use crate::lifecycle_tests::{push, users, users_with, Users};
use crate::state::AppState;

const FILE: &[u8] = b"weights of the model, a few bytes long";
const OTHER: &[u8] = b"second file of the same model";
const ARCHIVE: &str = "archive";
/// More than the number of problems one backend lists.
const MANY: usize = 205;

/// The place of a blob in a local backend rooted at `root`.
fn blob_path(root: &Path, digest: &Digest) -> PathBuf {
    let hex = digest.hex();
    root.join("blobs")
        .join("blake3")
        .join(&hex[..2])
        .join(&hex[2..4])
        .join(&hex)
}

/// The file of `data` on the default backend of `u`.
fn default_file(u: &Users, data: &[u8]) -> PathBuf {
    blob_path(&u.fx.data_dir(), &Digest::blake3_of(data))
}

/// Users of a server with `ada/m` on the default backend, holding `FILE` and `OTHER`.
async fn clean_users() -> Users {
    let u = users().await;
    push(&u, "m", "private", &[("f", FILE), ("other", OTHER)]).await;
    u
}

/// A server with a second local backend called `archive`, which holds `OTHER`. The directory of
/// that backend must outlive the test.
async fn archive_users() -> (Users, TempDir) {
    let archive = TempDir::new().unwrap();
    let root = archive.path().to_path_buf();
    let u = users_with(move |config| {
        config
            .storage
            .insert(ARCHIVE.to_owned(), StorageKind::Local { root });
    })
    .await;
    store_on(&u.fx.state, ARCHIVE, OTHER).await;
    (u, archive)
}

/// Store `data` on `backend` and record it there.
async fn store_on(state: &AppState, backend: &str, data: &[u8]) -> Digest {
    let digest = Digest::blake3_of(data);
    let store = state.blobs.get(backend).expect("configured backend");
    store
        .put(&digest, bytes_stream(data.to_vec()))
        .await
        .unwrap();
    record_on(state, backend, digest, data.len() as u64).await;
    digest
}

/// Record a location for `digest` on `backend` without storing any bytes.
async fn record_on(state: &AppState, backend: &str, digest: Digest, size: u64) {
    let record = BlobRecord {
        blake3: digest,
        sha256: None,
        size,
        backend: backend.to_owned(),
    };
    state.meta.put_blob_record(record).await.unwrap();
}

/// The report of a check over all backends, or over one.
async fn run(u: &Users, storage: Option<&str>, quick: bool) -> FsckReport {
    check(&u.fx.state, storage, quick).await.unwrap()
}

/// The entry of `report` for the backend called `name`.
fn entry<'a>(report: &'a FsckReport, name: &str) -> &'a FsckStorage {
    report
        .storages
        .iter()
        .find(|storage| storage.storage == name)
        .expect("backend in the report")
}

/// The entry of the default backend of a check over all backends, in quick or full mode.
async fn default_entry(u: &Users, quick: bool) -> FsckStorage {
    let report = run(u, None, quick).await;
    entry(&report, DEFAULT_STORAGE).clone()
}

/// Every file below `dir`, by path.
fn files_below(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    collect(dir, &mut found);
    found
}

fn collect(dir: &Path, found: &mut BTreeMap<PathBuf, Vec<u8>>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, found);
        } else {
            found.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
}

#[tokio::test]
async fn a_clean_store_is_clean_in_both_modes() {
    let u = clean_users().await;
    for quick in [false, true] {
        let report = run(&u, None, quick).await;
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(report.quick, quick);
        let s = entry(&report, DEFAULT_STORAGE);
        let bytes = (FILE.len() + OTHER.len()) as u64;
        assert_eq!(s.checked, FileTotals { files: 2, bytes });
        assert_eq!((s.untracked, s.omitted), (0, 0));
        assert!(s.problems.is_empty() && s.error.is_none(), "{s:?}");
    }
}

#[tokio::test]
async fn a_file_removed_behind_the_servers_back_is_missing_in_both_modes() {
    let u = clean_users().await;
    fs::remove_file(default_file(&u, FILE)).unwrap();
    for quick in [false, true] {
        let s = default_entry(&u, quick).await;
        assert_eq!(s.missing, 1, "quick={quick}: {s:?}");
        assert_eq!(s.problems.len(), 1);
        assert_eq!(s.problems[0].kind, "missing");
        assert_eq!(s.problems[0].blake3, Digest::blake3_of(FILE).hex());
        assert!(!run(&u, None, quick).await.is_clean());
    }
}

#[tokio::test]
async fn a_truncated_file_has_the_wrong_size_in_both_modes() {
    let u = clean_users().await;
    fs::write(default_file(&u, FILE), &FILE[..FILE.len() / 2]).unwrap();
    for quick in [false, true] {
        let s = default_entry(&u, quick).await;
        assert_eq!((s.wrong_size, s.corrupt), (1, 0), "quick={quick}: {s:?}");
        assert_eq!(s.problems[0].kind, "wrong_size");
    }
}

#[tokio::test]
async fn flipped_bytes_of_the_same_length_are_found_only_by_the_full_check() {
    let u = clean_users().await;
    let mut bytes = FILE.to_vec();
    bytes[0] ^= 0xff;
    fs::write(default_file(&u, FILE), &bytes).unwrap();

    let quick = default_entry(&u, true).await;
    assert_eq!((quick.corrupt, quick.wrong_size), (0, 0), "{quick:?}");
    assert!(run(&u, None, true).await.is_clean());

    let full = default_entry(&u, false).await;
    assert_eq!(full.corrupt, 1, "{full:?}");
    assert_eq!(full.problems[0].kind, "corrupt");
    assert_eq!(full.problems[0].blake3, Digest::blake3_of(FILE).hex());
    assert!(!run(&u, None, false).await.is_clean());
}

#[tokio::test]
async fn untracked_bytes_are_counted_and_are_not_damage() {
    let u = clean_users().await;
    let orphan = b"bytes that no revision and no location knows";
    let path = default_file(&u, orphan);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, orphan).unwrap();
    for quick in [false, true] {
        let report = run(&u, None, quick).await;
        let s = entry(&report, DEFAULT_STORAGE);
        assert_eq!(s.untracked, 1, "quick={quick}: {s:?}");
        assert_eq!(s.problems, Vec::new());
        assert!(report.is_clean(), "{report:?}");
        assert_eq!(s.checked.files, 2, "untracked files are not checked");
    }
}

#[tokio::test]
async fn a_damaged_file_names_every_model_that_uses_it() {
    let u = users().await;
    push(&u, "m", "private", &[("f", FILE)]).await;
    push(&u, "n", "private", &[("g", FILE)]).await;
    fs::remove_file(default_file(&u, FILE)).unwrap();
    let s = default_entry(&u, false).await;
    let mut models = s.problems[0].models.clone();
    models.sort();
    assert_eq!(models, ["ada/m", "ada/n"], "{s:?}");
}

#[tokio::test]
async fn only_the_chosen_backend_is_checked() {
    let (u, _archive) = archive_users().await;
    push(&u, "m", "private", &[("f", FILE)]).await;
    fs::remove_file(default_file(&u, FILE)).unwrap();

    let only_archive = run(&u, Some(ARCHIVE), false).await;
    assert_eq!(only_archive.storages.len(), 1);
    assert!(only_archive.is_clean(), "{only_archive:?}");
    assert_eq!(entry(&only_archive, ARCHIVE).checked.files, 1);

    let only_default = run(&u, Some(DEFAULT_STORAGE), false).await;
    assert_eq!(only_default.storages.len(), 1);
    assert_eq!(entry(&only_default, DEFAULT_STORAGE).missing, 1);

    let both = run(&u, None, false).await;
    assert_eq!(both.storages.len(), 2);
}

#[tokio::test]
async fn more_problems_than_the_limit_are_counted_in_full() {
    let (u, _archive) = archive_users().await;
    for i in 0..MANY {
        let lost = format!("lost blob number {i}");
        record_on(&u.fx.state, ARCHIVE, Digest::blake3_of(lost.as_bytes()), 4).await;
    }
    for quick in [false, true] {
        let report = run(&u, Some(ARCHIVE), quick).await;
        let s = entry(&report, ARCHIVE);
        assert_eq!(s.missing, MANY as u64, "quick={quick}");
        assert_eq!(s.problems.len(), 200);
        assert_eq!(s.omitted, (MANY - 200) as u64);
    }
}

#[tokio::test]
async fn a_backend_that_cannot_be_listed_is_reported_and_the_others_are_checked() {
    let (u, archive) = archive_users().await;
    push(&u, "m", "private", &[("f", FILE)]).await;
    fs::remove_dir_all(archive.path()).unwrap();
    let report = run(&u, None, false).await;
    let broken = entry(&report, ARCHIVE);
    assert!(broken.error.is_some(), "{broken:?}");
    assert_eq!(broken.checked.files, 0);
    let default = entry(&report, DEFAULT_STORAGE);
    assert!(default.error.is_none());
    assert_eq!(default.checked.files, 1);
    assert!(!report.is_clean());
}

#[tokio::test]
async fn nothing_changes_on_disk_or_in_the_database() {
    let (u, archive) = archive_users().await;
    push(&u, "m", "private", &[("f", FILE), ("other", OTHER)]).await;
    fs::remove_file(default_file(&u, FILE)).unwrap();
    let flipped = default_file(&u, OTHER);
    fs::write(&flipped, b"xxxx").unwrap();
    record_on(&u.fx.state, ARCHIVE, Digest::blake3_of(b"gone"), 4).await;

    let blobs_before = files_below(&u.fx.data_dir().join("blobs"));
    let archive_before = files_below(archive.path());
    let rows_before = database_rows(&u).await;

    run(&u, None, false).await;
    run(&u, None, true).await;

    assert_eq!(files_below(&u.fx.data_dir().join("blobs")), blobs_before);
    assert_eq!(files_below(archive.path()), archive_before);
    assert_eq!(database_rows(&u).await, rows_before);
}

/// The blob locations of both backends, which a check must leave alone.
async fn database_rows(u: &Users) -> (Vec<BlobRecord>, Vec<BlobRecord>) {
    let meta = &u.fx.state.meta;
    let default = meta.located_blobs(DEFAULT_STORAGE).await.unwrap();
    let archive = meta.located_blobs(ARCHIVE).await.unwrap();
    (default, archive)
}
