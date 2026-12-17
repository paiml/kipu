// SPDX-License-Identifier: Apache-2.0
//! Shared fixtures for the client tests: a configured client, trees on disk and manifest entries.

use std::fs;
use std::path::{Path, PathBuf};

use kipu_core::manifest::{Entry, Mode};
use kipu_core::Digest;

use crate::mock_server::{MockServer, TOKEN};
use crate::{Client, ClientConfig, ClientError};

/// A client for `mock` with the test token and `cache` as its cache root.
pub(crate) fn client(mock: &MockServer, cache: &Path) -> Client {
    Client::new(ClientConfig {
        endpoint: mock.endpoint().to_owned(),
        token: Some(TOKEN.to_owned()),
        cache_dir: cache.to_path_buf(),
    })
    .expect("a client for the mock")
}

/// Write each file under `root`, creating parent directories.
pub(crate) fn write_files(root: &Path, files: &[(&str, &[u8])]) {
    for (path, bytes) in files {
        let target = root.join(path);
        fs::create_dir_all(target.parent().expect("a parent")).expect("create directories");
        fs::write(target, bytes).expect("write a file");
    }
}

/// Every regular file under `root` as `(repo path, bytes)`, sorted by path.
pub(crate) fn read_tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    let mut found = Vec::new();
    collect_files(root, root, &mut found);
    found.sort();
    found
}

fn collect_files(root: &Path, dir: &Path, found: &mut Vec<(String, Vec<u8>)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path: PathBuf = entry.path();
        if path.is_dir() {
            collect_files(root, &path, found);
        } else {
            let relative = path.strip_prefix(root).expect("under root");
            let name = relative.to_string_lossy().replace('\\', "/");
            found.push((name, fs::read(&path).expect("read a file")));
        }
    }
}

/// A manifest entry with correct digests for `bytes`.
pub(crate) fn entry(path: &str, bytes: &[u8], mode: Mode) -> Entry {
    Entry {
        path: path.to_owned(),
        blake3: Digest::blake3_of(bytes),
        sha256: Digest::sha256_of(bytes),
        size: bytes.len() as u64,
        mode,
    }
}

/// Deterministic bytes of length `len`, distinct from one length to the next.
pub(crate) fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap_or(0).wrapping_add(seed))
        .collect()
}

/// A mock server, a cache directory and a client wired to both.
pub(crate) struct Fixture {
    pub(crate) mock: MockServer,
    pub(crate) cache: tempfile::TempDir,
}

impl Fixture {
    pub(crate) async fn new() -> Self {
        Self {
            mock: MockServer::start().await,
            cache: tempfile::tempdir().expect("a cache directory"),
        }
    }

    pub(crate) fn client(&self) -> Client {
        client(&self.mock, self.cache.path())
    }
}

/// Panic unless `err` is a problem with this status and slug.
pub(crate) fn assert_problem(err: ClientError, expected_status: u16, expected_slug: &str) {
    match err {
        ClientError::Problem { status, slug, .. } => {
            assert_eq!(status, expected_status);
            assert_eq!(slug, expected_slug);
        }
        other => panic!("expected a problem, got {other:?}"),
    }
}

/// How many part uploads targeted part `number`, counting retries and refusals.
pub(crate) fn part_puts(mock: &MockServer, number: u32) -> usize {
    let suffix = format!("/parts/{number}");
    mock.count(|line| line.starts_with("PUT ") && line.ends_with(&suffix))
}

/// How many requests were made to the download route.
pub(crate) fn resolves(mock: &MockServer) -> usize {
    mock.count(|line| line.contains("/resolve/"))
}

/// The tree of a directory as owned `(path, bytes)` pairs, for comparison with `expected`.
pub(crate) fn expect_tree(root: &Path, expected: &[(&str, &[u8])]) {
    let owned: Vec<(String, Vec<u8>)> = expected
        .iter()
        .map(|(path, bytes)| ((*path).to_owned(), bytes.to_vec()))
        .collect();
    assert_eq!(read_tree(root), owned);
}

#[cfg(unix)]
pub(crate) fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// Install a tree in the mock without going through a push, for tests that need odd contents.
pub(crate) fn seed_raw(mock: &MockServer, entries: Vec<Entry>) -> Digest {
    mock.with(|state| {
        let revision = Digest::blake3_of(format!("raw-{}", state.trees.len()).as_bytes());
        state.trees.insert(revision, entries);
        state.heads.insert("refs/heads/main".to_owned(), revision);
        revision
    })
}
