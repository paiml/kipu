// SPDX-License-Identifier: Apache-2.0
//! Tests for the directory scan: what is committed, what is skipped and what is refused.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use kipu_core::manifest::Mode;

use crate::mock_fixtures::write_files;
use crate::scan::{repo_path, scan_dir};
use crate::ClientError;

fn paths(root: &Path) -> Vec<String> {
    scan_dir(root)
        .expect("scan")
        .into_iter()
        .map(|file| file.path)
        .collect()
}

#[test]
fn nested_files_are_listed_sorted_with_slash_separators() {
    let dir = tempfile::tempdir().expect("temp dir");
    write_files(
        dir.path(),
        &[("z.txt", b"z"), ("dir/b.bin", b"b"), ("a.md", b"a")],
    );
    assert_eq!(paths(dir.path()), ["a.md", "dir/b.bin", "z.txt"]);
}

#[cfg(unix)]
#[test]
fn an_execute_bit_makes_the_file_executable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().expect("temp dir");
    write_files(dir.path(), &[("run.sh", b"#!/bin/sh"), ("data.txt", b"d")]);
    fs::set_permissions(dir.path().join("run.sh"), fs::Permissions::from_mode(0o750))
        .expect("chmod");
    let files = scan_dir(dir.path()).expect("scan");
    assert_eq!(files[0].path, "data.txt");
    assert_eq!(files[0].mode, Mode::File);
    assert_eq!(files[1].mode, Mode::Exec);
}

#[cfg(unix)]
#[test]
fn symbolic_links_are_not_followed_or_committed() {
    let dir = tempfile::tempdir().expect("temp dir");
    let outside = tempfile::tempdir().expect("temp dir");
    write_files(outside.path(), &[("secret.txt", b"s")]);
    write_files(dir.path(), &[("real.txt", b"r")]);
    std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).expect("symlink");
    std::os::unix::fs::symlink(dir.path().join("real.txt"), dir.path().join("alias.txt"))
        .expect("symlink");
    assert_eq!(paths(dir.path()), ["real.txt"]);
}

#[test]
fn a_top_level_kipu_directory_is_skipped_but_a_nested_one_is_not() {
    let dir = tempfile::tempdir().expect("temp dir");
    write_files(
        dir.path(),
        &[
            (".kipu/state.db", b"x"),
            ("nested/.kipu/keep.txt", b"k"),
            ("plain.txt", b"p"),
        ],
    );
    assert_eq!(paths(dir.path()), ["nested/.kipu/keep.txt", "plain.txt"]);
}

#[cfg(unix)]
#[test]
fn a_backslash_in_a_name_is_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    write_files(dir.path(), &[("back\\slash.txt", b"b")]);
    assert!(matches!(
        scan_dir(dir.path()),
        Err(ClientError::InvalidPath(_))
    ));
}

#[cfg(unix)]
#[test]
fn a_name_that_is_not_utf8_is_refused() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().expect("temp dir");
    let name = OsStr::from_bytes(b"bad\xff.bin");
    fs::write(dir.path().join(name), b"x").expect("write");
    let err = scan_dir(dir.path()).expect_err("not valid UTF-8");
    assert!(matches!(err, ClientError::InvalidPath(text) if text.contains("UTF-8")));
}

#[test]
fn a_control_character_in_a_name_is_refused() {
    let dir = tempfile::tempdir().expect("temp dir");
    write_files(dir.path(), &[("tab\tname", b"t")]);
    assert!(matches!(
        scan_dir(dir.path()),
        Err(ClientError::InvalidPath(_))
    ));
}

#[test]
fn repo_path_is_relative_to_the_root() {
    let root = Path::new("/work/model");
    let path = repo_path(root, &root.join("weights/part-1.bin")).expect("valid path");
    assert_eq!(path, "weights/part-1.bin");
    assert!(repo_path(root, Path::new("/elsewhere/x")).is_err());
}
