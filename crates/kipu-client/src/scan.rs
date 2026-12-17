// SPDX-License-Identifier: Apache-2.0
//! Walks a directory into the file list that a push commits.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

use kipu_core::manifest::Mode;
use kipu_core::path::validate_path;

use crate::error::{ClientError, Result};

/// The directory at the top of a tree that holds local state and is never committed.
const SKIPPED_TOP_DIR: &str = ".kipu";

/// A regular file found by the scan, before hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalFile {
    /// Repository path, `/`-separated.
    pub(crate) path: String,
    /// Where the file is on disk.
    pub(crate) fs_path: PathBuf,
    /// `exec` when any execute bit is set.
    pub(crate) mode: Mode,
}

/// Every regular file under `root`, sorted by repository path. Symbolic links are skipped, and so
/// is a top-level `.kipu` directory. A name that is not a valid repository path is an error.
pub(crate) fn scan_dir(root: &Path) -> Result<Vec<LocalFile>> {
    let mut files = Vec::new();
    collect(root, root, &mut files)?;
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<LocalFile>) -> Result<()> {
    let at_root = dir == root;
    for entry in fs::read_dir(dir)? {
        visit(root, at_root, &entry?, files)?;
    }
    Ok(())
}

/// Add one directory entry: descend into a directory, record a regular file, skip the rest.
fn visit(
    root: &Path,
    at_root: bool,
    entry: &fs::DirEntry,
    files: &mut Vec<LocalFile>,
) -> Result<()> {
    let file_type = entry.file_type()?;
    if file_type.is_symlink() || skipped(at_root, &entry.file_name(), file_type.is_dir()) {
        return Ok(());
    }
    let fs_path = entry.path();
    if file_type.is_dir() {
        return collect(root, &fs_path, files);
    }
    if file_type.is_file() {
        files.push(local_file(root, fs_path, &entry.metadata()?)?);
    }
    Ok(())
}

fn skipped(at_root: bool, name: &OsStr, is_dir: bool) -> bool {
    at_root && is_dir && name == OsStr::new(SKIPPED_TOP_DIR)
}

fn local_file(root: &Path, fs_path: PathBuf, metadata: &fs::Metadata) -> Result<LocalFile> {
    let path = repo_path(root, &fs_path)?;
    let mode = if is_executable(metadata) {
        Mode::Exec
    } else {
        Mode::File
    };
    Ok(LocalFile {
        path,
        fs_path,
        mode,
    })
}

/// The repository path of `fs_path` relative to `root`, checked by `validate_path`.
pub(crate) fn repo_path(root: &Path, fs_path: &Path) -> Result<String> {
    let relative = fs_path.strip_prefix(root).map_err(|_| {
        ClientError::InvalidPath(format!("{} is outside the tree", fs_path.display()))
    })?;
    let segments = relative
        .components()
        .map(|component| {
            component.as_os_str().to_str().ok_or_else(|| {
                ClientError::InvalidPath(format!("{} is not valid UTF-8", fs_path.display()))
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let path = segments.join("/");
    validate_path(&path)?;
    Ok(path)
}

#[cfg(unix)]
fn is_executable(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_executable(_metadata: &fs::Metadata) -> bool {
    false
}
