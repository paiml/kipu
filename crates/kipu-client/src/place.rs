// SPDX-License-Identifier: Apache-2.0
//! Planning and placing the files of a pull under the destination directory.

use std::collections::HashSet;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use kipu_core::manifest::Mode;
use kipu_core::path::validate_path;
use kipu_core::wire::TreeEntry;
use kipu_core::Digest;

use crate::cache::BlobCache;
use crate::error::{ClientError, Result};
use crate::hashing::{blake3_prefix, blocking, digest_of};

/// One file of the revision, with where it goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) path: String,
    pub(crate) dest: PathBuf,
    pub(crate) digest: Digest,
    pub(crate) size: u64,
    pub(crate) mode: Mode,
}

/// What must happen at a target's destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Placement {
    /// Nothing is there yet.
    Missing,
    /// A file with the right digest is already there and is left alone.
    InPlace,
    /// A file with another digest is replaced, because `force` is set.
    Replace,
}

/// Validate every entry and work out its destination. Nothing is written, and nothing is fetched,
/// until this has passed for the whole tree.
pub(crate) fn plan_targets(entries: &[TreeEntry], dest: &Path) -> Result<Vec<Target>> {
    let mut seen = HashSet::new();
    entries
        .iter()
        .map(|entry| {
            validate_path(&entry.path)?;
            if !seen.insert(entry.path.as_str()) {
                return Err(ClientError::Protocol(format!(
                    "the tree lists {} twice",
                    entry.path
                )));
            }
            refuse_symlinked_parents(dest, &entry.path)?;
            Ok(Target {
                path: entry.path.clone(),
                dest: dest.join(&entry.path),
                digest: entry.blake3,
                size: entry.size,
                mode: entry.mode,
            })
        })
        .collect()
}

/// Refuse a path whose parent inside `dest` is a symbolic link, since writing through it would
/// leave the destination.
fn refuse_symlinked_parents(dest: &Path, relative: &str) -> Result<()> {
    let parents = Path::new(relative)
        .ancestors()
        .skip(1)
        .filter(|parent| !parent.as_os_str().is_empty());
    for parent in parents {
        if is_symlink(&dest.join(parent)) {
            return Err(ClientError::InvalidPath(format!(
                "{relative} is reached through a symbolic link"
            )));
        }
    }
    Ok(())
}

fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
}

/// Decide each target's placement. An existing file with another digest is an error unless
/// `force` is set, and the error names the path.
pub(crate) async fn classify(targets: &[Target], force: bool) -> Result<Vec<Placement>> {
    let mut placements = Vec::with_capacity(targets.len());
    for target in targets {
        placements.push(classify_one(target, force).await?);
    }
    Ok(placements)
}

async fn classify_one(target: &Target, force: bool) -> Result<Placement> {
    let metadata = match tokio::fs::symlink_metadata(&target.dest).await {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Placement::Missing),
        Err(err) => return Err(err.into()),
    };
    if metadata.is_dir() {
        return Err(conflict(target, "is a directory"));
    }
    if !metadata.is_file() {
        return replace_or_refuse(target, force, "is a symbolic link");
    }
    let path = target.dest.clone();
    let existing =
        blocking(move || blake3_prefix(&path, u64::MAX).map(|hasher| digest_of(&hasher))).await?;
    if existing == target.digest {
        Ok(Placement::InPlace)
    } else {
        replace_or_refuse(target, force, "has different content")
    }
}

fn replace_or_refuse(target: &Target, force: bool, reason: &str) -> Result<Placement> {
    if force {
        Ok(Placement::Replace)
    } else {
        Err(conflict(target, reason))
    }
}

fn conflict(target: &Target, reason: &str) -> ClientError {
    ClientError::Protocol(format!(
        "{} already exists and {reason}; pass force to replace it",
        target.path
    ))
}

/// Place every target that is not already in place, from the cache.
pub(crate) async fn materialize(
    cache: &BlobCache,
    targets: &[Target],
    placements: &[Placement],
) -> Result<()> {
    for (target, placement) in targets.iter().zip(placements) {
        if !matches!(placement, Placement::InPlace) {
            let source = cache.blob_path(&target.digest);
            let dest = target.dest.clone();
            let executable = target.mode == Mode::Exec;
            blocking(move || place_file(&source, &dest, executable)).await?;
        }
    }
    Ok(())
}

/// Link (or copy, for an executable or when linking fails) a cached blob to `dest`, replacing
/// whatever is there. The parent directories are created first.
fn place_file(source: &Path, dest: &Path, executable: bool) -> io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(dest) {
        Ok(_) => fs::remove_file(dest)?,
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if executable {
        fs::copy(source, dest)?;
        make_executable(dest)
    } else if fs::hard_link(source, dest).is_err() {
        fs::copy(source, dest).map(|_| ())
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> io::Result<()> {
    Ok(())
}
