// SPDX-License-Identifier: Apache-2.0
//! The files of a revision as the Hugging Face clients list them: files, and the folders that
//! their paths imply, sorted by path and paged by cursor. The listing is computed from the entries
//! alone, so it is the same whatever the store is.

use std::collections::{BTreeSet, HashMap};

use kipu_core::wire::LastCommit;
use kipu_core::Digest;
use kipu_meta::EntryRow;
use serde_json::{json, Value};

use crate::compat::{self, HfError};
use crate::state::AppState;
use crate::view_only::Access;

/// The SHA-256 of the files of `revision`, by BLAKE3 digest, as far as the caller may see them.
/// None is shown of a View-only model to somebody who may not download it, nor of purged bytes.
pub(crate) async fn shown_sha256s(
    state: &AppState,
    access: &Access,
    revision: Digest,
) -> Result<HashMap<Digest, Digest>, HfError> {
    let Access::Full(repo) = access else {
        return Ok(HashMap::new());
    };
    let meta = state.meta.as_ref();
    let read = async {
        let mut known = meta.revision_sha256s(repo.id, revision).await?;
        for purged in meta.purged_digests(repo.id, revision).await? {
            known.remove(&purged);
        }
        Ok(known)
    };
    read.await.map_err(|err| compat::store_error(&err))
}

/// Length of a folder's digest and of a file's id, in hexadecimal digits.
const OID_DIGITS: usize = 40;

/// The kind of an item of a listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A file of the revision.
    File,
    /// A folder, derived from the paths below it.
    Directory,
}

/// The LFS identity of a file: its SHA-256 and its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lfs {
    /// SHA-256 of the bytes, bare hex.
    pub(crate) sha256: String,
    /// Size in bytes.
    pub(crate) size: u64,
}

/// One item of a listing: a file or a folder of the revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Item {
    /// File or folder.
    pub(crate) kind: Kind,
    /// Repository path, without a leading or trailing slash.
    pub(crate) path: String,
    /// Size in bytes; zero for a folder.
    pub(crate) size: u64,
    /// The file's id or the folder's digest, 40 hexadecimal digits.
    pub(crate) oid: String,
    /// The LFS identity, for a file whose SHA-256 is recorded.
    pub(crate) lfs: Option<Lfs>,
    /// The newest commit that changed the item, when the listing asked for commits.
    pub(crate) last_commit: Option<LastCommit>,
}

/// A folder while the index is built: the digest of what it holds and its newest commit.
struct Folder {
    digest: blake3::Hasher,
    newest: Option<LastCommit>,
}

impl Folder {
    fn new() -> Self {
        Self {
            digest: blake3::Hasher::new(),
            newest: None,
        }
    }

    /// The folder's digest as 40 hexadecimal digits.
    fn oid(&self) -> String {
        self.digest
            .finalize()
            .to_hex()
            .chars()
            .take(OID_DIGITS)
            .collect()
    }
}

/// The entries of one revision, indexed for listing folders and finding paths.
pub(crate) struct Index<'a> {
    rows: Vec<&'a EntryRow>,
    folders: HashMap<String, Folder>,
    sha256s: &'a HashMap<Digest, Digest>,
    commits: Option<&'a HashMap<String, LastCommit>>,
}

impl<'a> Index<'a> {
    /// The index of `entries`. `sha256s` maps a BLAKE3 digest to its SHA-256, and `commits` maps a
    /// path to the commit that last changed it, when the listing asks for commits.
    pub(crate) fn new(
        entries: &'a [EntryRow],
        sha256s: &'a HashMap<Digest, Digest>,
        commits: Option<&'a HashMap<String, LastCommit>>,
    ) -> Self {
        let mut rows: Vec<&EntryRow> = entries.iter().collect();
        rows.sort_by(|a, b| a.path.cmp(&b.path));
        let mut folders = HashMap::new();
        for row in &rows {
            let commit = commits.and_then(|map| map.get(&row.path));
            note_folders(&mut folders, row, commit);
        }
        Self {
            rows,
            folders,
            sha256s,
            commits,
        }
    }

    /// Every item directly in `folder` (`""` is the root), or below it when `recursive`, sorted by
    /// path. `None` when no entry lies below `folder`, so that it is not a folder.
    pub(crate) fn listing(&self, folder: &str, recursive: bool) -> Option<Vec<Item>> {
        let prefix = if folder.is_empty() {
            String::new()
        } else {
            format!("{folder}/")
        };
        let mut items = Vec::new();
        let mut dirs = BTreeSet::new();
        let mut found = folder.is_empty();
        for row in &self.rows {
            let Some(rest) = row.path.strip_prefix(prefix.as_str()) else {
                continue;
            };
            found = true;
            let nested = rest.contains('/');
            if nested {
                dirs.extend(folders_to_show(&prefix, rest, recursive));
            }
            if recursive || !nested {
                items.push(self.file(row));
            }
        }
        if !found {
            return None;
        }
        items.extend(dirs.iter().map(|path| self.directory(path)));
        items.sort_by(|a, b| a.path.cmp(&b.path));
        Some(items)
    }

    /// The item at `path`, a file or a folder. An empty path names nothing.
    pub(crate) fn find(&self, path: &str) -> Option<Item> {
        if path.is_empty() {
            return None;
        }
        let at = self
            .rows
            .binary_search_by(|row| row.path.as_str().cmp(path));
        match at {
            Ok(index) => Some(self.file(self.rows[index])),
            Err(_) => self
                .folders
                .contains_key(path)
                .then(|| self.directory(path)),
        }
    }

    fn file(&self, row: &EntryRow) -> Item {
        Item {
            kind: Kind::File,
            path: row.path.clone(),
            size: row.size,
            oid: compat::commit_id(&row.blake3),
            lfs: self.sha256s.get(&row.blake3).map(|sha| Lfs {
                sha256: sha.hex(),
                size: row.size,
            }),
            last_commit: self.commits.and_then(|map| map.get(&row.path)).cloned(),
        }
    }

    fn directory(&self, path: &str) -> Item {
        let (oid, last_commit) = self.folders.get(path).map_or_else(
            || (String::new(), None),
            |folder| (folder.oid(), folder.newest.clone()),
        );
        Item {
            kind: Kind::Directory,
            path: path.to_owned(),
            size: 0,
            oid,
            lfs: None,
            last_commit,
        }
    }
}

/// Record `row` in each folder above it: its digest gets the file's path inside the folder and its
/// digest, and the folder keeps the newest commit among its files.
fn note_folders(
    folders: &mut HashMap<String, Folder>,
    row: &EntryRow,
    commit: Option<&LastCommit>,
) {
    let parts: Vec<&str> = row.path.split('/').collect();
    for depth in 1..parts.len() {
        let folder = folders
            .entry(parts[..depth].join("/"))
            .or_insert_with(Folder::new);
        let line = format!("{}\0{}\n", parts[depth..].join("/"), row.blake3.hex());
        folder.digest.update(line.as_bytes());
        if let Some(commit) = commit {
            if folder.newest.as_ref().is_none_or(|n| commit.at > n.at) {
                folder.newest = Some(commit.clone());
            }
        }
    }
}

/// The folders between `prefix` and a file at `rest`: only the first one, or every one of them
/// when `recursive`. `rest` has a slash.
fn folders_to_show(prefix: &str, rest: &str, recursive: bool) -> Vec<String> {
    let segments: Vec<&str> = rest.split('/').collect();
    let count = if recursive { segments.len() - 1 } else { 1 };
    (1..=count)
        .map(|n| format!("{prefix}{}", segments[..n].join("/")))
        .collect()
}

/// The items after `after` in path order, at most `limit` of them, and the cursor that continues
/// after the last one shown. A cursor that names no item starts at the place it sorts to.
pub(crate) fn page(
    items: Vec<Item>,
    after: Option<&str>,
    limit: usize,
) -> (Vec<Item>, Option<String>) {
    let rest: Vec<Item> = items
        .into_iter()
        .filter(|item| after.is_none_or(|cursor| item.path.as_str() > cursor))
        .collect();
    let more = rest.len() > limit;
    let shown: Vec<Item> = rest.into_iter().take(limit).collect();
    let next = if more {
        shown.last().map(|item| item.path.clone())
    } else {
        None
    };
    (shown, next)
}

/// The JSON of one item, as the clients read a tree entry.
pub(crate) fn to_json(item: &Item) -> Value {
    let kind = match item.kind {
        Kind::File => "file",
        Kind::Directory => "directory",
    };
    let mut value = json!({
        "type": kind,
        "oid": item.oid,
        "size": item.size,
        "path": item.path,
    });
    if let Some(lfs) = &item.lfs {
        value["lfs"] = json!({
            "oid": lfs.sha256,
            "size": lfs.size,
            "pointerSize": pointer_size(&lfs.sha256, lfs.size),
        });
    }
    if let Some(commit) = &item.last_commit {
        value["lastCommit"] = json!({
            "id": compat::commit_id(&commit.revision),
            "title": commit.message.lines().next().unwrap_or_default(),
            "date": compat::hf_date(&commit.at),
        });
    }
    value
}

/// The size of the Git LFS pointer file that stands for a file of `size` bytes.
pub(crate) fn pointer_size(sha256: &str, size: u64) -> usize {
    format!("version https://git-lfs.github.com/spec/v1\noid sha256:{sha256}\nsize {size}\n").len()
}
