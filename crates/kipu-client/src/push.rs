// SPDX-License-Identifier: Apache-2.0
//! Push: commit a directory as the next revision of a branch.

use std::path::Path;

use kipu_core::manifest::{Entry, Manifest, Mode};
use kipu_core::timestamp::now_rfc3339;
use kipu_core::wire::{CommitBody, TreeEntry};
use kipu_core::{Digest, EntityId, IdKind};
use serde_json::Value;

use crate::api::{self, Repo};
use crate::error::{ClientError, Result};
use crate::hashing::{hash_all, HashedFile};
use crate::http::Http;
use crate::scan::scan_dir;
use crate::upload::{upload_missing, UploadStats};

/// Manifest format written by this build.
const MANIFEST_FORMAT: u32 = 1;
/// Files hashed and blobs uploaded at once when the caller does not say.
const DEFAULT_PARALLEL: usize = 4;

/// Options for a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushOptions {
    /// Branch to move. The reference is `refs/heads/{branch}`.
    pub branch: String,
    /// Commit message.
    pub message: String,
    /// Files hashed and blobs uploaded at once. A value of 0 is treated as 1.
    pub parallel: usize,
    /// Accepted for compatibility and ignored; always treated as `false`.
    pub offline_check: bool,
}

impl Default for PushOptions {
    fn default() -> Self {
        Self {
            branch: "main".to_owned(),
            message: String::new(),
            parallel: DEFAULT_PARALLEL,
            offline_check: false,
        }
    }
}

/// What a push did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushReport {
    /// The revision now at the head. When `unchanged` is set, this is the existing head.
    pub revision: Digest,
    /// The head before the push.
    pub previous: Option<Digest>,
    /// Files in the revision.
    pub files: usize,
    /// Files whose blob was sent in this push.
    pub uploaded_files: usize,
    /// Bytes of the parts sent in this push, not counting parts the server already had.
    pub uploaded_bytes: u64,
    /// Whether the tree matched the head, so nothing was uploaded or committed.
    pub unchanged: bool,
}

/// A manifest ready to send, with the revision id it must produce.
struct BuiltManifest {
    body: Value,
    revision: Digest,
}

pub(crate) async fn push(
    http: &Http,
    repo: Repo<'_>,
    dir: &Path,
    options: &PushOptions,
) -> Result<PushReport> {
    let local = scan_dir(dir)?;
    if local.is_empty() {
        return Err(ClientError::NothingToCommit);
    }
    let parallel = options.parallel.max(1);
    let files = hash_all(local, parallel).await?;
    let author = api::whoami(http).await?.id;
    let head = current_head(http, repo, &options.branch).await?;
    if let Some(head) = head {
        if tree_matches(http, repo, head, &files).await? {
            return Ok(unchanged_report(head, files.len()));
        }
    }
    let stats = upload_missing(http, repo, &files, parallel).await?;
    let built = build_manifest(&author, &files, &options.message, head)?;
    let revision = commit(http, repo, &options.branch, head, built).await?;
    Ok(changed_report(revision, head, &files, &stats))
}

/// The reference name of a branch.
fn ref_name(branch: &str) -> String {
    format!("refs/heads/{branch}")
}

async fn current_head(http: &Http, repo: Repo<'_>, branch: &str) -> Result<Option<Digest>> {
    let refs = api::refs(http, repo).await?;
    let name = ref_name(branch);
    Ok(refs
        .refs
        .into_iter()
        .find(|reference| reference.name == name)
        .map(|reference| reference.revision))
}

async fn tree_matches(
    http: &Http,
    repo: Repo<'_>,
    head: Digest,
    files: &[HashedFile],
) -> Result<bool> {
    let tree = api::tree(http, repo, &head.to_string()).await?;
    Ok(tree_signature(&tree.entries) == local_signature(files))
}

/// Sorted `(path, digest, executable)` triples, the comparison key for "unchanged".
type Signature = Vec<(String, Digest, bool)>;

fn tree_signature(entries: &[TreeEntry]) -> Signature {
    let mut signature: Signature = entries
        .iter()
        .map(|entry| (entry.path.clone(), entry.blake3, is_exec(entry.mode)))
        .collect();
    signature.sort();
    signature
}

fn local_signature(files: &[HashedFile]) -> Signature {
    let mut signature: Signature = files
        .iter()
        .map(|file| (file.path.clone(), file.blake3, is_exec(file.mode)))
        .collect();
    signature.sort();
    signature
}

fn is_exec(mode: Mode) -> bool {
    mode == Mode::Exec
}

fn unchanged_report(head: Digest, files: usize) -> PushReport {
    PushReport {
        revision: head,
        previous: Some(head),
        files,
        uploaded_files: 0,
        uploaded_bytes: 0,
        unchanged: true,
    }
}

fn changed_report(
    revision: Digest,
    previous: Option<Digest>,
    files: &[HashedFile],
    stats: &UploadStats,
) -> PushReport {
    PushReport {
        revision,
        previous,
        files: files.len(),
        uploaded_files: files
            .iter()
            .filter(|file| stats.uploaded.contains(&file.blake3))
            .count(),
        uploaded_bytes: stats.bytes,
        unchanged: false,
    }
}

fn build_manifest(
    author: &str,
    files: &[HashedFile],
    message: &str,
    head: Option<Digest>,
) -> Result<BuiltManifest> {
    let mut entries: Vec<Entry> = files.iter().map(entry_of).collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        author: EntityId::parse_as(IdKind::Account, author)?,
        created_at: now_rfc3339(),
        entries,
        message: message.to_owned(),
        parents: head.into_iter().collect(),
        provenance: None,
    };
    let revision = manifest.revision_id()?;
    let body = serde_json::to_value(&manifest)
        .map_err(|err| ClientError::Protocol(format!("manifest does not serialize: {err}")))?;
    Ok(BuiltManifest { body, revision })
}

fn entry_of(file: &HashedFile) -> Entry {
    Entry {
        path: file.path.clone(),
        blake3: file.blake3,
        sha256: file.sha256,
        size: file.size,
        mode: file.mode,
    }
}

async fn commit(
    http: &Http,
    repo: Repo<'_>,
    branch: &str,
    head: Option<Digest>,
    built: BuiltManifest,
) -> Result<Digest> {
    let body = CommitBody {
        ref_name: ref_name(branch),
        expected_head: head,
        manifest: built.body,
        changes: Vec::new(),
        message: None,
        signatures: Vec::new(),
    };
    let result = api::commit(http, repo, &body)
        .await
        .map_err(refuse_moved_reference)?;
    if result.revision != built.revision {
        return Err(ClientError::Protocol(format!(
            "server committed {} but the manifest hashes to {}",
            result.revision, built.revision
        )));
    }
    Ok(result.revision)
}

/// A `409 ref-moved` becomes `RefMoved`, carrying the head the server names.
fn refuse_moved_reference(err: ClientError) -> ClientError {
    match err {
        ClientError::Problem {
            status: 409,
            slug,
            detail,
            ..
        } if slug == "ref-moved" => ClientError::RefMoved {
            current: parse_current_head(&detail),
        },
        other => other,
    }
}

/// The digest after "is at " in a `ref-moved` detail, such as
/// `refs/heads/main is at blake3:…, expected blake3:…`.
pub(crate) fn parse_current_head(detail: &str) -> Option<Digest> {
    let (_, after) = detail.split_once("is at ")?;
    let token = after
        .split(|c: char| c == ',' || c.is_whitespace())
        .next()?;
    token.parse().ok()
}
