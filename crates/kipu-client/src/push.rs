// SPDX-License-Identifier: Apache-2.0
//! Push: commit a directory as the next revision of a branch.

use std::path::Path;
use std::sync::Arc;

use kipu_core::manifest::{Entry, Manifest, Mode, Signature as CommitSignature};
use kipu_core::signing::SecretKey;
use kipu_core::timestamp::now_rfc3339;
use kipu_core::wire::{CommitBody, TreeEntry};
use kipu_core::{CoreError, Digest, EntityId, IdKind};
use serde_json::Value;

use crate::api::{self, Repo};
use crate::error::{ClientError, Result};
use crate::hashing::{hash_all, HashedFile};
use crate::http::Http;
use crate::keys::{registered_key_id, signature_for};
use crate::scan::scan_dir;
use crate::upload::{upload_missing, UploadStats};

/// Manifest format written by this build.
const MANIFEST_FORMAT: u32 = 1;
/// Files hashed and blobs uploaded at once when the caller does not say.
const DEFAULT_PARALLEL: usize = 4;

/// Options for a push.
#[derive(Debug, Clone)]
pub struct PushOptions {
    /// Branch to move. The reference is `refs/heads/{branch}`.
    pub branch: String,
    /// Commit message.
    pub message: String,
    /// Files hashed and blobs uploaded at once. A value of 0 is treated as 1.
    pub parallel: usize,
    /// Accepted for compatibility and ignored; always treated as `false`.
    pub offline_check: bool,
    /// Key that signs the new revision. The key must be in use for the model, or the push fails
    /// before anything is uploaded. Its secret never leaves the client.
    pub signing_key: Option<Arc<SecretKey>>,
    /// Free-form JSON stored in the manifest. It is part of the revision id, so it is covered by
    /// the signature. At most 64 KiB in canonical form.
    pub provenance: Option<Value>,
}

impl Default for PushOptions {
    fn default() -> Self {
        Self {
            branch: "main".to_owned(),
            message: String::new(),
            parallel: DEFAULT_PARALLEL,
            offline_check: false,
            signing_key: None,
            provenance: None,
        }
    }
}

/// Options compare equal when their fields do, and their signing keys have the same public key.
impl PartialEq for PushOptions {
    fn eq(&self, other: &Self) -> bool {
        self.branch == other.branch
            && self.message == other.message
            && self.parallel == other.parallel
            && self.offline_check == other.offline_check
            && self.provenance == other.provenance
            && same_signing_key(self.signing_key.as_deref(), other.signing_key.as_deref())
    }
}

impl Eq for PushOptions {}

fn same_signing_key(a: Option<&SecretKey>, b: Option<&SecretKey>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.public() == b.public(),
        _ => false,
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
    let signer = match options.signing_key.as_deref() {
        Some(key) => Some((registered_key_id(http, repo, key).await?, key)),
        None => None,
    };
    if let Some(head) = head {
        if tree_matches(http, repo, head, &files).await? {
            return Ok(unchanged_report(head, files.len()));
        }
    }
    let built = build_manifest(&author, &files, options, head)?;
    let stats = upload_missing(http, repo, &files, parallel).await?;
    let signatures: Vec<CommitSignature> = signer
        .map(|(key_id, key)| signature_for(key_id, key, &built.revision))
        .into_iter()
        .collect();
    let revision = commit(http, repo, &options.branch, head, built, signatures).await?;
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
    options: &PushOptions,
    head: Option<Digest>,
) -> Result<BuiltManifest> {
    let mut entries: Vec<Entry> = files.iter().map(entry_of).collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        author: EntityId::parse_as(IdKind::Account, author)?,
        created_at: now_rfc3339(),
        entries,
        message: options.message.clone(),
        parents: head.into_iter().collect(),
        provenance: options.provenance.clone(),
    };
    let has_provenance = options.provenance.is_some();
    let revision = manifest
        .revision_id()
        .map_err(|err| manifest_error(err, has_provenance))?;
    let body = serde_json::to_value(&manifest)
        .map_err(|err| ClientError::Protocol(format!("manifest does not serialize: {err}")))?;
    Ok(BuiltManifest { body, revision })
}

/// The core refuses a manifest with a provenance it cannot store, so its reason is about the
/// provenance when one was given.
fn manifest_error(err: CoreError, has_provenance: bool) -> ClientError {
    match err {
        CoreError::ManifestNotCanonical(reason) if has_provenance => {
            ClientError::Provenance(format!("the provenance cannot be stored: {reason}"))
        }
        other => ClientError::from(other),
    }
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
    signatures: Vec<CommitSignature>,
) -> Result<Digest> {
    let body = CommitBody {
        ref_name: ref_name(branch),
        expected_head: head,
        manifest: built.body,
        changes: Vec::new(),
        message: None,
        signatures,
    };
    let result = api::commit(http, repo, &body)
        .await
        .map_err(refuse_commit)?;
    if result.revision != built.revision {
        return Err(ClientError::Protocol(format!(
            "server committed {} but the manifest hashes to {}",
            result.revision, built.revision
        )));
    }
    Ok(result.revision)
}

/// Shown when the server refuses an unsigned commit without giving its own sentence.
const SIGNATURE_REQUIRED_FALLBACK: &str =
    "this organization takes only signed revisions on the default branch; push with a signing key";

/// A `409 ref-moved` becomes `RefMoved`, carrying the head the server names. A `403
/// signature-required` becomes `SignatureRequired`, with the server's sentence about what to do.
fn refuse_commit(err: ClientError) -> ClientError {
    match err {
        ClientError::Problem {
            status: 409,
            slug,
            detail,
            ..
        } if slug == "ref-moved" => ClientError::RefMoved {
            current: parse_current_head(&detail),
        },
        ClientError::Problem {
            status: 403,
            slug,
            detail,
            ..
        } if slug == "signature-required" => ClientError::SignatureRequired(if detail.is_empty() {
            SIGNATURE_REQUIRED_FALLBACK.to_owned()
        } else {
            detail
        }),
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
