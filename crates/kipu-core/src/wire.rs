// SPDX-License-Identifier: Apache-2.0
//! Request and response bodies of the v1 JSON API.
//!
//! These types are the contract between the server and `kipu-client`, so they live here and
//! nowhere else. Digests inside file declarations and tree entries are bare hex because the key
//! names the algorithm; digests that name a revision or a reference target use the prefixed form.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::Digest;
use crate::manifest::{bare_blake3, bare_sha256, Mode, Signature};

/// Request header that carries the protocol major version a client speaks.
pub const PROTOCOL_HEADER: &str = "kipu-protocol";
/// The protocol major version of this build.
pub const PROTOCOL_VERSION: u32 = 1;
/// Size of every upload part except the last, in bytes (32 MiB).
pub const PART_SIZE: u64 = 32 * 1024 * 1024;

/// `POST /api/v1/models`: create a model repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateModelRequest {
    /// Owning namespace. Must be the caller's own handle until organizations exist.
    pub namespace: String,
    /// Repository name.
    pub name: String,
    /// Visibility keyword: `public`, `view_only`, `internal` or `private`. The default of the
    /// instance applies when it is absent.
    #[serde(default)]
    pub visibility: Option<String>,
    /// Storage backend name from the server configuration. The server default applies when
    /// omitted, and the key is left out of the JSON when `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<String>,
}

/// A repository as listed and returned by `GET` and `POST /api/v1/models`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSummary {
    /// Owning namespace.
    pub namespace: String,
    /// Repository name.
    pub name: String,
    /// Visibility keyword.
    pub visibility: String,
    /// Branch that clients use when none is named.
    pub default_branch: String,
    /// Revision at the head of the default branch, when it has one.
    pub head: Option<Digest>,
    /// Creation time of that revision. Absent when nothing was pushed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// Bytes of the files of that revision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
}

/// `GET /api/v1/models`: one page of repositories the caller may see.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelList {
    /// The repositories of this page, by namespace and name unless another order was asked for.
    pub models: Vec<ModelSummary>,
    /// Cursor for the next page, `null` on the last.
    pub next_cursor: Option<String>,
    /// How many repositories match on all pages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
}

/// `GET /api/v1/whoami`: the account behind the credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoAmI {
    /// Account id.
    pub id: String,
    /// Handle, which is also the account's namespace.
    pub handle: String,
    /// Whether the account administers the instance.
    pub instance_admin: bool,
}

/// One file a client wants to push, as declared in a preupload request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDecl {
    /// Repository path.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// BLAKE3 of the bytes, bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// SHA-256 of the bytes, bare hex.
    #[serde(with = "bare_sha256")]
    pub sha256: Digest,
}

/// `POST .../preupload` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreuploadRequest {
    /// The files whose blobs the client wants to be sure the server holds.
    pub files: Vec<FileDecl>,
}

/// How a missing blob is transferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferMode {
    /// The blob fits in one part.
    Single,
    /// The blob is split into parts of `part_size` bytes.
    Multipart,
}

/// One blob the server lacks, with the session that receives it.
///
/// Each missing blob has its own upload session, so a part URL identifies the blob it belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingBlob {
    /// Upload session id, with the `up_` prefix.
    pub upload_id: String,
    /// BLAKE3 of the blob, bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// Size in bytes.
    pub size: u64,
    /// `single` or `multipart`.
    pub mode: TransferMode,
    /// Size of every part but the last.
    pub part_size: u64,
    /// Number of parts, at least 1 (an empty blob is one empty part).
    pub parts: u32,
    /// Parts already stored, so an interrupted push resumes. Ascending, 1-based.
    pub received: Vec<u32>,
    /// Path to `PUT` each part to, with `{n}` standing for the part number.
    pub part_url: String,
    /// Path to `POST` the digests to once every part is stored.
    pub complete_url: String,
    /// Always `false` for backends without presigned URLs.
    pub presigned: bool,
}

/// `POST .../preupload` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreuploadResponse {
    /// When the sessions in `missing` expire, RFC 3339 UTC.
    pub expires_at: String,
    /// Digests the server already holds, prefixed.
    pub present: Vec<Digest>,
    /// Blobs to upload.
    pub missing: Vec<MissingBlob>,
}

/// `POST {complete_url}` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompleteRequest {
    /// BLAKE3 of the whole blob, bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// SHA-256 of the whole blob, bare hex.
    #[serde(with = "bare_sha256")]
    pub sha256: Digest,
}

/// `POST {complete_url}` response body, status 201.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompleteResponse {
    /// BLAKE3 of the stored blob, bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// Size in bytes.
    pub size: u64,
}

/// The kind of one tree change in a web commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeOp {
    /// Add a file or replace the one at the path.
    Put,
    /// Remove the file at the path.
    Delete,
}

/// One change to the tree of the current head, sent instead of a manifest by the web interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// `put` or `delete`.
    pub op: ChangeOp,
    /// Repository path.
    pub path: String,
    /// BLAKE3 of the file, bare hex. Required for `put`, absent for `delete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// Mode of a `put` file; `file` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
}

/// `POST .../commit` request body: either a client-built `manifest`, or `changes` and a `message`
/// from which the server builds an unsigned manifest with the caller as author.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommitBody {
    /// Reference to move, `refs/heads/...`.
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// Head the client last saw, `null` to create the reference.
    pub expected_head: Option<Digest>,
    /// The manifest object of the new revision; `null` or absent when `changes` is used.
    #[serde(default)]
    pub manifest: Value,
    /// Tree changes for the server to apply to the tree at `expected_head`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<Change>,
    /// Commit message for a `changes` commit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Detached signatures over the revision id. A `changes` commit has none, because its id is not
    /// known to the client.
    #[serde(default)]
    pub signatures: Vec<Signature>,
}

/// `POST .../commit` response body, status 201.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitResult {
    /// Id of the new revision.
    pub revision: Digest,
    /// The reference that moved.
    #[serde(rename = "ref")]
    pub ref_name: String,
    /// The head before the commit.
    pub previous: Option<Digest>,
}

/// The commit that last changed a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCommit {
    /// Revision id.
    pub revision: Digest,
    /// Commit message.
    pub message: String,
    /// Commit time, RFC 3339 UTC.
    pub at: String,
}

/// One file in a tree listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    /// Repository path.
    pub path: String,
    /// Size in bytes.
    pub size: u64,
    /// `file` or `exec`.
    pub mode: Mode,
    /// BLAKE3 of the bytes, bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// `present` or `purged`.
    pub state: String,
    /// The latest commit that changed this path, when it is within the history searched.
    pub last_commit: Option<LastCommit>,
}

/// `GET .../tree/{revision}` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeResponse {
    /// The revision that was resolved.
    pub revision: Digest,
    /// Every file of the revision, ordered by path.
    pub entries: Vec<TreeEntry>,
    /// Always `null`: a tree is returned whole.
    pub next_cursor: Option<String>,
}

/// One reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefInfo {
    /// Full name, `refs/heads/main`.
    pub name: String,
    /// Revision it points at.
    pub revision: Digest,
    /// Last move, RFC 3339 UTC.
    pub updated_at: String,
}

/// `GET .../refs` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefsResponse {
    /// Branches and tags, ordered by name.
    pub refs: Vec<RefInfo>,
}

/// One revision in a history listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfo {
    /// Revision id.
    pub revision: Digest,
    /// Commit message.
    pub message: String,
    /// Author's account id.
    pub author: String,
    /// Commit time, RFC 3339 UTC.
    pub at: String,
    /// Parent revisions, first parent first.
    pub parents: Vec<Digest>,
}

/// `GET .../commits` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitsResponse {
    /// Revisions, newest first along first parents.
    pub commits: Vec<CommitInfo>,
    /// Revision to pass as `cursor` for the next page, `null` on the last.
    pub next_cursor: Option<String>,
}

/// `POST .../refs` request body: create a tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRefRequest {
    /// Full name, `refs/tags/...`.
    pub name: String,
    /// Revision the tag points at, prefixed. A tag never moves.
    pub revision: Digest,
}

/// `PATCH /api/v1/models/{ns}/{name}` request body; absent fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateModelRequest {
    /// New visibility keyword: `public`, `view_only`, `internal` or `private`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visibility: Option<String>,
}

/// `DELETE` and `POST .../restore` response body: where the repository is in its lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleResponse {
    /// Owning namespace.
    pub namespace: String,
    /// Repository name.
    pub name: String,
    /// `active` or `soft_deleted`.
    pub state: String,
    /// When it was deleted, RFC 3339 UTC, while soft-deleted.
    pub deleted_at: Option<String>,
    /// Last moment it can be restored, RFC 3339 UTC, while soft-deleted.
    pub restorable_until: Option<String>,
}

/// `GET /api/v1/deleted-models` response body: soft-deleted repositories the caller may restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeletedModels {
    /// Soft-deleted repositories, ordered by namespace and name.
    pub models: Vec<LifecycleResponse>,
}

/// `POST .../purge` request body: permanently remove the bytes of one file.
///
/// The file is named by `path` (in `revision`, default the default branch) or by `blake3`.
/// Without `confirm` nothing is removed and the response lists what would be affected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeRequest {
    /// Repository path of the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Revision to look `path` up in; the default branch when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// BLAKE3 of the blob, bare hex, instead of `path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    /// Why the bytes are removed; recorded in the audit log and the tombstone.
    pub reason: String,
    /// `true` to remove the bytes; `false` to preview.
    #[serde(default)]
    pub confirm: bool,
}

/// `POST .../purge` response body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeResponse {
    /// BLAKE3 of the blob, bare hex.
    #[serde(with = "bare_blake3")]
    pub blake3: Digest,
    /// Size of the blob in bytes.
    pub size: u64,
    /// `namespace/name` of every repository whose revisions list the blob.
    pub repositories: Vec<String>,
    /// How many further repositories hold the blob that the caller may not see, by name.
    pub hidden_repositories: u32,
    /// Whether the bytes were removed by this request.
    pub purged: bool,
}

#[cfg(test)]
mod tests;
