// SPDX-License-Identifier: Apache-2.0
//! Reading history: resolving a branch, tag or revision id, loading manifests, walking first
//! parents, and finding the commit that last changed each file.

use std::collections::HashMap;

use kipu_core::manifest::{Manifest, Mode};
use kipu_core::wire::LastCommit;
use kipu_core::{Digest, EntityId};
use kipu_meta::{MetadataStore, Repo};

/// How many revisions are searched for the last commit of each file.
const ATTRIBUTION_DEPTH: usize = 50;
/// Reference prefixes tried, in order, for a name that is not a revision id.
const REF_PREFIXES: [&str; 2] = ["refs/heads/", "refs/tags/"];

/// Why history could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HistoryError {
    /// No such branch, tag or revision in this repository.
    NotFound,
    /// The store failed or holds a manifest that cannot be read.
    Internal,
}

impl From<kipu_meta::MetaError> for HistoryError {
    fn from(err: kipu_meta::MetaError) -> Self {
        tracing::error!(error = %err, "reading history failed");
        Self::Internal
    }
}

/// A revision id, or a branch or tag name, as a revision id of this repository.
pub(crate) async fn resolve_revision(
    meta: &dyn MetadataStore,
    repo: &Repo,
    spec: &str,
) -> Result<Digest, HistoryError> {
    if let Ok(digest) = spec.parse::<Digest>() {
        let known = meta.get_revision(repo.id, digest).await?;
        return known.map(|r| r.id).ok_or(HistoryError::NotFound);
    }
    for prefix in REF_PREFIXES {
        if let Some(found) = meta.get_ref(repo.id, &format!("{prefix}{spec}")).await? {
            return Ok(found);
        }
    }
    Err(HistoryError::NotFound)
}

/// A revision's manifest with its author and time as stored.
pub(crate) async fn load_manifest(
    meta: &dyn MetadataStore,
    repo_id: EntityId,
    revision: Digest,
) -> Result<Manifest, HistoryError> {
    let record = meta
        .get_revision(repo_id, revision)
        .await?
        .ok_or(HistoryError::NotFound)?;
    Manifest::from_canonical_bytes(&record.manifest_bytes).map_err(|err| {
        tracing::error!(error = %err, %revision, "a stored manifest cannot be read");
        HistoryError::Internal
    })
}

/// Up to `limit` revisions from `start` along first parents, newest first.
pub(crate) async fn walk(
    meta: &dyn MetadataStore,
    repo_id: EntityId,
    start: Digest,
    limit: usize,
) -> Result<Vec<(Digest, Manifest)>, HistoryError> {
    let mut chain = Vec::new();
    let mut next = Some(start);
    while let Some(id) = next.filter(|_| chain.len() < limit) {
        let manifest = load_manifest(meta, repo_id, id).await?;
        next = manifest.parents.first().copied();
        chain.push((id, manifest));
    }
    Ok(chain)
}

/// The latest commit that changed each path of `head`, within the first
/// [`ATTRIBUTION_DEPTH`] revisions. A path changed before that is left out.
pub(crate) async fn last_commits(
    meta: &dyn MetadataStore,
    repo_id: EntityId,
    head: Digest,
) -> Result<HashMap<String, LastCommit>, HistoryError> {
    let chain = walk(meta, repo_id, head, ATTRIBUTION_DEPTH + 1).await?;
    Ok(attribute(&chain))
}

/// What identifies a file's content and mode in a manifest, by path.
type Index<'a> = HashMap<&'a str, (Digest, Mode)>;

fn index(manifest: &Manifest) -> Index<'_> {
    manifest
        .entries
        .iter()
        .map(|e| (e.path.as_str(), (e.blake3, e.mode)))
        .collect()
}

/// Attribute each path of the newest manifest to the first revision, walking back, whose entry
/// for it differs from its parent's. The oldest revision of a complete history owns what is left.
fn attribute(chain: &[(Digest, Manifest)]) -> HashMap<String, LastCommit> {
    let mut found = HashMap::new();
    let Some((_, newest)) = chain.first() else {
        return found;
    };
    let mut remaining: Vec<&str> = newest.entries.iter().map(|e| e.path.as_str()).collect();
    for (at, (id, manifest)) in chain.iter().enumerate().take(ATTRIBUTION_DEPTH) {
        let parent = chain.get(at + 1).map(|(_, m)| index(m));
        let is_root = manifest.parents.is_empty();
        if parent.is_none() && !is_root {
            break;
        }
        let now = index(manifest);
        remaining.retain(|path| {
            let changed = is_root || parent.as_ref().is_none_or(|b| b.get(path) != now.get(path));
            if changed {
                found.insert((*path).to_owned(), last_commit_of(*id, manifest));
            }
            !changed
        });
    }
    found
}

fn last_commit_of(id: Digest, manifest: &Manifest) -> LastCommit {
    LastCommit {
        revision: id,
        message: manifest.message.clone(),
        at: manifest.created_at.clone(),
    }
}
