// SPDX-License-Identifier: Apache-2.0
//! The web interface's form of a commit: tree changes and a message instead of a manifest.
//! The server applies the changes to the tree at `expected_head` and
//! builds an unsigned manifest with the caller as author, so a browser never has to build one.

use std::collections::BTreeMap;

use crate::auth::Principal;
use crate::commit::Reject;
use crate::history;
use crate::problem::ProblemKind;
use crate::state::AppState;
use kipu_core::manifest::{Entry, Manifest, Mode};
use kipu_core::wire::{Change, ChangeOp, CommitBody};
use kipu_core::{path::validate_path, timestamp, Algorithm, Digest};
use kipu_meta::Repo;

/// Most changes in one commit.
const MAX_CHANGES: usize = 10_000;
/// Longest commit message, in characters.
const MAX_MESSAGE_CHARS: usize = 2000;

/// A body with `changes` becomes a body with the manifest they produce; any other body is
/// returned as it is, after checking that it does not mix the two forms.
pub(crate) async fn resolve(
    state: &AppState,
    repo: &Repo,
    principal: &Principal,
    mut body: CommitBody,
) -> Result<CommitBody, Reject> {
    let has_manifest = !body.manifest.is_null();
    if has_manifest && !body.changes.is_empty() {
        return Err(invalid("Send a manifest or changes, not both."));
    }
    if body.changes.is_empty() {
        return if has_manifest {
            Ok(body)
        } else {
            Err(invalid("Send a manifest, or changes and a message."))
        };
    }
    let manifest = build(state, repo, principal, &body).await?;
    body.manifest = serde_json::to_value(&manifest)
        .map_err(|_| Reject::new(ProblemKind::Internal, "The manifest could not be built."))?;
    body.changes.clear();
    Ok(body)
}

fn invalid(detail: impl Into<String>) -> Reject {
    Reject::new(ProblemKind::InvalidRequest, detail)
}

async fn build(
    state: &AppState,
    repo: &Repo,
    principal: &Principal,
    body: &CommitBody,
) -> Result<Manifest, Reject> {
    if body.changes.len() > MAX_CHANGES {
        return Err(invalid(format!(
            "At most {MAX_CHANGES} changes per commit."
        )));
    }
    let message = checked_message(body.message.as_deref())?;
    let mut tree = head_tree(state, repo, body.expected_head).await?;
    for change in &body.changes {
        apply(state, repo, change, &mut tree).await?;
    }
    Ok(Manifest {
        format: 1,
        author: principal.account.id,
        created_at: timestamp::now_rfc3339(),
        entries: tree.into_values().collect(),
        message,
        parents: body.expected_head.into_iter().collect(),
        provenance: None,
    })
}

fn checked_message(message: Option<&str>) -> Result<String, Reject> {
    let text = message.map(str::trim).unwrap_or_default();
    if text.is_empty() {
        return Err(invalid("A commit message is required."));
    }
    if text.chars().count() > MAX_MESSAGE_CHARS {
        return Err(invalid(format!(
            "The commit message is longer than {MAX_MESSAGE_CHARS} characters."
        )));
    }
    Ok(text.to_owned())
}

/// The files at `head` by path, or nothing for a branch that does not exist yet.
async fn head_tree(
    state: &AppState,
    repo: &Repo,
    head: Option<Digest>,
) -> Result<BTreeMap<String, Entry>, Reject> {
    let Some(head) = head else {
        return Ok(BTreeMap::new());
    };
    let manifest = history::load_manifest(state.meta.as_ref(), repo.id, head)
        .await
        .map_err(|_| invalid("expected_head is not a revision of this model."))?;
    Ok(manifest
        .entries
        .into_iter()
        .map(|entry| (entry.path.clone(), entry))
        .collect())
}

async fn apply(
    state: &AppState,
    repo: &Repo,
    change: &Change,
    tree: &mut BTreeMap<String, Entry>,
) -> Result<(), Reject> {
    validate_path(&change.path).map_err(|err| invalid(format!("{}: {err}", change.path)))?;
    match change.op {
        ChangeOp::Delete => tree.remove(&change.path).map(|_| ()).ok_or_else(|| {
            invalid(format!(
                "{} does not exist, so it cannot be deleted.",
                change.path
            ))
        }),
        ChangeOp::Put => {
            let entry = put_entry(state, repo, change).await?;
            tree.insert(change.path.clone(), entry);
            Ok(())
        }
    }
}

/// The manifest entry for a `put`: the blob must be stored on the repository's backend, and its
/// recorded SHA-256 and size are used, never anything the client says about them.
async fn put_entry(state: &AppState, repo: &Repo, change: &Change) -> Result<Entry, Reject> {
    let hex = change
        .blake3
        .as_deref()
        .ok_or_else(|| invalid(format!("{}: a put needs a blake3.", change.path)))?;
    let blake3 = Digest::from_hex(Algorithm::Blake3, hex)
        .map_err(|_| invalid(format!("{}: blake3 is not a digest.", change.path)))?;
    let blob = state
        .meta
        .blob_on(blake3, &repo.storage_backend)
        .await
        .map_err(|_| Reject::new(ProblemKind::Internal, "The blob could not be looked up."))?
        .ok_or_else(|| {
            invalid(format!(
                "{}: upload the file before committing it.",
                change.path
            ))
        })?;
    let sha256 = blob
        .sha256
        .ok_or_else(|| invalid(format!("{}: the stored blob has no SHA-256.", change.path)))?;
    Ok(Entry {
        path: change.path.clone(),
        blake3,
        sha256,
        size: blob.size,
        mode: change.mode.unwrap_or(Mode::File),
    })
}
