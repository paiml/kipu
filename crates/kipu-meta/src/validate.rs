// SPDX-License-Identifier: Apache-2.0
//! Input checks shared by every metadata store implementation.

use std::collections::HashSet;

use kipu_core::names::normalize_namespace;
use kipu_core::path::validate_path;
use kipu_core::{Algorithm, Digest, IdKind};

use crate::{CommitRequest, EntryRow, MetaError, Result};

const REF_PREFIXES: [&str; 2] = ["refs/heads/", "refs/tags/"];
const MODES: [&str; 2] = ["file", "exec"];

/// Case-fold a namespace handle, rejecting an empty one.
pub(crate) fn fold_handle(handle: &str) -> Result<String> {
    let folded = normalize_namespace(handle).map_err(|e| MetaError::Invalid(e.to_string()))?;
    if folded.is_empty() {
        return Err(MetaError::Invalid("handle is empty".to_owned()));
    }
    Ok(folded)
}

/// Reject an empty repository name.
pub(crate) fn require_repo_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(MetaError::Invalid("repository name is empty".to_owned()));
    }
    Ok(())
}

/// Reject a digest that does not use the expected algorithm.
pub(crate) fn require_algorithm(digest: &Digest, expected: Algorithm) -> Result<()> {
    if digest.algorithm() != expected {
        return Err(MetaError::Invalid(format!(
            "{digest} is not {}",
            expected.as_str()
        )));
    }
    Ok(())
}

/// Reject a reference name outside `refs/heads/` and `refs/tags/`.
pub(crate) fn check_ref_name(name: &str) -> Result<()> {
    let known = REF_PREFIXES
        .iter()
        .any(|p| name.len() > p.len() && name.starts_with(p));
    if !known {
        return Err(MetaError::Invalid(format!(
            "unsupported reference name {name}"
        )));
    }
    Ok(())
}

/// Check a commit request before any row is written.
pub(crate) fn validate_commit(req: &CommitRequest) -> Result<()> {
    check_ref_name(&req.ref_name)?;
    if req.repo_id.kind() != IdKind::Repo || req.author.kind() != IdKind::Account {
        return Err(MetaError::Invalid(
            "repository or author id has the wrong kind".to_owned(),
        ));
    }
    if Digest::blake3_of(&req.manifest_bytes) != req.revision_id {
        return Err(MetaError::Invalid(
            "revision id is not the BLAKE3 digest of the manifest".to_owned(),
        ));
    }
    check_entries(&req.entries)
}

/// Check each entry's path, mode and uniqueness.
fn check_entries(entries: &[EntryRow]) -> Result<()> {
    let mut seen = HashSet::with_capacity(entries.len());
    for entry in entries {
        check_entry(entry)?;
        if !seen.insert(entry.path.as_str()) {
            return Err(MetaError::Invalid(format!("duplicate path {}", entry.path)));
        }
    }
    Ok(())
}

/// Check a single entry.
fn check_entry(entry: &EntryRow) -> Result<()> {
    if entry.path.is_empty() {
        return Err(MetaError::Invalid("entry path is empty".to_owned()));
    }
    validate_path(&entry.path).map_err(|e| MetaError::Invalid(e.to_string()))?;
    if !MODES.contains(&entry.mode.as_str()) {
        return Err(MetaError::Invalid(format!("unknown mode {}", entry.mode)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use kipu_core::EntityId;

    use super::*;

    fn commit(manifest: &[u8], entries: Vec<EntryRow>) -> CommitRequest {
        CommitRequest {
            repo_id: EntityId::generate(IdKind::Repo),
            ref_name: "refs/heads/main".to_owned(),
            expected_head: None,
            revision_id: Digest::blake3_of(manifest),
            manifest_bytes: manifest.to_vec(),
            author: EntityId::generate(IdKind::Account),
            created_at: "2026-12-15T10:11:00Z".to_owned(),
            entries,
            signatures: Vec::new(),
        }
    }

    fn entry(path: &str, mode: &str) -> EntryRow {
        EntryRow {
            path: path.to_owned(),
            blake3: Digest::blake3_of(path.as_bytes()),
            size: 1,
            mode: mode.to_owned(),
        }
    }

    #[test]
    fn handles_are_folded_and_empty_is_rejected() {
        assert_eq!(fold_handle("AlIce").unwrap(), "alice");
        assert!(matches!(fold_handle(""), Err(MetaError::Invalid(_))));
    }

    #[test]
    fn only_refs_heads_and_tags_are_accepted() {
        assert!(check_ref_name("refs/heads/main").is_ok());
        assert!(check_ref_name("refs/tags/v1").is_ok());
        for bad in ["heads/main", "refs/heads/", "refs/remotes/origin", ""] {
            assert!(check_ref_name(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn valid_commit_passes() {
        assert!(validate_commit(&commit(b"{}", vec![entry("a.txt", "file")])).is_ok());
    }

    #[test]
    fn revision_id_must_match_manifest_bytes() {
        let mut req = commit(b"{}", vec![]);
        req.revision_id = Digest::blake3_of(b"other");
        assert!(validate_commit(&req).is_err());
    }

    #[test]
    fn wrong_id_kinds_are_refused() {
        let mut req = commit(b"{}", vec![]);
        req.repo_id = EntityId::generate(IdKind::Org);
        assert!(validate_commit(&req).is_err());
        let mut req = commit(b"{}", vec![]);
        req.author = EntityId::generate(IdKind::Repo);
        assert!(validate_commit(&req).is_err());
    }

    #[test]
    fn duplicate_empty_and_unknown_mode_entries_are_refused() {
        let dup = vec![entry("a", "file"), entry("a", "exec")];
        assert!(check_entries(&dup).is_err());
        assert!(check_entry(&entry("", "file")).is_err());
        assert!(check_entry(&entry("a", "symlink")).is_err());
        assert!(check_entry(&entry("a", "exec")).is_ok());
    }

    #[test]
    fn digest_algorithm_is_enforced() {
        assert!(require_algorithm(&Digest::blake3_of(b"x"), Algorithm::Blake3).is_ok());
        assert!(require_algorithm(&Digest::sha256_of(b"x"), Algorithm::Blake3).is_err());
    }
}
