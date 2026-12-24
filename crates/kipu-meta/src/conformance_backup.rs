// SPDX-License-Identifier: Apache-2.0
//! Backup checks that every store runs on the store it has been filled with.
//!
//! Restores into an empty database are tested beside each store, because the suite has only one
//! store to work with.

use crate::conformance::{check, ctx};
use crate::{BackupError, MetadataStore};

/// Runs the checks on a store that holds data.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let pending = store
        .pending_migrations()
        .await
        .map_err(ctx("pending migrations"))?;
    check(pending.is_empty(), "no migration is pending after migrate")?;
    let first = backup_bytes(store).await?;
    let second = backup_bytes(store).await?;
    check(
        after_header(&first) == after_header(&second),
        "two backups of one store hold the same lines",
    )?;
    let mut input: &[u8] = &first;
    let refused = store.read_backup(&mut input).await;
    check(
        matches!(refused, Err(BackupError::NotEmpty)),
        "a restore into a database with data is refused",
    )?;
    let after = backup_bytes(store).await?;
    check(
        after_header(&first) == after_header(&after),
        "a refused restore changes nothing",
    )?;
    Ok(())
}

async fn backup_bytes<S: MetadataStore>(store: &S) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    store
        .write_backup(&mut out)
        .await
        .map_err(|error| format!("write backup: {error}"))?;
    Ok(out)
}

/// The backup without its first line, which holds the time it was made.
fn after_header(bytes: &[u8]) -> &[u8] {
    match bytes.iter().position(|byte| *byte == b'\n') {
        Some(index) => &bytes[index + 1..],
        None => &[],
    }
}

/// Rows that the conformance suite does not insert: some tables it never fills, and some that only
/// a store method writes, when no check calls that method. Each statement copies its keys from rows
/// the suite has inserted, so it runs on a store filled by that suite.
#[cfg(test)]
pub(crate) const EXTRA_ROWS: &[&str] = &[
    "INSERT INTO org_invitations (org_id, account_id, role, invited_by, created_at) \
     SELECT o.id, a.id, 'member', a.id, '2026-12-15T10:11:00Z' FROM orgs o CROSS JOIN accounts a LIMIT 1",
    "INSERT INTO redirects (old_namespace, old_name, repo_id, created_at) \
     SELECT 'old-namespace', 'old-name', id, '2026-12-15T10:11:00Z' FROM repos LIMIT 1",
    "INSERT INTO signing_keys (id, owner_kind, owner_id, alg, public_key, fingerprint, created_at) \
     SELECT 'key_0001', 'account', id, 'ed25519', 'AAAA', 'SHA256:fixture', '2026-12-15T10:11:00Z' \
     FROM accounts LIMIT 1",
    "INSERT INTO signatures (repo_id, revision_id, key_id, alg, sig, state) \
     SELECT repo_id, id, 'key_0001', 'ed25519', 'c2ln', 'unknown_key' FROM revisions LIMIT 1",
];
