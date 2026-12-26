// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for signing keys and signatures. Called from `run_conformance`.

use kipu_core::signing::{PublicKey, SecretKey};
use kipu_core::{Digest, EntityId, IdKind};

use crate::conformance::{check, ctx, new_account, new_repo, request, stage, CREATED_AT, MAIN};
use crate::{KeyOwner, MetaError, MetadataStore, NewSignature};

const LATER: &str = "2026-12-17T10:00:00Z";

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    let account = store
        .create_account(new_account("signer"))
        .await
        .map_err(ctx("create the signer"))?
        .id;
    let other = store
        .create_account(new_account("signer-two"))
        .await
        .map_err(ctx("create the other signer"))?
        .id;
    keys_belong_to_their_owner(store, account, other).await?;
    signatures_follow_their_revision(store, account).await?;
    revisions_are_found_by_prefix(store).await
}

fn public(seed: u8) -> PublicKey {
    SecretKey::from_seed(&[seed; 32]).public()
}

async fn keys_belong_to_their_owner<S: MetadataStore>(
    store: &S,
    account: EntityId,
    other: EntityId,
) -> Result<(), String> {
    let owner = KeyOwner::Account(account);
    let key = store
        .add_signing_key(owner, "laptop", public(1), CREATED_AT)
        .await
        .map_err(ctx("add a key"))?;
    let found = store
        .get_signing_key(key.id)
        .await
        .map_err(ctx("get a key"))?;
    check(found.as_ref() == Some(&key), "a key reads back as written")?;
    let again = store
        .add_signing_key(owner, "again", public(1), CREATED_AT)
        .await;
    check(
        matches!(again, Err(MetaError::NameTaken)),
        "an owner registers a key once",
    )?;
    let elsewhere = KeyOwner::Account(other);
    store
        .add_signing_key(elsewhere, "same key", public(1), CREATED_AT)
        .await
        .map_err(ctx("another owner may register the same key"))?;
    let stolen = store
        .revoke_signing_key(elsewhere, key.id, LATER)
        .await
        .map_err(ctx("revoke as another owner"))?;
    check(!stolen, "only the owner revokes a key")?;
    let revoke = || store.revoke_signing_key(owner, key.id, LATER);
    check(
        revoke().await.map_err(ctx("revoke"))?,
        "the owner revokes a key",
    )?;
    check(
        !revoke().await.map_err(ctx("revoke again"))?,
        "a key is revoked once",
    )?;
    let listed = store
        .list_signing_keys(owner)
        .await
        .map_err(ctx("list keys"))?;
    check(
        listed.len() == 1 && listed[0].revoked_at.as_deref() == Some(LATER),
        "a revoked key stays listed",
    )
}

async fn signatures_follow_their_revision<S: MetadataStore>(
    store: &S,
    account: EntityId,
) -> Result<(), String> {
    let repo = store
        .create_repo(new_repo("signer", "signed"))
        .await
        .map_err(ctx("create the signed repository"))?
        .id;
    let key = store
        .add_signing_key(KeyOwner::Account(account), "ci", public(2), CREATED_AT)
        .await
        .map_err(ctx("add the signing key"))?;
    let entry = stage(store, "a.bin", b"signed bytes").await?;
    let mut commit = request(repo, MAIN, None, "signed", account, vec![entry]);
    let revision = commit.revision_id;
    let signed = NewSignature {
        key_id: key.id,
        sig: SecretKey::from_seed(&[2; 32]).sign(&revision),
    };
    commit.signatures = vec![signed.clone()];
    store
        .commit_revision(commit)
        .await
        .map_err(ctx("commit with a signature"))?;
    let unknown = NewSignature {
        key_id: EntityId::generate(IdKind::Key),
        sig: signed.sig.clone(),
    };
    store
        .add_signatures(repo, revision, &[unknown.clone(), signed.clone()])
        .await
        .map_err(ctx("add signatures later"))?;
    let absent = Digest::blake3_of(b"no such revision");
    let refused = store.add_signatures(repo, absent, &[unknown]).await;
    check(
        matches!(refused, Err(MetaError::NotFound)),
        "a signature needs a revision",
    )?;
    let listed = store
        .list_signatures(repo, &[revision, absent])
        .await
        .map_err(ctx("list signatures"))?;
    let known = listed.iter().filter(|s| s.key.as_ref() == Some(&key));
    check(
        listed.len() == 2 && known.count() == 1,
        "each signature is listed once, with its key when that is registered",
    )
}

/// Looks at the revision that the signature checks made: a short id finds it, and its files name
/// the SHA-256 that was recorded for them.
async fn revisions_are_found_by_prefix<S: MetadataStore>(store: &S) -> Result<(), String> {
    let repo = store
        .get_repo("signer", "signed")
        .await
        .map_err(ctx("get the signed repository"))?
        .ok_or("the signed repository is missing")?
        .id;
    let revision = store
        .get_ref(repo, MAIN)
        .await
        .map_err(ctx("read the head"))?
        .ok_or("the head is missing")?;
    let hex = revision.hex();
    let odd = format!("{}%", &hex[..39]);
    for (text, found) in [
        (&hex[..40], true),
        (hex.as_str(), true),
        (&hex[..39], false),
        (odd.as_str(), false),
        (&"0".repeat(40), false),
    ] {
        let got = store
            .revision_by_prefix(repo, text)
            .await
            .map_err(ctx("find a revision by prefix"))?;
        check(
            got == found.then_some(revision),
            "at least 40 digits find a revision, and nothing else does",
        )?;
    }
    let sums = store
        .revision_sha256s(repo, revision)
        .await
        .map_err(ctx("read the SHA-256 digests"))?;
    check(
        sums.get(&Digest::blake3_of(b"signed bytes")) == Some(&Digest::sha256_of(b"signed bytes")),
        "files name their SHA-256",
    )
}
