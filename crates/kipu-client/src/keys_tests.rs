// SPDX-License-Identifier: Apache-2.0
//! Tests for signing keys: registration, revocation, signing of stored revisions, and pushes that
//! sign, carry provenance or are refused for their signature.

use std::path::Path;
use std::sync::Arc;

use kipu_core::manifest::{Manifest, Mode};
use kipu_core::signing::{PublicKey, SecretKey};
use kipu_core::Digest;
use serde_json::{json, Value};

use crate::mock_fixtures::{assert_problem, write_files, Fixture};
use crate::mock_keys::{register, test_key};
use crate::push::{PushOptions, PushReport};
use crate::ClientError;

/// Push options with a message and nothing else set.
fn plain() -> PushOptions {
    PushOptions {
        message: "keys test".to_owned(),
        ..PushOptions::default()
    }
}

/// Push options that sign with the key of `seed`.
fn signed(seed: u8) -> PushOptions {
    PushOptions {
        signing_key: Some(Arc::new(test_key(seed))),
        ..plain()
    }
}

async fn push_with(
    fx: &Fixture,
    dir: &Path,
    options: &PushOptions,
) -> Result<PushReport, ClientError> {
    fx.client().push("alice", "model", dir, options).await
}

/// Commits, part uploads and negotiations the mock has seen so far.
fn writes(fx: &Fixture) -> usize {
    fx.mock.count(|line| {
        line.contains("/preupload") || line.starts_with("PUT ") || line.ends_with("/commit")
    })
}

/// The detail of a problem answer, or a panic when the error is not one.
fn detail_of(err: ClientError) -> String {
    match err {
        ClientError::Problem { detail, .. } => detail,
        other => panic!("expected a problem, got {other:?}"),
    }
}

#[tokio::test]
async fn an_account_key_is_registered_listed_and_revoked() {
    let fx = Fixture::new().await;
    let info = register(&fx, &test_key(1)).await;
    let client = fx.client();

    let listed = client.list_keys().await.expect("list");
    assert_eq!(listed.keys, vec![info.clone()]);
    assert_eq!(info.fingerprint, test_key(1).public().fingerprint());

    client.revoke_key(&info.id).await.expect("revoke");
    let listed = client.list_keys().await.expect("list again");
    assert!(
        listed.keys[0].revoked_at.is_some(),
        "revoked keys stay listed"
    );
}

#[tokio::test]
async fn a_private_key_or_junk_is_refused_with_the_sentence_of_the_core() {
    let fx = Fixture::new().await;
    let client = fx.client();

    let junk = client
        .add_key("laptop", "not a key")
        .await
        .expect_err("junk");
    assert_problem(junk, 400, "invalid-request");

    let private = test_key(2).to_pem();
    let err = client
        .add_key("laptop", &private)
        .await
        .expect_err("a private key");
    assert!(detail_of(err).contains("private key"));
}

#[tokio::test]
async fn a_name_outside_the_limits_is_refused() {
    let fx = Fixture::new().await;
    let public = test_key(3).public().to_base64();
    let client = fx.client();

    let empty = client.add_key("", &public).await.expect_err("empty name");
    assert_problem(empty, 400, "invalid-request");
    let control = client
        .add_key("bad\u{7}name", &public)
        .await
        .expect_err("control character");
    assert_problem(control, 400, "invalid-request");
}

#[tokio::test]
async fn the_same_key_twice_is_a_name_taken_problem() {
    let fx = Fixture::new().await;
    register(&fx, &test_key(4)).await;
    let public = test_key(4).public().to_base64();

    let err = fx
        .client()
        .add_key("again", &public)
        .await
        .expect_err("already registered");

    assert_problem(err, 409, "name-taken");
}

#[tokio::test]
async fn organization_keys_are_added_listed_and_revoked() {
    let fx = Fixture::new().await;
    let client = fx.client();
    let public = test_key(5).public().to_base64();

    let info = client
        .add_org_key("acme", "build box", &public)
        .await
        .expect("add");
    let listed = client.list_org_keys("acme").await.expect("list");
    assert_eq!(listed.keys, vec![info.clone()]);

    client
        .revoke_org_key("acme", &info.id)
        .await
        .expect("revoke");
    let listed = client.list_org_keys("acme").await.expect("list again");
    assert!(listed.keys[0].revoked_at.is_some());
}

#[tokio::test]
async fn sign_revision_stores_a_signature_that_verifies_for_the_revision() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[("a.txt", b"x", Mode::File)]);
    let key = test_key(6);
    let info = register(&fx, &key).await;

    let list = fx
        .client()
        .sign_revision("alice", "model", "main", &key)
        .await
        .expect("sign");

    assert_eq!(list.revision, revision);
    assert_eq!(list.signatures.len(), 1);
    let signature = &list.signatures[0];
    assert_eq!(signature.state, "verified");
    assert_eq!(signature.key_id, info.id);
    assert_eq!(signature.key_name.as_deref(), Some("laptop"));
}

#[tokio::test]
async fn a_signed_push_carries_a_signature_that_holds_for_the_revision() {
    let fx = Fixture::new().await;
    let key = test_key(7);
    let info = register(&fx, &key).await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"signed")]);

    let report = push_with(&fx, work.path(), &signed(7)).await.expect("push");

    let stored = fx
        .mock
        .with(|state| state.keys.signatures.get(&report.revision).cloned())
        .expect("the commit recorded its signatures");
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].key_id.to_string(), info.id);
    let public = PublicKey::parse(&info.public_key).expect("public key");
    assert!(public.signed(&report.revision, &stored[0].sig));
    assert!(!public.signed(&Digest::blake3_of(b"another revision"), &stored[0].sig));
}

#[tokio::test]
async fn a_key_that_is_not_registered_fails_before_anything_is_uploaded() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"unsent")]);

    let err = push_with(&fx, work.path(), &signed(8))
        .await
        .expect_err("the key is not registered");

    match &err {
        ClientError::UnregisteredKey { fingerprint } => {
            assert_eq!(*fingerprint, test_key(8).public().fingerprint());
        }
        other => panic!("expected UnregisteredKey, got {other:?}"),
    }
    assert!(err.to_string().contains("kipu key add"));
    assert_eq!(writes(&fx), 0, "no negotiation, part or commit was sent");
}

#[tokio::test]
async fn provenance_is_stored_in_the_manifest_and_is_part_of_the_revision_id() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"with provenance")]);
    let provenance = json!({"builder": "kipu-train 1.2", "base_models": ["acme/base@main"]});
    let options = PushOptions {
        provenance: Some(provenance.clone()),
        ..plain()
    };

    let report = push_with(&fx, work.path(), &options).await.expect("push");

    let recorded = fx
        .mock
        .with(|state| state.keys.manifests.get(&report.revision).cloned())
        .expect("the commit recorded its manifest");
    assert_eq!(recorded["provenance"], provenance);
    let mut without: Value = recorded;
    without
        .as_object_mut()
        .expect("a manifest is an object")
        .remove("provenance");
    let bare = Manifest::from_value(without)
        .expect("a manifest")
        .revision_id()
        .expect("an id");
    assert_ne!(bare, report.revision, "the provenance changes the id");
}

#[tokio::test]
async fn a_provenance_over_the_limit_is_refused_before_upload_with_a_clear_message() {
    let fx = Fixture::new().await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"big")]);
    let options = PushOptions {
        provenance: Some(json!({ "notes": "x".repeat(70_000) })),
        ..plain()
    };

    let err = push_with(&fx, work.path(), &options)
        .await
        .expect_err("too large");

    match &err {
        ClientError::Provenance(text) => {
            assert!(text.contains("the limit is 65536"), "got {text}");
        }
        other => panic!("expected Provenance, got {other:?}"),
    }
    assert_eq!(writes(&fx), 0, "nothing was uploaded");
}

#[tokio::test]
async fn an_unchanged_tree_with_a_signing_key_makes_no_commit() {
    let fx = Fixture::new().await;
    register(&fx, &test_key(9)).await;
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"same")]);
    let first = push_with(&fx, work.path(), &signed(9))
        .await
        .expect("first push");

    let again = push_with(&fx, work.path(), &signed(9))
        .await
        .expect("second push");

    assert!(again.unchanged);
    assert_eq!(again.revision, first.revision);
    assert_eq!(fx.mock.count(|line| line.ends_with("/commit")), 1);
}

#[tokio::test]
async fn a_branch_that_requires_signatures_refuses_an_unsigned_push_readably() {
    let fx = Fixture::new().await;
    fx.mock.with(|state| state.keys.require_signed = true);
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"unsigned")]);

    let err = push_with(&fx, work.path(), &plain())
        .await
        .expect_err("the branch takes only signed revisions");

    match &err {
        ClientError::SignatureRequired(text) => assert!(text.contains("kipu push --sign-key")),
        other => panic!("expected SignatureRequired, got {other:?}"),
    }
    assert!(err
        .to_string()
        .starts_with("This organization takes only signed"));
}

#[tokio::test]
async fn a_signed_push_passes_a_branch_that_requires_signatures() {
    let fx = Fixture::new().await;
    register(&fx, &test_key(10)).await;
    fx.mock.with(|state| state.keys.require_signed = true);
    let work = tempfile::tempdir().expect("work dir");
    write_files(work.path(), &[("a.txt", b"signed")]);

    let report = push_with(&fx, work.path(), &signed(10))
        .await
        .expect("the signed push is accepted");

    assert!(!report.unchanged);
}

#[test]
fn push_options_debug_shows_the_fingerprint_and_never_the_secret() {
    let options = signed(11);
    let shown = format!("{options:?}");
    let fingerprint = test_key(11).public().fingerprint();
    assert!(shown.contains(&fingerprint), "got {shown}");
    assert!(!shown.contains(&test_key(11).to_pem()));
}

#[test]
fn push_options_with_the_same_public_key_compare_equal() {
    let secret: SecretKey = test_key(12);
    let a = PushOptions {
        signing_key: Some(Arc::new(secret)),
        ..plain()
    };
    assert_eq!(a, a.clone());
    assert_ne!(a, plain(), "a signed push is not an unsigned one");
    assert_eq!(a, signed(12));
}
