// SPDX-License-Identifier: Apache-2.0
//! Attacks on the trust feature (signatures, signing keys, the organization policy and
//! provenance), sent through the real router. Each test tries to get something the feature must
//! refuse, or to learn something it must hide. A failing test is a hole: its message says what
//! the server answered.

use axum::http::StatusCode;
use kipu_core::signing::SecretKey;
use kipu_core::{timestamp, Digest, EntityId, OrgRole};
use kipu_meta::{KeyOwner, OrgProfile};
use serde_json::{json, Value};

use crate::access_tests::{account, create_in, join, put_access, world, World};
use crate::auth_tests::make_token;
use crate::browser_tests::{browser, page, post_form};
use crate::lifecycle_tests::is_problem;
use crate::signatures_tests::{
    register, send_commit, set_policy, sign_later, signatures_of, signatures_over, stage, states,
    tag, without_request_id, Commit, MAIN, MODEL,
};
use crate::tests::Fixture;
use crate::transfer_tests::{api, call, FAR_FUTURE};

const FEATURE: &str = "refs/heads/feature";
const KEY_SCOPE: &str = "tokens:manage";
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// The order of the Ed25519 group, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// Revoke the key `key` of the account `owner`.
async fn revoke(fx: &Fixture, owner: EntityId, key: EntityId) {
    let now = timestamp::now_rfc3339();
    let done = fx
        .state
        .meta
        .revoke_signing_key(KeyOwner::Account(owner), key, &now)
        .await
        .unwrap();
    assert!(done, "the key was not revoked");
}

/// A token of `owner` that may manage its signing keys.
async fn keyer(fx: &Fixture, owner: EntityId) -> String {
    make_token(fx, &owner.to_string(), &[KEY_SCOPE], FAR_FUTURE).await
}

/// Stage the file of `commit` and send its body. Returns the status, the answer and the revision.
async fn submit(fx: &Fixture, token: &str, commit: &Commit<'_>) -> (StatusCode, Value, Digest) {
    stage(fx, token, commit.repo, commit.data).await;
    let (body, revision) = commit.body();
    let (status, value) = send_commit(fx, token, commit.repo, &body).await;
    (status, value, revision)
}

/// Make `handle` a maintainer of `acme` with write access to `acme/model`.
async fn writer(w: &World, handle: &str) -> (EntityId, String) {
    let (id, token) = account(&w.fx, handle).await;
    join(&w.fx, "acme", id, OrgRole::Maintainer, w.ada_id).await;
    let (status, value) =
        put_access(&w.fx, &w.ada, ("acme", MODEL), ("account", handle), "write").await;
    assert!(status.is_success(), "{status} {value}");
    (id, token)
}

/// Create `acme/model` as the owner of `acme`.
async fn acme_model(w: &World) {
    let status = create_in(&w.fx, &w.ada, "acme", MODEL, "public").await;
    assert_eq!(status, StatusCode::CREATED);
}

/// Assert that `value` is the signature refusal, with the status 403.
fn assert_signature_required(status: StatusCode, value: &Value) {
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert!(is_problem(value, "signature-required"), "{value}");
}

/// Standard base64 with padding.
fn b64_encode(bytes: &[u8]) -> String {
    bytes
        .chunks(3)
        .flat_map(|chunk| {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
            (0..4).map(move |i| {
                if i <= chunk.len() {
                    ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char
                } else {
                    '='
                }
            })
        })
        .collect()
}

/// The bytes of standard base64 text, up to the padding.
fn b64_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes().take_while(|c| *c != b'=') {
        let value = u32::try_from(ALPHABET.iter().position(|a| *a == c).unwrap()).unwrap();
        acc = (acc << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).unwrap());
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// The same signature with its scalar half replaced by S + L. It is not canonical, and a
/// verifier that does not check the scalar still accepts it.
fn malleable(sig: &str) -> String {
    let mut bytes = b64_decode(sig);
    let mut carry = 0u16;
    for (i, order) in ORDER.iter().enumerate() {
        let sum = u16::from(bytes[32 + i]) + u16::from(*order) + carry;
        bytes[32 + i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    b64_encode(&bytes)
}

#[tokio::test]
async fn a_key_of_someone_else_never_makes_a_revision_verified() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let (bob_id, _) = account(&w.fx, "bob").await;
    let bobs = register(&w.fx, KeyOwner::Account(bob_id), 10, "bob-key").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&bobs);
    let (status, value, rev) = submit(&w.fx, &w.ada, &commit).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let (_, list) = signatures_of(&w.fx, None, ("ada", "mine"), &rev.to_string()).await;
    assert!(
        !states(&list).contains(&"verified".to_owned()),
        "a foreign key made a revision verified: {list}"
    );
    assert!(
        list["signatures"][0]["key_name"].is_null(),
        "the name of a foreign key is shown: {list}"
    );
}

#[tokio::test]
async fn the_policy_refuses_a_default_branch_revision_signed_only_by_foreign_keys() {
    let w = world().await;
    acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let (bob_id, _) = account(&w.fx, "bob").await;
    let bobs = register(&w.fx, KeyOwner::Account(bob_id), 11, "bob-key").await;
    let globex =
        w.fx.state
            .meta
            .create_org("globex", OrgProfile::named("Globex"), bob_id)
            .await
            .unwrap();
    let theirs = register(&w.fx, KeyOwner::Org(globex.id), 12, "globex-key").await;
    for signer in [&bobs, &theirs] {
        let commit = Commit::new(("acme", MODEL), w.ada_id, b"abc").signed_by(signer);
        let (status, value, _) = submit(&w.fx, &w.ada, &commit).await;
        assert_signature_required(status, &value);
    }
}

#[tokio::test]
async fn unsigned_first_and_later_default_branch_commits_are_refused_for_owner_and_writer() {
    let w = world().await;
    acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let (bob_id, bob) = writer(&w, "bob").await;
    let first = Commit::new(("acme", MODEL), w.ada_id, b"one");
    let (status, value, _) = submit(&w.fx, &w.ada, &first).await;
    assert_signature_required(status, &value);
    let by_bob = Commit::new(("acme", MODEL), bob_id, b"two");
    let (status, value, _) = submit(&w.fx, &bob, &by_bob).await;
    assert_signature_required(status, &value);
}

#[tokio::test]
async fn a_changes_commit_to_the_default_branch_cannot_pass_the_policy() {
    let w = world().await;
    acme_model(&w).await;
    set_policy(&w.fx, true).await;
    stage(&w.fx, &w.ada, ("acme", MODEL), b"abc").await;
    let body = json!({
        "ref": MAIN,
        "expected_head": null,
        "message": "by changes",
        "changes": [{"op": "put", "path": "f", "blake3": Digest::blake3_of(b"abc").hex()}],
    });
    let (status, value) = send_commit(&w.fx, &w.ada, ("acme", MODEL), &body).await;
    assert_signature_required(status, &value);
    let mut signed = body.clone();
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 13, "ada-key").await;
    signed["signatures"] = signatures_over(&[&mine], &Digest::blake3_of(b"abc"));
    let (status, value) = send_commit(&w.fx, &w.ada, ("acme", MODEL), &signed).await;
    assert!(
        status.is_client_error(),
        "a changes commit carried signatures: {status} {value}"
    );
}

#[tokio::test]
async fn turning_the_policy_on_later_leaves_nothing_movable_or_taggable_unsigned() {
    let w = world().await;
    acme_model(&w).await;
    let old = Commit::new(("acme", MODEL), w.ada_id, b"one");
    let (body, old_rev) = old.body();
    stage(&w.fx, &w.ada, ("acme", MODEL), b"one").await;
    let (status, value) = send_commit(&w.fx, &w.ada, ("acme", MODEL), &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    set_policy(&w.fx, true).await;
    let status = tag(&w.fx, &w.ada, ("acme", MODEL), "refs/tags/old", old_rev).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "tag of the old head");
    let next = Commit::new(("acme", MODEL), w.ada_id, b"two").after(old_rev);
    let (status, value, _) = submit(&w.fx, &w.ada, &next).await;
    assert_signature_required(status, &value);
    let (status, value) = send_commit(&w.fx, &w.ada, ("acme", MODEL), &body).await;
    assert!(
        !status.is_success(),
        "a retry of the old commit moved the branch after the policy: {status} {value}"
    );
}

#[tokio::test]
async fn a_tag_of_an_unsigned_revision_is_refused_and_a_signed_one_is_not() {
    let w = world().await;
    acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let feature = Commit::new(("acme", MODEL), w.ada_id, b"u").on(FEATURE);
    let (status, value, unsigned) = submit(&w.fx, &w.ada, &feature).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let status = tag(
        &w.fx,
        &w.ada,
        ("acme", MODEL),
        "refs/tags/unsigned",
        unsigned,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a tag of an unsigned revision"
    );
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 14, "ada-key").await;
    let signed = Commit::new(("acme", MODEL), w.ada_id, b"s").signed_by(&mine);
    let (status, value, signed_rev) = submit(&w.fx, &w.ada, &signed).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let status = tag(&w.fx, &w.ada, ("acme", MODEL), "refs/tags/v1", signed_rev).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a signed revision was refused a tag"
    );
}

#[tokio::test]
async fn a_revoked_key_neither_signs_a_new_revision_nor_keeps_a_tag_verified() {
    let w = world().await;
    acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 15, "ada-key").await;
    let first = Commit::new(("acme", MODEL), w.ada_id, b"one").signed_by(&mine);
    let (status, value, first_rev) = submit(&w.fx, &w.ada, &first).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let status = tag(&w.fx, &w.ada, ("acme", MODEL), "refs/tags/v1", first_rev).await;
    assert_eq!(status, StatusCode::CREATED);
    revoke(&w.fx, w.ada_id, mine.id).await;
    let status = tag(&w.fx, &w.ada, ("acme", MODEL), "refs/tags/v2", first_rev).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a tag of a revision signed by a revoked key"
    );
    let next = Commit::new(("acme", MODEL), w.ada_id, b"two")
        .after(first_rev)
        .signed_by(&mine);
    let (status, value, _) = submit(&w.fx, &w.ada, &next).await;
    assert!(
        status.is_client_error(),
        "a revoked key signed a commit: {status} {value}"
    );
}

#[tokio::test]
async fn a_signature_of_one_revision_is_not_accepted_on_another() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 16, "ada-key").await;
    let first = Commit::new(("ada", "mine"), w.ada_id, b"one").signed_by(&mine);
    let (status, value, first_rev) = submit(&w.fx, &w.ada, &first).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let second = Commit::new(("ada", "mine"), w.ada_id, b"two").after(first_rev);
    stage(&w.fx, &w.ada, ("ada", "mine"), b"two").await;
    let (mut body, _) = second.body();
    body["signatures"] = signatures_over(&[&mine], &first_rev);
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert!(
        status.is_client_error(),
        "a signature of another revision was accepted: {status} {value}"
    );
}

#[tokio::test]
async fn a_signature_covers_the_revision_so_the_author_can_publish_it_in_another_model() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "one", "public").await;
    create_in(&w.fx, &w.ada, "ada", "two", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 17, "ada-key").await;
    let signed = Commit::new(("ada", "one"), w.ada_id, b"same").signed_by(&mine);
    let (body, rev) = signed.body();
    stage(&w.fx, &w.ada, ("ada", "one"), b"same").await;
    stage(&w.fx, &w.ada, ("ada", "two"), b"same").await;
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "one"), &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "two"), &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let (_, list) = signatures_of(&w.fx, None, ("ada", "two"), &rev.to_string()).await;
    assert_eq!(states(&list), ["verified"]);
    let (_, bob) = account(&w.fx, "bob").await;
    create_in(&w.fx, &bob, "bob", "copy", "public").await;
    stage(&w.fx, &bob, ("bob", "copy"), b"same").await;
    let (status, value) = send_commit(&w.fx, &bob, ("bob", "copy"), &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
}

#[tokio::test]
async fn signatures_that_are_not_in_canonical_form_are_refused() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 18, "ada-key").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    let (body, _) = commit.body();
    let good = body["signatures"][0]["sig"].as_str().unwrap().to_owned();
    let variants = [
        ("without padding", good.trim_end_matches('=').to_owned()),
        ("with a trailing space", format!("{good} ")),
        ("with S plus the group order", malleable(&good)),
    ];
    for (label, sig) in variants {
        let mut bad = body.clone();
        bad["signatures"][0]["sig"] = json!(sig);
        let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &bad).await;
        assert!(
            status.is_client_error(),
            "{label} was accepted: {status} {value}"
        );
    }
}

#[tokio::test]
async fn a_writer_cannot_name_another_author_and_her_signature_does_not_count() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let (bob_id, bob) = account(&w.fx, "bob").await;
    let (status, value) =
        put_access(&w.fx, &w.ada, ("ada", "mine"), ("account", "bob"), "write").await;
    assert!(status.is_success(), "{status} {value}");
    let forged = Commit::new(("ada", "mine"), w.ada_id, b"forged");
    let (status, value, _) = submit(&w.fx, &bob, &forged).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a commit named another author: {value}"
    );
    let bobs = register(&w.fx, KeyOwner::Account(bob_id), 19, "bob-key").await;
    let own = Commit::new(("ada", "mine"), w.ada_id, b"own");
    let (status, value, rev) = submit(&w.fx, &w.ada, &own).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let (status, value) = sign_later(&w.fx, &bob, ("ada", "mine"), rev, &bobs).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        states(&value),
        ["unknown_key"],
        "a writer's key counted for ada's revision"
    );
}

#[tokio::test]
async fn a_private_model_answers_a_stranger_like_a_missing_one() {
    let w = world().await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "ada", "secret", "private").await,
        StatusCode::CREATED
    );
    let (_, eve) = account(&w.fx, "eve").await;
    let rev = Digest::blake3_of(b"x").to_string();
    let signatures = format!("/api/v1/models/ada/{{}}/revisions/{rev}/signatures");
    let refs = json!({"name": "refs/tags/x", "revision": rev});
    let cases: [(&str, String, Option<Value>); 4] = [
        ("GET", signatures.clone(), None),
        ("GET", "/api/v1/models/ada/{}/keys".to_owned(), None),
        ("POST", signatures, Some(json!({"signatures": []}))),
        ("POST", "/api/v1/models/ada/{}/refs".to_owned(), Some(refs)),
    ];
    for (method, template, body) in cases {
        let hidden = call(
            &w.fx,
            api(
                method,
                &template.replace("{}", "secret"),
                Some(&eve),
                body.as_ref(),
            ),
        )
        .await;
        let missing = call(
            &w.fx,
            api(
                method,
                &template.replace("{}", "nowhere"),
                Some(&eve),
                body.as_ref(),
            ),
        )
        .await;
        assert_eq!(hidden.0, missing.0, "{method} {template}: status differs");
        assert_eq!(
            without_request_id(hidden.1),
            without_request_id(missing.1),
            "{method} {template}: the answer differs"
        );
    }
    let viewer = browser(&w.fx, "eve").await;
    let (status_hidden, html_hidden) = page(&w.fx, &viewer, "/models/ada/secret").await;
    let (status_missing, html_missing) = page(&w.fx, &viewer, "/models/ada/nowhere").await;
    assert_eq!(status_hidden, status_missing);
    assert_eq!(
        html_hidden.replace("secret", "X"),
        html_missing.replace("nowhere", "X"),
        "the page of a private model differs from a missing one"
    );
}

#[tokio::test]
async fn a_hidden_base_model_is_plain_text_like_one_that_never_existed() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "secret", "private").await;
    create_in(&w.fx, &w.ada, "ada", "cardone", "public").await;
    create_in(&w.fx, &w.ada, "ada", "cardtwo", "public").await;
    let hidden = json!({"base_models": ["ada/secret"]});
    let missing = json!({"base_models": ["ada/nowhere"]});
    let a = Commit::new(("ada", "cardone"), w.ada_id, b"a").with_provenance(hidden);
    let b = Commit::new(("ada", "cardtwo"), w.ada_id, b"a").with_provenance(missing);
    assert_eq!(submit(&w.fx, &w.ada, &a).await.0, StatusCode::CREATED);
    assert_eq!(submit(&w.fx, &w.ada, &b).await.0, StatusCode::CREATED);
    account(&w.fx, "eve").await;
    let viewer = browser(&w.fx, "eve").await;
    let (_, one) = page(&w.fx, &viewer, "/models/ada/cardone").await;
    let (_, two) = page(&w.fx, &viewer, "/models/ada/cardtwo").await;
    assert!(
        !one.contains("/models/ada/secret"),
        "a hidden base model is linked"
    );
    assert_eq!(
        one.replace("cardone", "C").replace("secret", "B"),
        two.replace("cardtwo", "C").replace("nowhere", "B"),
        "a hidden base model is told apart from a missing one"
    );
}

#[tokio::test]
async fn another_persons_key_is_not_listed_to_a_writer_or_a_stranger() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let ada_key = register(&w.fx, KeyOwner::Account(w.ada_id), 20, "ada-secret-laptop").await;
    let (bob_id, bob) = account(&w.fx, "bob").await;
    let (status, value) =
        put_access(&w.fx, &w.ada, ("ada", "mine"), ("account", "bob"), "write").await;
    assert!(status.is_success(), "{status} {value}");
    let _ = register(&w.fx, KeyOwner::Account(bob_id), 21, "bob-key").await;
    let (status, list) = call(
        &w.fx,
        api("GET", "/api/v1/models/ada/mine/keys", Some(&bob), None),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let text = list.to_string();
    assert!(
        !text.contains("ada-secret-laptop") && !text.contains(&ada_key.fingerprint),
        "{text}"
    );
    let (_, own) = call(&w.fx, api("GET", "/api/v1/keys", Some(&bob), None)).await;
    assert!(!own.to_string().contains("ada-secret-laptop"), "{own}");
    let (_, eve) = account(&w.fx, "eve").await;
    let (status, org) = call(
        &w.fx,
        api("GET", "/api/v1/orgs/acme/keys", Some(&eve), None),
    )
    .await;
    assert!(
        !status.is_success(),
        "a stranger listed the keys of acme: {org}"
    );
}

#[tokio::test]
async fn registering_someone_elses_public_key_does_not_take_it_from_them() {
    let w = world().await;
    let (bob_id, _) = account(&w.fx, "bob").await;
    let bob = keyer(&w.fx, bob_id).await;
    let bob_key = SecretKey::from_seed(&[30; 32]).public().to_base64();
    let ada = keyer(&w.fx, w.ada_id).await;
    let copied = json!({"name": "copied", "public_key": bob_key});
    let (ada_status, value) = call(
        &w.fx,
        api("POST", "/api/v1/keys", Some(&ada), Some(&copied)),
    )
    .await;
    assert_eq!(ada_status, StatusCode::CREATED, "{value}");
    let mine = json!({"name": "mine", "public_key": bob_key});
    let (status, value) = call(&w.fx, api("POST", "/api/v1/keys", Some(&bob), Some(&mine))).await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "bob could not register his own key: {value}"
    );
}

#[tokio::test]
async fn a_private_key_pasted_as_a_public_key_is_refused_and_never_echoed() {
    let w = world().await;
    let pem = SecretKey::from_seed(&[40; 32]).to_pem();
    let body_line = pem.lines().nth(2).unwrap().to_owned();
    let token = keyer(&w.fx, w.ada_id).await;
    let body = json!({"name": "oops", "public_key": pem});
    let (status, value) = call(
        &w.fx,
        api("POST", "/api/v1/keys", Some(&token), Some(&body)),
    )
    .await;
    assert!(status.is_client_error(), "{status} {value}");
    assert!(
        !value.to_string().contains(&body_line),
        "the private key was echoed: {value}"
    );
    let viewer = browser(&w.fx, "ada").await;
    let fields = [("name", "oops"), ("public_key", pem.as_str())];
    let (status, _, html) = post_form(&w.fx, &viewer, "/settings/keys", &fields).await;
    assert!(status.is_client_error(), "{status}");
    assert!(!html.contains(&body_line), "the form echoed a private key");
}

#[tokio::test]
async fn megabytes_of_keys_signatures_and_provenance_are_refused() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let token = keyer(&w.fx, w.ada_id).await;
    let huge = "A".repeat(3 * 1024 * 1024);
    let (status, value) = call(
        &w.fx,
        api(
            "POST",
            "/api/v1/keys",
            Some(&token),
            Some(&json!({"name": "big", "public_key": huge})),
        ),
    )
    .await;
    assert!(
        status.is_client_error(),
        "a 3 MiB key was accepted: {status} {value}"
    );
    let long = json!({"name": "n".repeat(101), "public_key": SecretKey::from_seed(&[41; 32]).public().to_base64()});
    let (status, value) = call(
        &w.fx,
        api("POST", "/api/v1/keys", Some(&token), Some(&long)),
    )
    .await;
    assert!(
        status.is_client_error(),
        "a 101 character name was accepted: {status} {value}"
    );
    let edge = json!({"name": "n".repeat(100), "public_key": SecretKey::from_seed(&[42; 32]).public().to_base64()});
    let (status, value) = call(
        &w.fx,
        api("POST", "/api/v1/keys", Some(&token), Some(&edge)),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "a 100 character name was refused: {value}"
    );
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 43, "ada-key").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    let (mut body, _) = commit.body();
    body["signatures"][0]["sig"] = json!("A".repeat(3 * 1024 * 1024));
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert!(
        status.is_client_error(),
        "a 3 MiB signature was accepted: {status} {value}"
    );
    let (body, _) = Commit::new(("ada", "mine"), w.ada_id, b"abc")
        .with_provenance(json!({"x": "y".repeat(200_000)}))
        .body();
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert!(
        status.is_client_error(),
        "200 KB of provenance was accepted: {status} {value}"
    );
}

#[tokio::test]
async fn hostile_key_names_are_refused_or_shown_as_text() {
    let w = world().await;
    let token = keyer(&w.fx, w.ada_id).await;
    let markup = "<img src=x onerror=alert(1)>";
    let key = SecretKey::from_seed(&[50; 32]).public().to_base64();
    let (status, value) = call(
        &w.fx,
        api(
            "POST",
            "/api/v1/keys",
            Some(&token),
            Some(&json!({"name": markup, "public_key": key})),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let viewer = browser(&w.fx, "ada").await;
    let (_, html) = page(&w.fx, &viewer, "/settings/keys").await;
    assert!(
        !html.contains("<img src=x"),
        "a key name is shown as markup"
    );
    for (seed, name) in [
        (51u8, "line\nbreak"),
        (52, "bell\u{7}"),
        (53, "\u{202e}gnp.exe"),
    ] {
        let public = SecretKey::from_seed(&[seed; 32]).public().to_base64();
        let (status, value) = call(
            &w.fx,
            api(
                "POST",
                "/api/v1/keys",
                Some(&token),
                Some(&json!({"name": name, "public_key": public})),
            ),
        )
        .await;
        assert!(
            status.is_client_error(),
            "name {name:?} was accepted: {status} {value}"
        );
    }
}

#[tokio::test]
async fn posting_the_same_signature_to_a_stored_revision_again_is_harmless() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 60, "ada-key").await;
    let (status, value, rev) = submit(
        &w.fx,
        &w.ada,
        &Commit::new(("ada", "mine"), w.ada_id, b"abc"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    for _ in 0..2 {
        let (status, value) = sign_later(&w.fx, &w.ada, ("ada", "mine"), rev, &mine).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(states(&value), ["verified"], "{value}");
    }
}

#[tokio::test]
async fn a_signature_is_added_only_to_a_revision_of_the_model_named_in_the_path() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "one", "public").await;
    create_in(&w.fx, &w.ada, "ada", "two", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 61, "ada-key").await;
    let (status, value, rev) = submit(
        &w.fx,
        &w.ada,
        &Commit::new(("ada", "one"), w.ada_id, b"one"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let (status, value) = sign_later(&w.fx, &w.ada, ("ada", "two"), rev, &mine).await;
    assert!(
        status.is_client_error(),
        "another model's revision took a signature: {status} {value}"
    );
    let (_, list) = signatures_of(&w.fx, None, ("ada", "one"), &rev.to_string()).await;
    assert_eq!(states(&list), Vec::<String>::new());
}

#[tokio::test]
async fn a_maintainer_cannot_register_an_organization_key_and_an_owner_can() {
    let w = world().await;
    acme_model(&w).await;
    let (_, bob) = writer(&w, "bob").await;
    let key = SecretKey::from_seed(&[70; 32]).public().to_base64();
    let body = json!({"name": "team", "public_key": key});
    let (status, value) = call(
        &w.fx,
        api("POST", "/api/v1/orgs/acme/keys", Some(&bob), Some(&body)),
    )
    .await;
    assert!(
        status.is_client_error(),
        "a maintainer registered an organization key: {status} {value}"
    );
    let (status, value) = call(
        &w.fx,
        api("POST", "/api/v1/orgs/acme/keys", Some(&w.ada), Some(&body)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

#[tokio::test]
async fn a_commit_with_too_many_signatures_or_a_repeated_key_is_refused() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 71, "ada-key").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc");
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    let (mut body, rev) = commit.body();
    let one = signatures_over(&[&mine], &rev)[0].clone();
    body["signatures"] = json!(vec![one.clone(); 9]);
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert!(
        status.is_client_error(),
        "nine signatures were accepted: {status} {value}"
    );
    body["signatures"] = json!(vec![one; 2]);
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert!(
        status.is_client_error(),
        "one key signed twice: {status} {value}"
    );
}
