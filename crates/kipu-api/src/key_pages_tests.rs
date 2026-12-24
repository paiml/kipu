// SPDX-License-Identifier: Apache-2.0
//! Tests through the real router for the signing key pages and for the signature and provenance
//! parts of the commit list, the revision page and the card editor: forms that are refused keep
//! what was typed, a private key is never shown back, other people's keys stay out of reach, and
//! a signed revision shows its key.

use axum::http::StatusCode;
use kipu_core::signing::SecretKey;
use kipu_core::timestamp;
use kipu_core::wire::{PreuploadRequest, PreuploadResponse};
use kipu_core::{Digest, EntityId, OrgRole};
use kipu_meta::{KeyOwner, OrgProfile};
use serde_json::{json, Value};

use crate::access_tests::{account, create_in, join, put_and_complete, world, World};
use crate::browser_tests::{browser, page, post_form, post_with_csrf, Browser};
use crate::tests::Fixture;
use crate::transfer_tests::{api, call, commit_body, manifest};

const KEYS_PAGE: &str = "/settings/keys";
const ACME_KEYS_PAGE: &str = "/orgs/acme/keys";
const NAME_MESSAGE: &str = "Use 1 to 100 characters, on one line.";
const TAKEN_MESSAGE: &str = "That key is already registered.";
const SIGN_SENTENCE: &str = "This organization takes only signed revisions on the default branch.";
const PRIVATE_PEM: &str =
    "-----BEGIN PRIVATE KEY-----\nSECRETSEEDTEXT123\n-----END PRIVATE KEY-----";

/// The public key of the secret key made from `seed`, in its stored base64 form.
fn key_text(seed: u8) -> String {
    SecretKey::from_seed(&[seed; 32]).public().to_base64()
}

/// The fingerprint of the key made from `seed`.
fn fingerprint_of(seed: u8) -> String {
    SecretKey::from_seed(&[seed; 32]).public().fingerprint()
}

/// The id of the first key that the account of `token` lists through the API.
async fn first_key_id(fx: &Fixture, token: &str) -> String {
    let (status, list) = call(fx, api("GET", "/api/v1/keys", Some(token), None)).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    list["keys"][0]["id"].as_str().unwrap().to_owned()
}

/// The number of keys that the account of `token` lists through the API.
async fn key_count(fx: &Fixture, token: &str) -> usize {
    let (_, list) = call(fx, api("GET", "/api/v1/keys", Some(token), None)).await;
    list["keys"].as_array().map_or(0, Vec::len)
}

/// Post the add form of the account page with `name` and `public_key`.
async fn add_account_key(
    fx: &Fixture,
    browser: &Browser,
    name: &str,
    public_key: &str,
) -> (StatusCode, String, String) {
    let fields = [("name", name), ("public_key", public_key)];
    post_form(fx, browser, KEYS_PAGE, &fields).await
}

#[tokio::test]
async fn the_account_page_adds_a_key_and_revokes_it() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    let (status, html) = page(&w.fx, &owner, KEYS_PAGE).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("No keys yet"), "{html}");

    let (status, location, body) = add_account_key(&w.fx, &owner, "laptop", &key_text(1)).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location, "/settings/keys?done=key-added");
    let (status, html) = page(&w.fx, &owner, &location).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Key added."), "{html}");
    assert!(html.contains("laptop") && html.contains(&fingerprint_of(1)));

    let id = first_key_id(&w.fx, &w.ada).await;
    let revoke = format!("/settings/keys/{id}/revoke");
    let (status, location, body) = post_form(&w.fx, &owner, &revoke, &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
    assert_eq!(location, "/settings/keys?done=key-revoked");
    let (_, html) = page(&w.fx, &owner, &location).await;
    assert!(
        html.contains("Key revoked.") && html.contains("Revoked"),
        "{html}"
    );
}

#[tokio::test]
async fn a_key_already_registered_is_refused_with_the_name_typed() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    let (status, _, _) = add_account_key(&w.fx, &owner, "laptop", &key_text(1)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let (status, _, html) = add_account_key(&w.fx, &owner, "again", &key_text(1)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains(TAKEN_MESSAGE), "{html}");
    assert!(html.contains("value=\"again\""), "{html}");
    assert_eq!(key_count(&w.fx, &w.ada).await, 1);
}

#[tokio::test]
async fn a_bad_name_is_refused_and_the_key_text_is_kept() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    let key = key_text(2);
    let (status, _, html) = add_account_key(&w.fx, &owner, "", &key).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains(NAME_MESSAGE), "{html}");
    assert!(html.contains(&key), "the typed key must be kept: {html}");
    assert_eq!(key_count(&w.fx, &w.ada).await, 0);
}

#[tokio::test]
async fn a_pasted_private_key_is_refused_and_never_shown_back() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    let (status, _, html) = add_account_key(&w.fx, &owner, "oops", PRIVATE_PEM).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("register the public key"), "{html}");
    assert!(!html.contains("SECRETSEEDTEXT123"), "{html}");
    assert_eq!(key_count(&w.fx, &w.ada).await, 0);
}

#[tokio::test]
async fn a_key_form_with_a_bad_csrf_value_is_refused_and_adds_nothing() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    let key = key_text(1);
    let fields = [("name", "laptop"), ("public_key", key.as_str())];
    let (status, _, _) = post_with_csrf(&w.fx, &owner, KEYS_PAGE, &fields, Some("nope")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(key_count(&w.fx, &w.ada).await, 0);
}

#[tokio::test]
async fn another_accounts_key_cannot_be_revoked_from_the_page() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    add_account_key(&w.fx, &owner, "laptop", &key_text(1)).await;
    let id = first_key_id(&w.fx, &w.ada).await;
    account(&w.fx, "bob").await;
    let bob = browser(&w.fx, "bob").await;
    let revoke = format!("/settings/keys/{id}/revoke");
    let (status, _, _) = post_form(&w.fx, &bob, &revoke, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, html) = page(&w.fx, &owner, KEYS_PAGE).await;
    assert!(!html.contains("Revoked"), "{html}");
}

/// Post the add form of the `acme` keys tab with `name` and the key made from `seed`.
async fn add_org_key(fx: &Fixture, owner: &Browser, name: &str, seed: u8) -> StatusCode {
    let key = key_text(seed);
    let fields = [("name", name), ("public_key", key.as_str())];
    post_form(fx, owner, ACME_KEYS_PAGE, &fields).await.0
}

#[tokio::test]
async fn organization_keys_are_listed_for_members_and_added_by_owners_only() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    assert_eq!(
        add_org_key(&w.fx, &owner, "release", 3).await,
        StatusCode::SEE_OTHER
    );
    let (status, html) = page(&w.fx, &owner, ACME_KEYS_PAGE).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("release") && html.contains("Add a key"),
        "{html}"
    );

    let (bob_id, _) = account(&w.fx, "bob").await;
    join(&w.fx, "acme", bob_id, OrgRole::Maintainer, w.ada_id).await;
    let member = browser(&w.fx, "bob").await;
    let (status, html) = page(&w.fx, &member, ACME_KEYS_PAGE).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("release"), "{html}");
    assert!(!html.contains("Add a key"), "{html}");
    assert_eq!(
        add_org_key(&w.fx, &member, "sneaky", 4).await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn organization_key_revocation_from_the_page_redirects_to_the_tab() {
    let w = world().await;
    let owner = browser(&w.fx, "ada").await;
    add_org_key(&w.fx, &owner, "release", 5).await;
    let (_, list) = call(
        &w.fx,
        api("GET", "/api/v1/orgs/acme/keys", Some(&w.ada), None),
    )
    .await;
    let id = list["keys"][0]["id"].as_str().unwrap().to_owned();
    let revoke = format!("{ACME_KEYS_PAGE}/{id}/revoke");
    let (status, location, _) = post_form(&w.fx, &owner, &revoke, &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/acme/keys?done=key-revoked");
}

/// Register the key made from `seed` for `owner` under `name`, and return its secret and id.
async fn register(fx: &Fixture, owner: EntityId, seed: u8, name: &str) -> (SecretKey, String) {
    let secret = SecretKey::from_seed(&[seed; 32]);
    let key = fx
        .state
        .meta
        .add_signing_key(
            KeyOwner::Account(owner),
            name,
            secret.public(),
            &timestamp::now_rfc3339(),
        )
        .await
        .unwrap();
    (secret, key.id.to_string())
}

/// What one push of the tests carries: its file, the revision before it, its provenance and the
/// key that signs it.
struct Push<'a> {
    data: &'a [u8],
    head: Option<Digest>,
    provenance: Option<Value>,
    signer: Option<(&'a SecretKey, &'a str)>,
}

/// Commit `push` as `ada` to `name` and return the revision it creates.
async fn push(w: &World, name: &str, push: Push<'_>) -> Digest {
    let decl = kipu_core::wire::FileDecl {
        path: "f".to_owned(),
        size: push.data.len() as u64,
        blake3: Digest::blake3_of(push.data),
        sha256: Digest::sha256_of(push.data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let path = format!("/api/v1/models/ada/{name}/preupload");
    let (_, value) = call(&w.fx, api("POST", &path, Some(&w.ada), Some(&body))).await;
    let plan: PreuploadResponse = serde_json::from_value(value).unwrap();
    if let Some(missing) = plan.missing.first() {
        let sent = put_and_complete(&w.fx, &w.ada, push.data, missing).await;
        assert_eq!(sent, StatusCode::CREATED);
    }
    let parents = push.head.into_iter().collect();
    let mut made = manifest(w.ada_id, &[("f", push.data)], parents);
    made.provenance = push.provenance;
    let revision = Digest::blake3_of(&made.to_canonical_bytes().unwrap());
    let mut commit = commit_body(&made, push.head);
    if let Some((secret, key_id)) = push.signer {
        let sig = secret.sign(&revision);
        commit["signatures"] = json!([{"key_id": key_id, "alg": "ed25519", "sig": sig}]);
    }
    let path = format!("/api/v1/models/ada/{name}/commit");
    let (status, value) = call(&w.fx, api("POST", &path, Some(&w.ada), Some(&commit))).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    revision
}

#[tokio::test]
async fn the_commit_list_and_revision_page_show_signatures_and_provenance() {
    let w = world().await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "ada", "mine", "public").await,
        StatusCode::CREATED
    );
    let (secret, key_id) = register(&w.fx, w.ada_id, 7, "ada-laptop").await;
    let provenance = json!({"builder": "trainer-nine", "datasets": ["ada/corpus"]});
    let signed = Push {
        data: b"one",
        head: None,
        provenance: Some(provenance),
        signer: Some((&secret, &key_id)),
    };
    let first = push(&w, "mine", signed).await;
    push(
        &w,
        "mine",
        Push {
            data: b"two",
            head: Some(first),
            provenance: None,
            signer: None,
        },
    )
    .await;

    let viewer = browser(&w.fx, "ada").await;
    let (status, html) = page(&w.fx, &viewer, "/models/ada/mine/commits").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Verified") && html.contains("Unsigned"),
        "{html}"
    );

    let revision_path = format!("/models/ada/mine/revisions/{first}");
    let (status, html) = page(&w.fx, &viewer, &revision_path).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Verified") && html.contains("ada-laptop"),
        "{html}"
    );
    assert!(html.contains(&secret.public().fingerprint()), "{html}");
    assert!(html.contains("trainer-nine"), "{html}");
}

#[tokio::test]
async fn the_card_editor_refuses_an_unsigned_commit_and_keeps_what_was_typed() {
    let w = world().await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "acme", "model", "public").await,
        StatusCode::CREATED
    );
    let org = w.fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let mut profile: OrgProfile = org.profile;
    profile.require_signatures = true;
    assert!(w.fx.state.meta.update_org(org.id, profile).await.unwrap());

    let owner = browser(&w.fx, "ada").await;
    let fields = [
        ("action", "save"),
        ("mode", "source"),
        ("text", "Typed card words"),
        ("message", "Typed commit message"),
    ];
    let (status, _, html) = post_form(&w.fx, &owner, "/models/acme/model/edit", &fields).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{html}");
    assert!(html.contains(SIGN_SENTENCE), "{html}");
    assert!(html.contains("Typed card words"), "{html}");
    assert!(html.contains("Typed commit message"), "{html}");
}
