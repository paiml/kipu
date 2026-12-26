// SPDX-License-Identifier: Apache-2.0
//! Tests for signatures: what a signature is worth, the signature policy of an organization, and
//! the signature routes. Everything runs through the real router with real keys.

use axum::http::StatusCode;
use kipu_core::signing::SecretKey;
use kipu_core::wire::{CommitResult, FileDecl, PreuploadRequest, PreuploadResponse};
use kipu_core::{timestamp, Digest, EntityId, IdKind, OrgRole};
use kipu_meta::{KeyOwner, NewSignature, OrgProfile};
use serde_json::{json, Value};

use crate::access_tests::{account, create_in, join, put_access, put_and_complete, world, World};
use crate::lifecycle_tests::is_problem;
use crate::tests::Fixture;
use crate::transfer_tests::{api, call, commit_body, manifest};

pub(crate) const MODEL: &str = "model";
pub(crate) const MAIN: &str = "refs/heads/main";
/// The creation time of every manifest built here, so that two pages differ only where the
/// content differs.
const FIXED_TIME: &str = "2026-01-01T00:00:00Z";

/// A registered key: the secret half, the id that signatures name and its fingerprint.
pub(crate) struct Signer {
    pub(crate) secret: SecretKey,
    pub(crate) id: EntityId,
    pub(crate) fingerprint: String,
}

/// Register the key made from `seed` under `owner`, named `name`.
pub(crate) async fn register(fx: &Fixture, owner: KeyOwner, seed: u8, name: &str) -> Signer {
    let secret = SecretKey::from_seed(&[seed; 32]);
    let key = fx
        .state
        .meta
        .add_signing_key(owner, name, secret.public(), &timestamp::now_rfc3339())
        .await
        .unwrap();
    Signer {
        secret,
        id: key.id,
        fingerprint: key.fingerprint,
    }
}

/// One commit of a file `f` to `repo`: its author, branch, content, parent, provenance and the
/// keys that sign the revision it creates.
pub(crate) struct Commit<'a> {
    pub(crate) repo: (&'a str, &'a str),
    pub(crate) author: EntityId,
    pub(crate) branch: &'a str,
    pub(crate) data: &'a [u8],
    pub(crate) head: Option<Digest>,
    pub(crate) provenance: Option<Value>,
    pub(crate) signers: Vec<&'a Signer>,
}

impl<'a> Commit<'a> {
    pub(crate) fn new(repo: (&'a str, &'a str), author: EntityId, data: &'a [u8]) -> Self {
        Self {
            repo,
            author,
            branch: MAIN,
            data,
            head: None,
            provenance: None,
            signers: Vec::new(),
        }
    }

    pub(crate) fn on(mut self, branch: &'a str) -> Self {
        self.branch = branch;
        self
    }

    pub(crate) fn after(mut self, head: Digest) -> Self {
        self.head = Some(head);
        self
    }

    pub(crate) fn with_provenance(mut self, provenance: Value) -> Self {
        self.provenance = Some(provenance);
        self
    }

    pub(crate) fn signed_by(mut self, signer: &'a Signer) -> Self {
        self.signers.push(signer);
        self
    }

    /// The commit body and the revision that it creates. A manifest that cannot be written in
    /// canonical form gets the digest of nothing, so that the server, not this helper, refuses it.
    pub(crate) fn body(&self) -> (Value, Digest) {
        let mut m = manifest(
            self.author,
            &[("f", self.data)],
            self.head.into_iter().collect(),
        );
        m.created_at = FIXED_TIME.to_owned();
        m.provenance = self.provenance.clone();
        let bytes = m.to_canonical_bytes().unwrap_or_default();
        let revision = Digest::blake3_of(&bytes);
        let mut body = commit_body(&m, self.head);
        body["ref"] = json!(self.branch);
        body["signatures"] = signatures_over(&self.signers, &revision);
        (body, revision)
    }
}

/// The signatures of each signer over `revision`, in the wire form.
pub(crate) fn signatures_over(signers: &[&Signer], revision: &Digest) -> Value {
    let list: Vec<Value> = signers
        .iter()
        .map(|signer| {
            json!({
                "key_id": signer.id.to_string(),
                "alg": "ed25519",
                "sig": signer.secret.sign(revision),
            })
        })
        .collect();
    json!(list)
}

/// Upload the blob of `data` to `repo`, so that a commit of it can complete.
pub(crate) async fn stage(fx: &Fixture, token: &str, (ns, name): (&str, &str), data: &[u8]) {
    let decl = FileDecl {
        path: "f".to_owned(),
        size: data.len() as u64,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let path = format!("/api/v1/models/{ns}/{name}/preupload");
    let (status, value) = call(fx, api("POST", &path, Some(token), Some(&body))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let plan: PreuploadResponse = serde_json::from_value(value).unwrap();
    if let Some(missing) = plan.missing.first() {
        let sent = put_and_complete(fx, token, data, missing).await;
        assert_eq!(sent, StatusCode::CREATED);
    }
}

/// Send `commit` as the caller of `token`, staging its file first. Returns the status and body.
async fn publish(fx: &Fixture, token: &str, commit: &Commit<'_>) -> (StatusCode, Value) {
    stage(fx, token, commit.repo, commit.data).await;
    let (body, _) = commit.body();
    send_commit(fx, token, commit.repo, &body).await
}

/// Send a commit body to `repo`.
pub(crate) async fn send_commit(
    fx: &Fixture,
    token: &str,
    (ns, name): (&str, &str),
    body: &Value,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/{ns}/{name}/commit");
    call(fx, api("POST", &path, Some(token), Some(body))).await
}

/// Publish `commit`, which must succeed. Returns the new revision.
async fn commit_at(fx: &Fixture, token: &str, commit: &Commit<'_>) -> Digest {
    let (status, value) = publish(fx, token, commit).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

/// `GET .../revisions/{revision}/signatures` of `repo`, as `token` (or nobody).
pub(crate) async fn signatures_of(
    fx: &Fixture,
    token: Option<&str>,
    (ns, name): (&str, &str),
    revision: &str,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/{ns}/{name}/revisions/{revision}/signatures");
    call(fx, api("GET", &path, token, None)).await
}

/// The states of the signatures in a signature list, in order.
pub(crate) fn states(list: &Value) -> Vec<String> {
    list["signatures"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| item["state"].as_str().unwrap().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Make `handle` a maintainer of `acme` with write access to `repo`, and return its id and token.
async fn writer(w: &World, handle: &str, repo: (&str, &str)) -> (EntityId, String) {
    let (id, token) = account(&w.fx, handle).await;
    join(&w.fx, "acme", id, OrgRole::Maintainer, w.ada_id).await;
    let (status, value) = put_access(&w.fx, &w.ada, repo, ("account", handle), "write").await;
    assert!(status.is_success(), "{status} {value}");
    (id, token)
}

/// Create `acme/model`, owned by the organization, and return the repository pair.
async fn acme_model(w: &World) -> (&'static str, &'static str) {
    let status = create_in(&w.fx, &w.ada, "acme", MODEL, "public").await;
    assert_eq!(status, StatusCode::CREATED);
    ("acme", MODEL)
}

/// Turn the signature policy of `acme` on or off.
pub(crate) async fn set_policy(fx: &Fixture, on: bool) {
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let mut profile: OrgProfile = org.profile;
    profile.require_signatures = on;
    assert!(fx.state.meta.update_org(org.id, profile).await.unwrap());
}

/// A tag request for `revision` named `name`.
pub(crate) async fn tag(
    fx: &Fixture,
    token: &str,
    repo: (&str, &str),
    name: &str,
    revision: Digest,
) -> StatusCode {
    let path = format!("/api/v1/models/{}/{}/refs", repo.0, repo.1);
    let body = json!({"name": name, "revision": revision.to_string()});
    call(fx, api("POST", &path, Some(token), Some(&body)))
        .await
        .0
}

/// Sign the stored `revision` of `repo` with `signer`, through the signature route.
pub(crate) async fn sign_later(
    fx: &Fixture,
    token: &str,
    (ns, name): (&str, &str),
    revision: Digest,
    signer: &Signer,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/{ns}/{name}/revisions/{revision}/signatures");
    let body = json!({"signatures": signatures_over(&[signer], &revision)});
    call(fx, api("POST", &path, Some(token), Some(&body))).await
}

#[tokio::test]
async fn a_signature_by_the_author_is_verified_and_shows_its_key() {
    let w = world().await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "ada", "mine", "public").await,
        StatusCode::CREATED
    );
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 1, "ada-laptop").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    let rev = commit_at(&w.fx, &w.ada, &commit).await;
    let (status, list) = signatures_of(
        &w.fx,
        Some(w.ada.as_str()),
        ("ada", "mine"),
        &rev.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(states(&list), ["verified"]);
    assert_eq!(list["signatures"][0]["key_name"], "ada-laptop");
    assert_eq!(list["signatures"][0]["fingerprint"], mine.fingerprint);
}

#[tokio::test]
async fn an_unsigned_revision_lists_no_signatures() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "plain", "public").await;
    let rev = commit_at(
        &w.fx,
        &w.ada,
        &Commit::new(("ada", "plain"), w.ada_id, b"abc"),
    )
    .await;
    let (status, list) = signatures_of(&w.fx, None, ("ada", "plain"), &rev.to_string()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(states(&list), Vec::<String>::new());
}

#[tokio::test]
async fn revoking_a_key_changes_what_is_shown_for_its_signatures() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 2, "ada-desk").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    let rev = commit_at(&w.fx, &w.ada, &commit).await.to_string();
    let (_, before) = signatures_of(&w.fx, None, ("ada", "mine"), &rev).await;
    assert_eq!(states(&before), ["verified"]);
    let now = timestamp::now_rfc3339();
    let revoked =
        w.fx.state
            .meta
            .revoke_signing_key(KeyOwner::Account(w.ada_id), mine.id, &now)
            .await
            .unwrap();
    assert!(revoked);
    let (_, after) = signatures_of(&w.fx, None, ("ada", "mine"), &rev).await;
    assert_eq!(states(&after), ["revoked_key"]);
    assert_eq!(after["signatures"][0]["key_name"], "ada-desk");
}

#[tokio::test]
async fn a_signature_that_does_not_match_is_shown_as_invalid() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 3, "ada-old").await;
    let rev = commit_at(
        &w.fx,
        &w.ada,
        &Commit::new(("ada", "mine"), w.ada_id, b"abc"),
    )
    .await;
    let other = Digest::blake3_of(b"some other revision");
    let forged = NewSignature {
        key_id: mine.id,
        sig: mine.secret.sign(&other),
    };
    let repo =
        w.fx.state
            .meta
            .get_repo("ada", "mine")
            .await
            .unwrap()
            .unwrap();
    w.fx.state
        .meta
        .add_signatures(repo.id, rev, &[forged])
        .await
        .unwrap();
    let (_, list) = signatures_of(&w.fx, None, ("ada", "mine"), &rev.to_string()).await;
    assert_eq!(states(&list), ["invalid"]);
    assert_eq!(list["signatures"][0]["key_name"], "ada-old");
}

#[tokio::test]
async fn a_key_of_another_person_never_counts_and_its_name_is_not_shown() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let (bob_id, _) = account(&w.fx, "bob").await;
    let bobs = register(&w.fx, KeyOwner::Account(bob_id), 4, "bob-private-machine").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&bobs);
    let (status, value) = publish(&w.fx, &w.ada, &commit).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let rev = serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision;
    let (_, list) = signatures_of(
        &w.fx,
        Some(w.ada.as_str()),
        ("ada", "mine"),
        &rev.to_string(),
    )
    .await;
    assert_eq!(states(&list), ["unknown_key"]);
    assert!(list["signatures"][0]["key_name"].is_null());
    assert!(list["signatures"][0]["fingerprint"].is_null());
    assert!(!list.to_string().contains("bob-private-machine"));
    assert!(!list.to_string().contains(&bobs.fingerprint));
}

#[tokio::test]
async fn a_key_of_another_organization_never_counts() {
    let w = world().await;
    let repo = acme_model(&w).await;
    let globex_org =
        w.fx.state
            .meta
            .create_org("globex", OrgProfile::named("Globex"), w.ada_id)
            .await
            .unwrap();
    let globex = register(&w.fx, KeyOwner::Org(globex_org.id), 5, "globex-ci").await;
    let commit = Commit::new(repo, w.ada_id, b"abc").signed_by(&globex);
    let rev = commit_at(&w.fx, &w.ada, &commit).await.to_string();
    let (_, list) = signatures_of(&w.fx, None, repo, &rev).await;
    assert_eq!(states(&list), ["unknown_key"]);
    assert!(list["signatures"][0]["key_name"].is_null());
}

#[tokio::test]
async fn an_organization_key_works_for_every_writer() {
    let w = world().await;
    let repo = acme_model(&w).await;
    let (bob_id, bob) = writer(&w, "bob", repo).await;
    let key = register(&w.fx, KeyOwner::Org(org_id(&w).await), 6, "acme-release").await;
    let commit = Commit::new(repo, bob_id, b"release").signed_by(&key);
    let rev = commit_at(&w.fx, &bob, &commit).await.to_string();
    let (_, list) = signatures_of(&w.fx, None, repo, &rev).await;
    assert_eq!(states(&list), ["verified"]);
    assert_eq!(list["signatures"][0]["key_name"], "acme-release");
}

async fn org_id(w: &World) -> EntityId {
    w.fx.state.meta.get_org("acme").await.unwrap().unwrap().id
}

#[tokio::test]
async fn an_unregistered_key_is_accepted_and_shown_as_unknown() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let stranger = Signer {
        secret: SecretKey::from_seed(&[7; 32]),
        id: EntityId::generate(IdKind::Key),
        fingerprint: String::new(),
    };
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&stranger);
    let rev = commit_at(&w.fx, &w.ada, &commit).await.to_string();
    let (_, list) = signatures_of(&w.fx, None, ("ada", "mine"), &rev).await;
    assert_eq!(states(&list), ["unknown_key"]);
}

#[tokio::test]
async fn too_many_or_repeated_signatures_are_refused() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 8, "ada-one").await;
    let nine: Vec<Signer> = (0..9)
        .map(|i| Signer {
            secret: SecretKey::from_seed(&[20 + i; 32]),
            id: EntityId::generate(IdKind::Key),
            fingerprint: String::new(),
        })
        .collect();
    let many: Vec<&Signer> = nine.iter().collect();
    let (mut too_many, revision) = Commit::new(("ada", "mine"), w.ada_id, b"abc").body();
    too_many["signatures"] = signatures_over(&many, &revision);
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    assert_eq!(
        send_commit(&w.fx, &w.ada, ("ada", "mine"), &too_many)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    let twice = Commit::new(("ada", "mine"), w.ada_id, b"abc")
        .signed_by(&mine)
        .signed_by(&mine);
    let (status, value) = publish(&w.fx, &w.ada, &twice).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[tokio::test]
async fn a_revision_keeps_a_limited_number_of_signatures() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let repo = ("ada", "mine");
    let rev = commit_at(&w.fx, &w.ada, &Commit::new(repo, w.ada_id, b"abc")).await;
    let path = format!("/api/v1/models/ada/mine/revisions/{rev}/signatures");
    let strangers: Vec<Signer> = (0..65)
        .map(|seed| Signer {
            secret: SecretKey::from_seed(&[seed; 32]),
            id: EntityId::generate(IdKind::Key),
            fingerprint: String::new(),
        })
        .collect();
    for eight in strangers[..64].chunks(8) {
        let signers: Vec<&Signer> = eight.iter().collect();
        let body = json!({"signatures": signatures_over(&signers, &rev)});
        let (status, value) = call(&w.fx, api("POST", &path, Some(&w.ada), Some(&body))).await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }
    let (status, _) = sign_later(&w.fx, &w.ada, repo, rev, &strangers[64]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = sign_later(&w.fx, &w.ada, repo, rev, &strangers[0]).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a signature already kept takes no room"
    );
}

#[tokio::test]
async fn the_policy_takes_a_revision_that_was_signed_before() {
    let w = world().await;
    let repo = acme_model(&w).await;
    let key = register(&w.fx, KeyOwner::Org(org_id(&w).await), 14, "acme-main").await;
    stage(&w.fx, &w.ada, repo, b"a").await;
    let (mut body, rev) = Commit::new(repo, w.ada_id, b"a")
        .on("refs/heads/side")
        .body();
    let (status, value) = send_commit(&w.fx, &w.ada, repo, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    set_policy(&w.fx, true).await;
    body["ref"] = json!("refs/heads/main");
    let (status, value) = send_commit(&w.fx, &w.ada, repo, &body).await;
    assert!(is_problem(&value, "signature-required"), "{status} {value}");
    sign_later(&w.fx, &w.ada, repo, rev, &key).await;
    let (status, value) = send_commit(&w.fx, &w.ada, repo, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

#[tokio::test]
async fn a_malformed_or_mismatched_signature_by_a_counted_key_is_refused() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 9, "ada-two").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    let (mut body, _) = commit.body();
    body["signatures"][0]["sig"] = json!("AAAA");
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    assert_eq!(
        send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await.0,
        StatusCode::BAD_REQUEST
    );
    let (mut wrong, _) = commit.body();
    let elsewhere = Digest::blake3_of(b"elsewhere");
    wrong["signatures"][0]["sig"] = json!(mine.secret.sign(&elsewhere));
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &wrong).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[tokio::test]
async fn a_revoked_key_of_the_author_cannot_sign_a_new_commit() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 10, "ada-old-laptop").await;
    let now = timestamp::now_rfc3339();
    w.fx.state
        .meta
        .revoke_signing_key(KeyOwner::Account(w.ada_id), mine.id, &now)
        .await
        .unwrap();
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    let (status, value) = publish(&w.fx, &w.ada, &commit).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[tokio::test]
async fn a_changes_commit_with_signatures_is_refused() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 11, "ada-web").await;
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    let body = json!({
        "ref": MAIN,
        "expected_head": null,
        "message": "web edit",
        "changes": [{"op": "put", "path": "f", "blake3": Digest::blake3_of(b"abc").hex()}],
        "signatures": [{"key_id": mine.id.to_string(), "alg": "ed25519", "sig": "AAAA"}],
    });
    let (status, value) = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
}

#[tokio::test]
async fn a_retry_of_a_signed_commit_gets_the_same_answer() {
    let w = world().await;
    create_in(&w.fx, &w.ada, "ada", "mine", "public").await;
    let mine = register(&w.fx, KeyOwner::Account(w.ada_id), 12, "ada-retry").await;
    let commit = Commit::new(("ada", "mine"), w.ada_id, b"abc").signed_by(&mine);
    let (body, revision) = commit.body();
    stage(&w.fx, &w.ada, ("ada", "mine"), b"abc").await;
    let first = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    let second = send_commit(&w.fx, &w.ada, ("ada", "mine"), &body).await;
    assert_eq!(first.0, StatusCode::CREATED);
    assert_eq!(second.0, StatusCode::CREATED);
    assert_eq!(first.1["revision"], revision.to_string());
    assert_eq!(second.1["revision"], revision.to_string());
    let (_, list) = signatures_of(&w.fx, None, ("ada", "mine"), &revision.to_string()).await;
    assert_eq!(states(&list), ["verified"]);
}

#[tokio::test]
async fn the_policy_refuses_unsigned_default_branch_commits_for_everyone() {
    let w = world().await;
    let repo = acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let (bob_id, bob) = writer(&w, "bob", repo).await;
    let (status, value) = publish(&w.fx, &w.ada, &Commit::new(repo, w.ada_id, b"a")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert!(is_problem(&value, "signature-required"));
    let (status, value) = publish(&w.fx, &bob, &Commit::new(repo, bob_id, b"b")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert!(is_problem(&value, "signature-required"));
}

#[tokio::test]
async fn the_policy_takes_signed_default_branch_commits_and_leaves_other_branches_free() {
    let w = world().await;
    let repo = acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let key = register(&w.fx, KeyOwner::Org(org_id(&w).await), 13, "acme-main").await;
    let main = Commit::new(repo, w.ada_id, b"a").signed_by(&key);
    commit_at(&w.fx, &w.ada, &main).await;
    let side = Commit::new(repo, w.ada_id, b"b").on("refs/heads/side");
    let (status, value) = publish(&w.fx, &w.ada, &side).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

#[tokio::test]
async fn the_policy_refuses_unsigned_tags_and_takes_signed_ones() {
    let w = world().await;
    let repo = acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let key = register(&w.fx, KeyOwner::Org(org_id(&w).await), 14, "acme-tags").await;
    let signed = commit_at(
        &w.fx,
        &w.ada,
        &Commit::new(repo, w.ada_id, b"a").signed_by(&key),
    )
    .await;
    let draft = commit_at(
        &w.fx,
        &w.ada,
        &Commit::new(repo, w.ada_id, b"b").on("refs/heads/draft"),
    )
    .await;
    assert_eq!(
        tag(&w.fx, &w.ada, repo, "refs/tags/draft-1", draft).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        tag(&w.fx, &w.ada, repo, "refs/tags/v1", signed).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn a_browser_commit_signed_later_can_then_be_tagged() {
    let w = world().await;
    let repo = acme_model(&w).await;
    set_policy(&w.fx, true).await;
    let draft = commit_at(
        &w.fx,
        &w.ada,
        &Commit::new(repo, w.ada_id, b"web").on("refs/heads/web"),
    )
    .await;
    assert_eq!(
        tag(&w.fx, &w.ada, repo, "refs/tags/web-1", draft).await,
        StatusCode::FORBIDDEN
    );
    let key = register(&w.fx, KeyOwner::Account(w.ada_id), 15, "ada-browser").await;
    let (status, list) = sign_later(&w.fx, &w.ada, repo, draft, &key).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(states(&list), ["verified"]);
    assert_eq!(
        tag(&w.fx, &w.ada, repo, "refs/tags/web-1", draft).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn the_policy_covers_changes_commits_made_by_an_administrator() {
    let w = world().await;
    let repo = acme_model(&w).await;
    set_policy(&w.fx, true).await;
    stage(&w.fx, &w.ada, repo, b"readme").await;
    let body = json!({
        "ref": MAIN,
        "expected_head": null,
        "message": "web edit",
        "changes": [{"op": "put", "path": "f", "blake3": Digest::blake3_of(b"readme").hex()}],
    });
    let (status, value) = send_commit(&w.fx, &w.ada, repo, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert!(is_problem(&value, "signature-required"));
}

#[tokio::test]
async fn the_policy_is_set_through_the_organization_api_and_audited() {
    let w = world().await;
    let path = "/api/v1/orgs/acme";
    let body = json!({"require_signatures": true});
    let (status, _) = call(&w.fx, api("PATCH", path, Some(w.ada.as_str()), Some(&body))).await;
    assert_eq!(status, StatusCode::OK);
    let org = w.fx.state.meta.get_org("acme").await.unwrap().unwrap();
    assert!(org.profile.require_signatures);
    let events = crate::access_tests::audit_of(&w.fx, "org.update").await;
    assert!(events
        .iter()
        .any(|(_, detail)| detail.to_string().contains("require_signatures")));
}

/// A problem body without its request id, which differs on every request.
pub(crate) fn without_request_id(mut body: Value) -> Value {
    if let Some(object) = body.as_object_mut() {
        object.remove("request_id");
    }
    body
}

#[tokio::test]
async fn a_viewer_without_access_gets_the_answer_for_a_missing_model() {
    let w = world().await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "acme", "secret", "private").await,
        StatusCode::CREATED
    );
    let rev = commit_at(
        &w.fx,
        &w.ada,
        &Commit::new(("acme", "secret"), w.ada_id, b"abc"),
    )
    .await;
    let (_, eve) = account(&w.fx, "eve").await;
    let revision = rev.to_string();
    let (hidden, hidden_body) =
        signatures_of(&w.fx, Some(&eve), ("acme", "secret"), &revision).await;
    let (missing, missing_body) =
        signatures_of(&w.fx, Some(&eve), ("acme", "nothing"), &revision).await;
    assert_eq!(hidden, StatusCode::NOT_FOUND);
    assert_eq!(hidden, missing);
    assert_eq!(
        without_request_id(hidden_body),
        without_request_id(missing_body)
    );
}

#[tokio::test]
async fn the_keys_for_a_push_are_the_callers_and_the_owning_organizations_in_use() {
    let w = world().await;
    let repo = acme_model(&w).await;
    let (bob_id, bob) = writer(&w, "bob", repo).await;
    let bobs = register(&w.fx, KeyOwner::Account(bob_id), 16, "bob-desk").await;
    let org = KeyOwner::Org(org_id(&w).await);
    let acme = register(&w.fx, org, 17, "acme-ci").await;
    let retired = register(&w.fx, org, 18, "acme-old").await;
    let now = timestamp::now_rfc3339();
    w.fx.state
        .meta
        .revoke_signing_key(org, retired.id, &now)
        .await
        .unwrap();
    register(&w.fx, KeyOwner::Account(w.ada_id), 19, "ada-only").await;
    let path = "/api/v1/models/acme/model/keys";
    let (status, list) = call(&w.fx, api("GET", path, Some(&bob), None)).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let ids: Vec<String> = list["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(ids.len(), 2, "{list}");
    assert!(ids.contains(&bobs.id.to_string()));
    assert!(ids.contains(&acme.id.to_string()));
    assert!(!list.to_string().contains("ada-only"));
}
