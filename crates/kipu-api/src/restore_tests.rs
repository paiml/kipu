// SPDX-License-Identifier: Apache-2.0
//! The whole backup story, end to end. An instance with people, organizations, teams, grants,
//! tokens, tags and several models is backed up while pushes run. The backup is restored into a
//! new data directory that shares the blob directory, and the restored server is checked through
//! its router: every model pulls with matching digests, tokens and passwords work, old web
//! sessions do not, permissions and the audit log are the same, garbage collection keeps what is
//! used, and a new push works.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use kipu_core::wire::{ModelList, RefsResponse, TreeResponse};
use kipu_core::{Digest, EntityId, OrgRole};
use serde_json::{json, Value};
use tempfile::TempDir;

use crate::access_tests::{
    account, create_in, join, list_access, push_to, put_access, see, world, World,
};
use crate::auth_tests::{get_with, session_value_of, sign_in};
use crate::config::{Config, StorageKind, DEFAULT_STORAGE};
use crate::gc::collect;
use crate::routes::router;
use crate::state::{open_store, AppState};
use crate::tests::{send, text_of, Fixture, JSON, PASSWORD};
use crate::transfer_tests::{api, call};

/// Bytes of the file that a model holds in the story, and how it is shared.
struct Model {
    ns: &'static str,
    name: &'static str,
    visibility: &'static str,
    data: Vec<u8>,
}

/// The models that exist before the backup starts.
fn models() -> Vec<Model> {
    vec![
        Model {
            ns: "ada",
            name: "notes",
            visibility: "public",
            data: b"notes, first draft".to_vec(),
        },
        Model {
            ns: "ada",
            name: "weights",
            visibility: "private",
            data: filler(300_000),
        },
        Model {
            ns: "acme",
            name: "shared",
            visibility: "private",
            data: b"shared with a team".to_vec(),
        },
        Model {
            ns: "acme",
            name: "tools",
            visibility: "public",
            data: b"a small toolkit".to_vec(),
        },
    ]
}

/// The contents that the model `ada/live` gets from the pushes that run during the backup.
fn live_contents() -> Vec<Vec<u8>> {
    (0..4)
        .map(|i| format!("live revision {i}").into_bytes())
        .collect()
}

/// Deterministic bytes, long enough to be stored in more than one piece.
fn filler(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 37 + i / 1021) % 253).unwrap_or(0))
        .collect()
}

/// The source instance and what it looked like just before the backup started.
struct Source {
    fx: Fixture,
    ada: String,
    ada_id: EntityId,
    grace: String,
    carol: String,
    /// The value of `ada`'s web session cookie, taken before the backup.
    session: String,
    /// The roles on `acme/shared`, as `ada` sees them.
    access_before: Value,
    /// The status of a read of `acme/shared` by grace, carol, a stranger and nobody.
    views_before: Vec<StatusCode>,
    /// `(action, target)` of every audit event recorded before the backup.
    audit_before: Vec<(String, String)>,
    /// The models that `ada` sees before the backup.
    models: BTreeSet<(String, String)>,
}

/// Build the source instance: people, the `acme` organization with a team, models, grants and a
/// tag, then the snapshot that the restored server is compared with.
async fn source() -> Source {
    let World { fx, ada, ada_id } = world().await;
    let (grace, carol) = setup_people(&fx, &ada, ada_id).await;
    setup_models(&fx, &ada, ada_id).await;
    let session = ada_session(&fx).await;
    let access_before = list_access(&fx, Some(&ada), ("acme", "shared")).await.1;
    let views_before = views(&fx, &grace, &carol).await;
    let audit_before = audit_pairs(&fx).await;
    let models = listed(&fx.app, &ada).await;
    Source {
        fx,
        ada,
        ada_id,
        grace,
        carol,
        session,
        access_before,
        views_before,
        audit_before,
        models,
    }
}

/// Add grace and carol to `acme` and make a team `readers` that carol joins. Returns the tokens of
/// grace and carol.
async fn setup_people(fx: &Fixture, ada: &str, ada_id: EntityId) -> (String, String) {
    let (grace_id, grace) = account(fx, "grace").await;
    let (carol_id, carol) = account(fx, "carol").await;
    join(fx, "acme", grace_id, OrgRole::Member, ada_id).await;
    join(fx, "acme", carol_id, OrgRole::Member, ada_id).await;
    let (status, value) = call(
        fx,
        api(
            "POST",
            "/api/v1/orgs/acme/teams",
            Some(ada),
            Some(&json!({"name": "readers"})),
        ),
    )
    .await;
    assert!(status.is_success(), "{status} {value}");
    let path = "/api/v1/orgs/acme/teams/readers/members/carol";
    let (status, value) = call(fx, api("PUT", path, Some(ada), None)).await;
    assert!(status.is_success(), "{status} {value}");
    (grace, carol)
}

/// Create the models, push one commit to each, tag `ada/notes`, and grant the team and grace
/// access to `acme/shared`.
async fn setup_models(fx: &Fixture, ada: &str, ada_id: EntityId) {
    for model in models() {
        let (ns, name) = (model.ns, model.name);
        assert_eq!(
            create_in(fx, ada, ns, name, model.visibility).await,
            StatusCode::CREATED
        );
        assert_eq!(
            push_to(fx, ada, ada_id, (ns, name), &model.data).await,
            StatusCode::CREATED
        );
    }
    tag_head(fx, ada, ("ada", "notes"), "refs/tags/v1").await;
    grant(fx, ada, ("acme", "shared"), ("team", "readers"), "read").await;
    grant(fx, ada, ("acme", "shared"), ("account", "grace"), "write").await;
    assert_eq!(
        create_in(fx, ada, "ada", "live", "public").await,
        StatusCode::CREATED
    );
    assert_eq!(
        push_to(fx, ada, ada_id, ("ada", "live"), &live_contents()[0]).await,
        StatusCode::CREATED
    );
}

/// Create the tag `name` at the head of `ns/model` as `token`.
async fn tag_head(fx: &Fixture, token: &str, (ns, name): (&str, &str), tag: &str) {
    let path = format!("/api/v1/models/{ns}/{name}");
    let (_, card) = call(fx, api("GET", &path, Some(token), None)).await;
    let head: Digest = serde_json::from_value(card["head"].clone()).unwrap();
    let body = json!({"name": tag, "revision": head.to_string()});
    let refs = format!("{path}/refs");
    let (status, value) = call(fx, api("POST", &refs, Some(token), Some(&body))).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

/// Grant `subject` the role `role` on `model`, as `token`.
async fn grant(fx: &Fixture, token: &str, model: (&str, &str), subject: (&str, &str), role: &str) {
    let (status, value) = put_access(fx, token, model, subject, role).await;
    assert!(status.is_success(), "{status} {value}");
}

/// Sign `ada` in on the source and return the session value of the new cookie.
async fn ada_session(fx: &Fixture) -> String {
    let response = sign_in(fx, "ada", PASSWORD, None).await;
    session_value_of(&response).expect("ada signs in")
}

/// Read `acme/shared` as grace, carol, a stranger with no token and anonymously.
async fn views(fx: &Fixture, grace: &str, carol: &str) -> Vec<StatusCode> {
    let shared = ("acme", "shared");
    vec![
        see(fx, Some(grace), shared).await,
        see(fx, Some(carol), shared).await,
        see(fx, None, shared).await,
    ]
}

/// Every audit event as `(action, target)`.
async fn audit_pairs(fx: &Fixture) -> Vec<(String, String)> {
    fx.state
        .meta
        .list_audit(500)
        .await
        .unwrap()
        .into_iter()
        .map(|event| (event.action, event.target))
        .collect()
}

/// The `ns/name` of every model that `token` sees, from the listing route.
async fn listed(app: &Router, token: &str) -> BTreeSet<(String, String)> {
    let (status, value) = json_at(app, Some(token), "/api/v1/models?limit=100").await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let list: ModelList = serde_json::from_value(value).unwrap();
    list.models
        .into_iter()
        .map(|model| (model.namespace, model.name))
        .collect()
}

/// Push `live revision 1` to `ada/live` and so on, while the backup is written. The pushes and
/// the backup run on the same task, interleaved at every await point.
async fn backup_during_pushes(fx: &Fixture, ada: &str, ada_id: EntityId) -> Vec<u8> {
    let mut bytes = Vec::new();
    let backup = fx.state.meta.write_backup(&mut bytes);
    let pushes = async {
        for data in live_contents().iter().skip(1) {
            let status = push_to(fx, ada, ada_id, ("ada", "live"), data).await;
            assert_eq!(status, StatusCode::CREATED);
        }
    };
    let (end, ()) = tokio::join!(backup, pushes);
    let end = end.unwrap();
    assert!(end.rows > 0, "the backup holds rows");
    bytes
}

/// A new, migrated and empty database in a new data directory that shares the blob directory of
/// `source`, filled from `bytes`, and then served the way `kipu serve` starts.
async fn restore_into_new_dir(source: &Fixture, bytes: &[u8]) -> Fixture {
    let dir = TempDir::new().unwrap();
    let data = dir.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let mut config = Config::defaults(data);
    config.storage.insert(
        DEFAULT_STORAGE.to_owned(),
        StorageKind::Local {
            root: source.data_dir(),
        },
    );
    let empty = open_store(&config).await.unwrap();
    let mut input: &[u8] = bytes;
    empty.read_backup(&mut input).await.unwrap();
    drop(empty);
    let state = AppState::open(config).await.unwrap();
    let app = router(state.clone());
    Fixture { dir, state, app }
}

/// A GET with an optional bearer token: the status and the JSON body.
async fn json_at(app: &Router, token: Option<&str>, path: &str) -> (StatusCode, Value) {
    let response = send(app, api("GET", path, token, None)).await;
    let status = response.status();
    let text = text_of(response).await;
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// A GET with a bearer token: the status and the raw bytes.
async fn bytes_at(app: &Router, token: &str, path: &str) -> (StatusCode, Vec<u8>) {
    let request = Request::builder()
        .method("GET")
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let response = send(app, request).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

/// Pull the main branch of `ns/name` through the router. Every file's bytes must have the BLAKE3
/// and the size that the tree states. Returns the files by path.
async fn pull_checked(
    app: &Router,
    token: &str,
    (ns, name): (&str, &str),
) -> BTreeMap<String, Vec<u8>> {
    let tree_path = format!("/api/v1/models/{ns}/{name}/tree/main");
    let (status, value) = json_at(app, Some(token), &tree_path).await;
    assert_eq!(status, StatusCode::OK, "{ns}/{name}: {value}");
    let tree: TreeResponse = serde_json::from_value(value).unwrap();
    let mut files = BTreeMap::new();
    for entry in tree.entries {
        let path = format!("/models/{ns}/{name}/resolve/main/{}", entry.path);
        let (status, data) = bytes_at(app, token, &path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(Digest::blake3_of(&data), entry.blake3, "{path}");
        assert_eq!(data.len() as u64, entry.size, "{path}");
        files.insert(entry.path, data);
    }
    files
}

/// Every model in `names` pulls with matching digests. The file `f` of a model from the story has
/// the bytes that were pushed; `ada/live` has one of the revisions that were pushed.
async fn assert_every_model_pulls(app: &Router, token: &str, names: &BTreeSet<(String, String)>) {
    for (ns, name) in names {
        let files = pull_checked(app, token, (ns, name)).await;
        let model = models().into_iter().find(|m| m.ns == ns && m.name == name);
        let got = files.get("f");
        if let Some(model) = model {
            assert_eq!(got, Some(&model.data), "{ns}/{name}");
        } else {
            assert!(
                live_contents().iter().any(|c| Some(c) == got),
                "{ns}/{name} holds one of its pushed revisions"
            );
        }
    }
}

#[tokio::test]
async fn a_backup_taken_during_pushes_restores_into_a_working_server() {
    let source = source().await;
    let bytes = backup_during_pushes(&source.fx, &source.ada, source.ada_id).await;
    let restored = restore_into_new_dir(&source.fx, &bytes).await;
    assert_listing_and_pulls(&restored, &source).await;
    assert_tags_kept(&restored, &source).await;
    assert_tokens_and_passwords(&restored, &source).await;
    assert_old_session_refused(&restored, &source).await;
    assert_permissions_kept(&restored, &source).await;
    assert_audit_kept(&restored, &source).await;
    assert_gc_keeps_everything(&restored, &source).await;
    assert_new_push_works(&restored, &source).await;
}

/// The restored server lists the same models, and each of them pulls with matching digests.
async fn assert_listing_and_pulls(restored: &Fixture, source: &Source) {
    let names = listed(&restored.app, &source.ada).await;
    assert_eq!(names, source.models);
    assert_eq!(names.len(), models().len() + 1, "the story has five models");
    assert_every_model_pulls(&restored.app, &source.ada, &names).await;
}

/// The tag made before the backup is still there.
async fn assert_tags_kept(restored: &Fixture, source: &Source) {
    let (status, value) = json_at(
        &restored.app,
        Some(&source.ada),
        "/api/v1/models/ada/notes/refs",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let refs: RefsResponse = serde_json::from_value(value).unwrap();
    assert!(refs.refs.iter().any(|r| r.name == "refs/tags/v1"));
}

/// Tokens made before the backup work, and passwords still sign people in.
async fn assert_tokens_and_passwords(restored: &Fixture, source: &Source) {
    for (token, handle) in [(&source.ada, "ada"), (&source.carol, "carol")] {
        let (status, who) = json_at(&restored.app, Some(token), "/api/v1/whoami").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(who["handle"].as_str(), Some(handle));
    }
    let grace = sign_in(restored, "grace", PASSWORD, None).await;
    assert!(session_value_of(&grace).is_some(), "grace signs in");
    let wrong = sign_in(restored, "grace", "not the password", None).await;
    assert!(
        session_value_of(&wrong).is_none(),
        "a wrong password is refused"
    );
}

/// A web session that existed on the source is not carried over by the backup.
async fn assert_old_session_refused(restored: &Fixture, source: &Source) {
    let cookie = format!("kipu_session={}", source.session);
    let request = get_with("/api/v1/whoami", Some(&cookie), Some(JSON));
    let response = send(&restored.app, request).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// The roles and the reads of `acme/shared` are the same as before the backup.
async fn assert_permissions_kept(restored: &Fixture, source: &Source) {
    let (status, access) = list_access(restored, Some(&source.ada), ("acme", "shared")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(access, source.access_before);
    assert_eq!(source.views_before[0], StatusCode::OK, "grace may read");
    assert_eq!(
        views(restored, &source.grace, &source.carol).await,
        source.views_before
    );
}

/// Every audit event that was recorded before the backup is in the restored log.
async fn assert_audit_kept(restored: &Fixture, source: &Source) {
    let pairs = audit_pairs(restored).await;
    for pair in &source.audit_before {
        assert!(pairs.contains(pair), "missing audit event {pair:?}");
    }
}

/// A garbage collection with confirmation removes nothing that a restored model uses.
async fn assert_gc_keeps_everything(restored: &Fixture, source: &Source) {
    let report = collect(&restored.state, true).await.unwrap();
    assert_eq!(report.revisions_removed, 0);
    for storage in &report.storages {
        assert_eq!(storage.removed.files, 0, "{}", storage.storage);
    }
    assert_every_model_pulls(&restored.app, &source.ada, &source.models).await;
}

/// A push to the restored server and a new model work, and the bytes come back as pushed.
async fn assert_new_push_works(restored: &Fixture, source: &Source) {
    let (ada, ada_id) = (source.ada.as_str(), source.ada_id);
    let data: &[u8] = b"written after the restore";
    assert_eq!(
        push_to(restored, ada, ada_id, ("ada", "notes"), data).await,
        StatusCode::CREATED
    );
    let files = pull_checked(&restored.app, ada, ("ada", "notes")).await;
    assert_eq!(files.get("f").map(Vec::as_slice), Some(data));
    assert_eq!(
        create_in(restored, ada, "ada", "fresh", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(
        push_to(restored, ada, ada_id, ("ada", "fresh"), b"fresh").await,
        StatusCode::CREATED
    );
}
