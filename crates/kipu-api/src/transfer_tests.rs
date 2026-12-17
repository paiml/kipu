// SPDX-License-Identifier: Apache-2.0
//! Tests for models, uploads, commits, browsing and downloads over the JSON API, driven through
//! the real router with API tokens.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::manifest::{Entry, Manifest, Mode};
use kipu_core::wire::{
    CommitResult, CommitsResponse, CompleteRequest, FileDecl, ModelSummary, PreuploadRequest,
    PreuploadResponse, RefsResponse, TreeResponse,
};
use kipu_core::{timestamp, Digest, EntityId};
use serde_json::{json, Value};

use crate::auth_tests::{account_id, make_token, signed_in_cookie};
use crate::tests::{complete_setup, fixture, send, text_of, Fixture, PASSWORD};

pub(crate) const FAR_FUTURE: &str = "2999-01-01T00:00:00Z";
const WRITE: [&str; 1] = ["models:write"];
const MAIN: &str = "refs/heads/main";

/// A JSON API request with an optional bearer token.
pub(crate) fn api(
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&Value>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    match body {
        Some(value) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    }
}

pub(crate) async fn call(fx: &Fixture, req: Request<Body>) -> (StatusCode, Value) {
    let response = send(&fx.app, req).await;
    let status = response.status();
    let text = text_of(response).await;
    (status, serde_json::from_str(&text).unwrap_or(Value::Null))
}

/// A server with `ada` set up and a write token for her.
pub(crate) async fn ada() -> (Fixture, String, EntityId) {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &WRITE, FAR_FUTURE).await;
    (fx, token, id)
}

pub(crate) async fn create(fx: &Fixture, token: &str, name: &str, visibility: &str) -> StatusCode {
    let body = json!({"namespace": "ada", "name": name, "visibility": visibility});
    call(fx, api("POST", "/api/v1/models", Some(token), Some(&body)))
        .await
        .0
}

/// Upload `data` through preupload, one part and complete. Returns the status of complete.
pub(crate) async fn upload(fx: &Fixture, token: &str, name: &str, data: &[u8]) -> StatusCode {
    let decl = FileDecl {
        path: "f".to_owned(),
        size: data.len() as u64,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let request = PreuploadRequest { files: vec![decl] };
    let path = format!("/api/v1/models/ada/{name}/preupload");
    let body = serde_json::to_value(&request).unwrap();
    let (status, value) = call(fx, api("POST", &path, Some(token), Some(&body))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let plan: PreuploadResponse = serde_json::from_value(value).unwrap();
    let Some(missing) = plan.missing.first() else {
        return StatusCode::CREATED;
    };
    let part = missing.part_url.replace("{n}", "1");
    let put = Request::builder()
        .method("PUT")
        .uri(&part)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(data.to_vec()))
        .unwrap();
    assert_eq!(send(&fx.app, put).await.status(), StatusCode::NO_CONTENT);
    let done = CompleteRequest {
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(&done).unwrap();
    call(
        fx,
        api("POST", &missing.complete_url, Some(token), Some(&body)),
    )
    .await
    .0
}

pub(crate) fn manifest(
    author: EntityId,
    files: &[(&str, &[u8])],
    parents: Vec<Digest>,
) -> Manifest {
    let mut entries: Vec<Entry> = files
        .iter()
        .map(|(path, data)| Entry {
            path: (*path).to_owned(),
            blake3: Digest::blake3_of(data),
            sha256: Digest::sha256_of(data),
            size: data.len() as u64,
            mode: Mode::File,
        })
        .collect();
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Manifest {
        format: 1,
        author,
        created_at: timestamp::now_rfc3339(),
        entries,
        message: "test commit".to_owned(),
        parents,
        provenance: None,
    }
}

pub(crate) fn commit_body(manifest: &Manifest, expected: Option<Digest>) -> Value {
    json!({
        "ref": MAIN,
        "expected_head": expected.map(|d| d.to_string()),
        "manifest": serde_json::to_value(manifest).unwrap(),
    })
}

pub(crate) async fn commit(
    fx: &Fixture,
    token: &str,
    name: &str,
    body: &Value,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/ada/{name}/commit");
    call(fx, api("POST", &path, Some(token), Some(body))).await
}

/// Create `name`, upload one file and commit it. Returns the revision.
async fn pushed(fx: &Fixture, token: &str, who: EntityId, name: &str, data: &[u8]) -> Digest {
    assert_eq!(
        create(fx, token, name, "private").await,
        StatusCode::CREATED
    );
    assert_eq!(upload(fx, token, name, data).await, StatusCode::CREATED);
    let m = manifest(who, &[("f", data)], Vec::new());
    let (status, value) = commit(fx, token, name, &commit_body(&m, None)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

#[tokio::test]
async fn creating_a_model_returns_its_summary_and_refuses_a_duplicate() {
    let (fx, token, _) = ada().await;
    let body = json!({"namespace": "ada", "name": "bert"});
    let (status, value) = call(
        &fx,
        api("POST", "/api/v1/models", Some(&token), Some(&body)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let summary: ModelSummary = serde_json::from_value(value).unwrap();
    assert_eq!(summary.visibility, "private");
    assert!(summary.head.is_none());
    let (again, problem) = call(
        &fx,
        api("POST", "/api/v1/models", Some(&token), Some(&body)),
    )
    .await;
    assert_eq!(again, StatusCode::CONFLICT);
    assert!(problem["type"].as_str().unwrap().ends_with("/name-taken"));
}

#[tokio::test]
async fn creation_is_refused_for_anonymous_other_namespaces_and_bad_input() {
    let (fx, token, _) = ada().await;
    let body = json!({"namespace": "ada", "name": "x"});
    assert_eq!(
        call(&fx, api("POST", "/api/v1/models", None, Some(&body)))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let elsewhere = json!({"namespace": "nobody", "name": "x"});
    let (status, _) = call(
        &fx,
        api("POST", "/api/v1/models", Some(&token), Some(&elsewhere)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let grace = fx
        .state
        .meta
        .create_account(kipu_meta::NewAccount {
            handle: "grace".to_owned(),
            display_name: "Grace".to_owned(),
            email: "grace@example.test".to_owned(),
            password_hash: "x".to_owned(),
            instance_admin: false,
        })
        .await
        .unwrap();
    let theirs = make_token(&fx, &grace.id.to_string(), &WRITE, FAR_FUTURE).await;
    assert_eq!(
        create(&fx, &theirs, "x", "private").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        create(&fx, &token, "ok", "gated").await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        create(&fx, &token, "bad name", "private").await,
        StatusCode::BAD_REQUEST
    );
    let read_only = make_token(
        &fx,
        &account_id(&fx, "ada").await.to_string(),
        &["models:read"],
        FAR_FUTURE,
    )
    .await;
    assert_eq!(
        create(&fx, &read_only, "nope", "private").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_full_push_is_visible_in_tree_commits_refs_and_download() {
    let (fx, token, id) = ada().await;
    let revision = pushed(&fx, &token, id, "m", b"hello model").await;
    let (_, tree) = call(
        &fx,
        api("GET", "/api/v1/models/ada/m/tree/main", Some(&token), None),
    )
    .await;
    let tree: TreeResponse = serde_json::from_value(tree).unwrap();
    assert_eq!(tree.revision, revision);
    assert_eq!(tree.entries[0].path, "f");
    assert_eq!(
        tree.entries[0].last_commit.as_ref().unwrap().message,
        "test commit"
    );
    let (_, commits) = call(
        &fx,
        api("GET", "/api/v1/models/ada/m/commits", Some(&token), None),
    )
    .await;
    let commits: CommitsResponse = serde_json::from_value(commits).unwrap();
    assert_eq!(commits.commits.len(), 1);
    assert!(commits.next_cursor.is_none());
    let (_, refs) = call(
        &fx,
        api("GET", "/api/v1/models/ada/m/refs", Some(&token), None),
    )
    .await;
    let refs: RefsResponse = serde_json::from_value(refs).unwrap();
    assert_eq!(refs.refs[0].revision, revision);
    let download = send(
        &fx.app,
        api("GET", "/models/ada/m/resolve/main/f", Some(&token), None),
    )
    .await;
    assert_eq!(download.status(), StatusCode::OK);
    assert_eq!(download.headers()["x-revision"], revision.to_string());
    assert_eq!(text_of(download).await, "hello model");
}

#[tokio::test]
async fn downloads_honor_ranges_and_etags() {
    let (fx, token, id) = ada().await;
    pushed(&fx, &token, id, "r", b"0123456789").await;
    let ranged = Request::builder()
        .uri("/models/ada/r/resolve/main/f")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::RANGE, "bytes=2-4")
        .body(Body::empty())
        .unwrap();
    let response = send(&fx.app, ranged).await;
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(response.headers()[header::CONTENT_RANGE], "bytes 2-4/10");
    let etag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(text_of(response).await, "234");
    let conditional = Request::builder()
        .uri("/models/ada/r/resolve/main/f")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::IF_NONE_MATCH, etag)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&fx.app, conditional).await.status(),
        StatusCode::NOT_MODIFIED
    );
    let beyond = Request::builder()
        .uri("/models/ada/r/resolve/main/f")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::RANGE, "bytes=50-60")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&fx.app, beyond).await.status(),
        StatusCode::RANGE_NOT_SATISFIABLE
    );
}

#[tokio::test]
async fn a_stale_head_is_a_409_naming_the_current_head() {
    let (fx, token, id) = ada().await;
    let first = pushed(&fx, &token, id, "c", b"one").await;
    let mut other = manifest(id, &[("f", b"one")], Vec::new());
    "a different commit".clone_into(&mut other.message);
    let (status, problem) = commit(&fx, &token, "c", &commit_body(&other, None)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(problem["type"].as_str().unwrap().ends_with("/ref-moved"));
    assert!(problem["detail"]
        .as_str()
        .unwrap()
        .contains(&first.to_string()));
    let wrong_parent = manifest(id, &[("f", b"one")], Vec::new());
    let body = commit_body(&wrong_parent, Some(Digest::blake3_of(b"x")));
    assert_eq!(
        commit(&fx, &token, "c", &body).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[tokio::test]
async fn retrying_the_same_commit_returns_the_same_revision() {
    let (fx, token, id) = ada().await;
    assert_eq!(
        create(&fx, &token, "i", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(upload(&fx, &token, "i", b"data").await, StatusCode::CREATED);
    let m = manifest(id, &[("f", b"data")], Vec::new());
    let body = commit_body(&m, None);
    let (first, a) = commit(&fx, &token, "i", &body).await;
    let (second, b) = commit(&fx, &token, "i", &body).await;
    assert_eq!((first, second), (StatusCode::CREATED, StatusCode::CREATED));
    assert_eq!(a["revision"], b["revision"]);
    assert!(b["previous"].is_null());
}

#[tokio::test]
async fn commits_that_break_the_rules_are_refused() {
    let (fx, token, id) = ada().await;
    assert_eq!(
        create(&fx, &token, "bad", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(
        upload(&fx, &token, "bad", b"abc").await,
        StatusCode::CREATED
    );
    let other = EntityId::generate(kipu_core::IdKind::Account);
    let forged = manifest(other, &[("f", b"abc")], Vec::new());
    assert_eq!(
        commit(&fx, &token, "bad", &commit_body(&forged, None))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let missing_blob = manifest(id, &[("f", b"never uploaded")], Vec::new());
    assert_eq!(
        commit(&fx, &token, "bad", &commit_body(&missing_blob, None))
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut unsorted = commit_body(
        &manifest(id, &[("a", b"abc"), ("b", b"abc")], Vec::new()),
        None,
    );
    unsorted["manifest"]["entries"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(
        commit(&fx, &token, "bad", &unsorted).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut signed = commit_body(&manifest(id, &[("f", b"abc")], Vec::new()), None);
    signed["signatures"] = json!([{"key_id": "key_0194f3b0-6d2e-7f10-a3c4-8e5b9d7c1f22", "alg": "ed25519", "sig": "AAAA"}]);
    assert_eq!(
        commit(&fx, &token, "bad", &signed).await.0,
        StatusCode::BAD_REQUEST
    );
    let mut tag = commit_body(&manifest(id, &[("f", b"abc")], Vec::new()), None);
    tag["ref"] = json!("refs/tags/v1");
    assert_eq!(
        commit(&fx, &token, "bad", &tag).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_wrong_digest_at_complete_is_a_422_and_stores_nothing() {
    let (fx, token, _) = ada().await;
    assert_eq!(
        create(&fx, &token, "d", "private").await,
        StatusCode::CREATED
    );
    let claimed = b"claimed bytes";
    let decl = FileDecl {
        path: "f".to_owned(),
        size: claimed.len() as u64,
        blake3: Digest::blake3_of(claimed),
        sha256: Digest::sha256_of(claimed),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let (_, plan) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/d/preupload",
            Some(&token),
            Some(&body),
        ),
    )
    .await;
    let plan: PreuploadResponse = serde_json::from_value(plan).unwrap();
    let missing = &plan.missing[0];
    let put = Request::builder()
        .method("PUT")
        .uri(missing.part_url.replace("{n}", "1"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(b"other bytes!!".to_vec()))
        .unwrap();
    assert_eq!(send(&fx.app, put).await.status(), StatusCode::NO_CONTENT);
    let done = serde_json::to_value(CompleteRequest {
        blake3: decl_b3(claimed),
        sha256: Digest::sha256_of(claimed),
    })
    .unwrap();
    let (status, problem) = call(
        &fx,
        api("POST", &missing.complete_url, Some(&token), Some(&done)),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(problem["type"]
        .as_str()
        .unwrap()
        .ends_with("/digest-mismatch"));
    assert!(!fx.state.meta.blob_exists(decl_b3(claimed)).await.unwrap());
}

fn decl_b3(data: &[u8]) -> Digest {
    Digest::blake3_of(data)
}

#[tokio::test]
async fn parts_must_have_the_exact_length_and_complete_needs_every_part() {
    let (fx, token, _) = ada().await;
    assert_eq!(
        create(&fx, &token, "p", "private").await,
        StatusCode::CREATED
    );
    let data = b"twelve bytes";
    let decl = FileDecl {
        path: "f".to_owned(),
        size: 12,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let (_, plan) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/p/preupload",
            Some(&token),
            Some(&body),
        ),
    )
    .await;
    let plan: PreuploadResponse = serde_json::from_value(plan).unwrap();
    let missing = &plan.missing[0];
    let short = Request::builder()
        .method("PUT")
        .uri(missing.part_url.replace("{n}", "1"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from("short"))
        .unwrap();
    assert_eq!(send(&fx.app, short).await.status(), StatusCode::BAD_REQUEST);
    let done = serde_json::to_value(CompleteRequest {
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    })
    .unwrap();
    let (status, _) = call(
        &fx,
        api("POST", &missing.complete_url, Some(&token), Some(&done)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let beyond = Request::builder()
        .method("PUT")
        .uri(missing.part_url.replace("{n}", "2"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from("x"))
        .unwrap();
    assert_eq!(
        send(&fx.app, beyond).await.status(),
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_second_preupload_resumes_the_session_and_lists_present_blobs() {
    let (fx, token, id) = ada().await;
    pushed(&fx, &token, id, "s", b"same bytes").await;
    let data = b"same bytes";
    let decl = FileDecl {
        path: "f".to_owned(),
        size: 10,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let (_, plan) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/s/preupload",
            Some(&token),
            Some(&body),
        ),
    )
    .await;
    let plan: PreuploadResponse = serde_json::from_value(plan).unwrap();
    assert_eq!(plan.missing, Vec::new());
    assert_eq!(plan.present, vec![Digest::blake3_of(data)]);
    let fresh = FileDecl {
        path: "g".to_owned(),
        size: 3,
        blake3: Digest::blake3_of(b"new"),
        sha256: Digest::sha256_of(b"new"),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![fresh] }).unwrap();
    let (_, first) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/s/preupload",
            Some(&token),
            Some(&body),
        ),
    )
    .await;
    let (_, second) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/s/preupload",
            Some(&token),
            Some(&body),
        ),
    )
    .await;
    assert_eq!(
        first["missing"][0]["upload_id"],
        second["missing"][0]["upload_id"]
    );
}

#[tokio::test]
async fn a_private_model_is_a_404_for_others_and_an_anonymous_caller() {
    let (fx, token, id) = ada().await;
    pushed(&fx, &token, id, "secret", b"hidden").await;
    let anonymous = send(&fx.app, api("GET", "/api/v1/models/ada/secret", None, None)).await;
    assert_eq!(anonymous.status(), StatusCode::NOT_FOUND);
    let missing = send(&fx.app, api("GET", "/api/v1/models/ada/absent", None, None)).await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let (status, list) = call(&fx, api("GET", "/api/v1/models", None, None)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["models"].as_array().unwrap().len(), 0);
    let (_, mine) = call(&fx, api("GET", "/api/v1/models", Some(&token), None)).await;
    assert_eq!(mine["models"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_public_model_is_readable_anonymously_but_not_writable() {
    let (fx, token, _) = ada().await;
    assert_eq!(
        create(&fx, &token, "open", "public").await,
        StatusCode::CREATED
    );
    assert_eq!(
        send(&fx.app, api("GET", "/api/v1/models/ada/open", None, None))
            .await
            .status(),
        StatusCode::OK
    );
    let body = serde_json::to_value(PreuploadRequest { files: Vec::new() }).unwrap();
    let denied = send(
        &fx.app,
        api(
            "POST",
            "/api/v1/models/ada/open/preupload",
            None,
            Some(&body),
        ),
    )
    .await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_scope_and_namespace_limits_apply_to_push() {
    let (fx, _, id) = ada().await;
    let read = make_token(&fx, &id.to_string(), &["models:read"], FAR_FUTURE).await;
    let ada_token = make_token(&fx, &id.to_string(), &WRITE, FAR_FUTURE).await;
    assert_eq!(
        create(&fx, &ada_token, "limited", "private").await,
        StatusCode::CREATED
    );
    let body = serde_json::to_value(PreuploadRequest { files: Vec::new() }).unwrap();
    let path = "/api/v1/models/ada/limited/preupload";
    assert_eq!(
        call(&fx, api("POST", path, Some(&read), Some(&body)))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let read_tree = call(
        &fx,
        api("GET", "/api/v1/models/ada/limited/refs", Some(&read), None),
    )
    .await;
    assert_eq!(read_tree.0, StatusCode::OK);
}

#[tokio::test]
async fn an_unsupported_protocol_version_is_refused_and_a_missing_one_is_served() {
    let (fx, token, _) = ada().await;
    let wrong = Request::builder()
        .uri("/api/v1/whoami")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("kipu-protocol", "2")
        .body(Body::empty())
        .unwrap();
    let response = send(&fx.app, wrong).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(text_of(response).await.contains("unsupported-protocol"));
    let right = Request::builder()
        .uri("/api/v1/whoami")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("kipu-protocol", "1")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&fx.app, right).await.status(), StatusCode::OK);
    assert_eq!(
        send(&fx.app, api("GET", "/api/v1/whoami", Some(&token), None))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn history_walks_first_parents_with_a_cursor() {
    let (fx, token, id) = ada().await;
    let first = pushed(&fx, &token, id, "h", b"v1").await;
    assert_eq!(upload(&fx, &token, "h", b"v2").await, StatusCode::CREATED);
    let m = manifest(id, &[("f", b"v2")], vec![first]);
    let (status, _) = commit(&fx, &token, "h", &commit_body(&m, Some(first))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, page) = call(
        &fx,
        api(
            "GET",
            "/api/v1/models/ada/h/commits?limit=1",
            Some(&token),
            None,
        ),
    )
    .await;
    let page: CommitsResponse = serde_json::from_value(page).unwrap();
    assert_eq!(page.commits.len(), 1);
    assert_eq!(
        page.next_cursor.as_deref(),
        Some(first.to_string().as_str())
    );
    let path = format!("/api/v1/models/ada/h/commits?cursor={first}");
    let (_, rest) = call(&fx, api("GET", &path, Some(&token), None)).await;
    let rest: CommitsResponse = serde_json::from_value(rest).unwrap();
    assert_eq!(rest.commits.len(), 1);
    assert!(rest.next_cursor.is_none());
    let (_, tree) = call(
        &fx,
        api("GET", "/api/v1/models/ada/h/tree/main", Some(&token), None),
    )
    .await;
    let tree: TreeResponse = serde_json::from_value(tree).unwrap();
    assert_eq!(tree.entries[0].blake3, Digest::blake3_of(b"v2"));
}

#[tokio::test]
async fn the_browser_creates_a_model_and_sees_its_page() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &WRITE, FAR_FUTURE).await;
    let form = send(
        &fx.app,
        crate::auth_tests::get_with("/models/new", Some(&cookie), Some("text/html")),
    )
    .await;
    assert_eq!(form.status(), StatusCode::OK);
    let csrf = crate::tests::cookie_of(&form).unwrap();
    let body = crate::tests::encode(&[
        ("name", "ui-model"),
        ("visibility", "public"),
        ("csrf", &csrf),
    ]);
    let post = Request::builder()
        .method("POST")
        .uri("/models/new")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, format!("{cookie}; kipu_csrf={csrf}"))
        .header(header::ACCEPT, "text/html")
        .body(Body::from(body))
        .unwrap();
    let response = send(&fx.app, post).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/models/ada/ui-model");
    let empty = send(&fx.app, api("GET", "/models/ada/ui-model", None, None)).await;
    assert_eq!(empty.status(), StatusCode::OK);
    assert!(text_of(empty).await.contains("This model is empty"));
    assert_eq!(
        upload(&fx, &token, "ui-model", b"weights").await,
        StatusCode::CREATED
    );
    let m = manifest(id, &[("weights.bin", b"weights")], Vec::new());
    assert_eq!(
        commit(&fx, &token, "ui-model", &commit_body(&m, None))
            .await
            .0,
        StatusCode::CREATED
    );
    let page = text_of(send(&fx.app, api("GET", "/models/ada/ui-model", None, None)).await).await;
    assert!(page.contains("No model card yet"));
    let files = text_of(
        send(
            &fx.app,
            api("GET", "/models/ada/ui-model/files", None, None),
        )
        .await,
    )
    .await;
    assert!(files.contains("weights.bin"));
    let home = text_of(send(&fx.app, api("GET", "/", None, None)).await).await;
    assert!(home.contains("ada/ui-model"));
    let history = send(
        &fx.app,
        api("GET", "/models/ada/ui-model/commits", None, None),
    )
    .await;
    assert!(text_of(history).await.contains("test commit"));
}

#[tokio::test]
async fn a_private_model_page_is_not_found_for_a_visitor() {
    let (fx, token, _) = ada().await;
    assert_eq!(
        create(&fx, &token, "hush", "private").await,
        StatusCode::CREATED
    );
    let visitor = Request::builder()
        .uri("/models/ada/hush")
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&fx.app, visitor).await.status(), StatusCode::NOT_FOUND);
    let namespace = Request::builder()
        .uri("/models/ada")
        .header(header::ACCEPT, "text/html")
        .body(Body::empty())
        .unwrap();
    let page = send(&fx.app, namespace).await;
    assert_eq!(page.status(), StatusCode::OK);
    assert!(!text_of(page).await.contains("hush"));
}
