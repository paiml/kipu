// SPDX-License-Identifier: Apache-2.0
//! The browser uploader's server side: commits made from tree changes, the CSRF rule for session
//! calls to the API, the upload page, and the assets and policy the uploader needs.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::manifest::Manifest;
use kipu_core::wire::CommitResult;
use kipu_core::Digest;
use serde_json::{json, Value};

use crate::auth_tests::{account_id, get_with, make_token, signed_in_cookie};
use crate::tests::{cookie_of, fixture, send, text_of, Fixture, HTML};
use crate::transfer_tests::{ada, api, call, create, upload, FAR_FUTURE};

/// The BLAKE3 hex of `data`, which is how a change names a file.
fn hex(data: &[u8]) -> String {
    Digest::blake3_of(data).hex()
}

async fn changes(fx: &Fixture, token: &str, name: &str, body: &Value) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/ada/{name}/commit");
    call(fx, api("POST", &path, Some(token), Some(body))).await
}

fn put(path: &str, data: &[u8]) -> Value {
    json!({"op": "put", "path": path, "blake3": hex(data)})
}

fn body(head: Option<&str>, message: &str, changes: &[Value]) -> Value {
    json!({"ref": "refs/heads/main", "expected_head": head, "message": message, "changes": changes})
}

async fn tree_paths(fx: &Fixture, token: &str, name: &str) -> Vec<String> {
    let path = format!("/api/v1/models/ada/{name}/tree/main");
    let (_, tree) = call(fx, api("GET", &path, Some(token), None)).await;
    tree["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_changes_commit_builds_the_manifest_and_keeps_untouched_files() {
    let (fx, token, id) = ada().await;
    assert_eq!(
        create(&fx, &token, "w", "private").await,
        StatusCode::CREATED
    );
    for data in [b"one".as_slice(), b"two", b"three"] {
        assert_eq!(upload(&fx, &token, "w", data).await, StatusCode::CREATED);
    }
    let (status, first) = changes(
        &fx,
        &token,
        "w",
        &body(
            None,
            "first",
            &[put("a.txt", b"one"), put("dir/b.txt", b"two")],
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    let first: CommitResult = serde_json::from_value(first).unwrap();
    let head = first.revision.to_string();
    let second = body(
        Some(&head),
        "second",
        &[
            put("c.txt", b"three"),
            json!({"op": "delete", "path": "a.txt"}),
        ],
    );
    let (status, value) = changes(&fx, &token, "w", &second).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(tree_paths(&fx, &token, "w").await, ["c.txt", "dir/b.txt"]);
    let revision: CommitResult = serde_json::from_value(value).unwrap();
    let record = fx
        .state
        .meta
        .get_revision(
            fx.state
                .meta
                .get_repo("ada", "w")
                .await
                .unwrap()
                .unwrap()
                .id,
            revision.revision,
        )
        .await
        .unwrap()
        .unwrap();
    let manifest = Manifest::from_canonical_bytes(&record.manifest_bytes).unwrap();
    assert_eq!(manifest.author, id);
    assert_eq!(manifest.message, "second");
    assert_eq!(manifest.parents, [first.revision]);
    assert_eq!(manifest.entries[0].sha256, Digest::sha256_of(b"three"));
}

#[tokio::test]
async fn changes_that_break_the_rules_are_refused() {
    let (fx, token, _) = ada().await;
    assert_eq!(
        create(&fx, &token, "bad", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(upload(&fx, &token, "bad", b"x").await, StatusCode::CREATED);
    let cases = [
        (
            "a file that was never uploaded",
            body(None, "m", &[put("a", b"never")]),
        ),
        ("an empty message", body(None, "  ", &[put("a", b"x")])),
        ("a bad path", body(None, "m", &[put("../a", b"x")])),
        (
            "deleting a file that is not there",
            body(None, "m", &[json!({"op": "delete", "path": "ghost"})]),
        ),
        (
            "a put without a digest",
            body(None, "m", &[json!({"op": "put", "path": "a"})]),
        ),
        (
            "an unknown head",
            body(
                Some(&Digest::blake3_of(b"z").to_string()),
                "m",
                &[put("a", b"x")],
            ),
        ),
    ];
    for (what, request) in cases {
        let (status, _) = changes(&fx, &token, "bad", &request).await;
        assert!(status.is_client_error(), "{what}: {status}");
    }
    let mut both = body(None, "m", &[put("a", b"x")]);
    both["manifest"] = json!({"format": 1});
    assert_eq!(
        changes(&fx, &token, "bad", &both).await.0,
        StatusCode::BAD_REQUEST
    );
    let neither = json!({"ref": "refs/heads/main", "expected_head": null});
    assert_eq!(
        changes(&fx, &token, "bad", &neither).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_stale_head_in_a_changes_commit_is_a_409() {
    let (fx, token, _) = ada().await;
    assert_eq!(
        create(&fx, &token, "race", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(upload(&fx, &token, "race", b"x").await, StatusCode::CREATED);
    let first = body(None, "first", &[put("a", b"x")]);
    assert_eq!(
        changes(&fx, &token, "race", &first).await.0,
        StatusCode::CREATED
    );
    let (status, problem) =
        changes(&fx, &token, "race", &body(None, "again", &[put("b", b"x")])).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(problem["type"].as_str().unwrap().ends_with("/ref-moved"));
}

/// A browser session for `ada` with the CSRF value its pages carry.
async fn browser(fx: &Fixture) -> (String, String) {
    let cookie = signed_in_cookie(fx).await;
    let page = send(
        &fx.app,
        get_with("/settings/profile", Some(&cookie), Some(HTML)),
    )
    .await;
    let csrf = cookie_of(&page).unwrap();
    (format!("{cookie}; kipu_csrf={csrf}"), csrf)
}

fn session_request(
    method: &str,
    path: &str,
    cookie: &str,
    csrf: Option<&str>,
    json: &Value,
) -> Request<Body> {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(csrf) = csrf {
        builder = builder.header("x-csrf-token", csrf);
    }
    builder.body(Body::from(json.to_string())).unwrap()
}

#[tokio::test]
async fn a_session_call_to_the_api_needs_the_csrf_header() {
    let fx = fixture().await;
    let (cookie, csrf) = browser(&fx).await;
    let create_body = json!({"namespace": "ada", "name": "web", "visibility": "private"});
    let without = session_request("POST", "/api/v1/models", &cookie, None, &create_body);
    assert_eq!(send(&fx.app, without).await.status(), StatusCode::FORBIDDEN);
    let wrong = session_request(
        "POST",
        "/api/v1/models",
        &cookie,
        Some("not-the-value"),
        &create_body,
    );
    assert_eq!(send(&fx.app, wrong).await.status(), StatusCode::FORBIDDEN);
    let right = session_request("POST", "/api/v1/models", &cookie, Some(&csrf), &create_body);
    assert_eq!(send(&fx.app, right).await.status(), StatusCode::CREATED);
    let read = Request::builder()
        .uri("/api/v1/models/ada/web")
        .header(header::COOKIE, &cookie)
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        send(&fx.app, read).await.status(),
        StatusCode::OK,
        "reads need no header"
    );
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &["models:write"], FAR_FUTURE).await;
    let bearer = api(
        "POST",
        "/api/v1/models",
        Some(&token),
        Some(&json!({"namespace": "ada", "name": "tok"})),
    );
    assert_eq!(
        send(&fx.app, bearer).await.status(),
        StatusCode::CREATED,
        "tokens need no header"
    );
}

#[tokio::test]
async fn the_upload_page_is_for_people_who_may_push() {
    let fx = fixture().await;
    let (cookie, csrf) = browser(&fx).await;
    let create_body = json!({"namespace": "ada", "name": "up", "visibility": "private"});
    let made = session_request("POST", "/api/v1/models", &cookie, Some(&csrf), &create_body);
    assert_eq!(send(&fx.app, made).await.status(), StatusCode::CREATED);
    let page = send(
        &fx.app,
        get_with("/models/ada/up/upload", Some(&cookie), Some(HTML)),
    )
    .await;
    assert_eq!(page.status(), StatusCode::OK);
    let html = text_of(page).await;
    assert!(html.contains("id=\"uploader\"") && html.contains("data-csrf="));
    let anonymous = send(&fx.app, get_with("/models/ada/up/upload", None, Some(HTML))).await;
    assert_eq!(
        anonymous.status(),
        StatusCode::NOT_FOUND,
        "a private model is absent to visitors"
    );
    assert!(text_of(
        send(
            &fx.app,
            get_with("/models/ada/up/files", Some(&cookie), Some(HTML))
        )
        .await
    )
    .await
    .contains("/models/ada/up/upload"));
}

#[tokio::test]
async fn the_uploader_assets_and_policy_are_served() {
    let fx = fixture().await;
    let (cookie, _) = browser(&fx).await;
    let wasm = send(
        &fx.app,
        get_with("/static/uploader.wasm", Some(&cookie), None),
    )
    .await;
    assert_eq!(wasm.status(), StatusCode::OK);
    assert_eq!(wasm.headers()[header::CONTENT_TYPE], "application/wasm");
    let script = send(
        &fx.app,
        get_with("/static/uploader.js", Some(&cookie), None),
    )
    .await;
    assert_eq!(script.status(), StatusCode::OK);
    let policy = script.headers()[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(policy.contains("'wasm-unsafe-eval'") && policy.contains("connect-src 'self'"));
    assert!(!policy.contains("'unsafe-eval'") && !policy.contains("'unsafe-inline'"));
}

#[tokio::test]
async fn static_files_are_revalidated_not_served_stale() {
    let fx = fixture().await;
    let first = send(&fx.app, get_with("/static/theme.js", None, None)).await;
    assert_eq!(first.status(), StatusCode::OK);
    assert_eq!(first.headers()[header::CACHE_CONTROL], "public, no-cache");
    let etag = first.headers()[header::ETAG].to_str().unwrap().to_owned();
    let again = Request::builder()
        .uri("/static/theme.js")
        .header(header::IF_NONE_MATCH, &etag)
        .body(Body::empty())
        .unwrap();
    let revalidated = send(&fx.app, again).await;
    assert_eq!(revalidated.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(revalidated.headers()[header::ETAG], etag.as_str());
    assert_eq!(text_of(revalidated).await, "");
    let other = Request::builder()
        .uri("/static/theme.js")
        .header(header::IF_NONE_MATCH, "\"different\"")
        .body(Body::empty())
        .unwrap();
    assert_eq!(send(&fx.app, other).await.status(), StatusCode::OK);
}
