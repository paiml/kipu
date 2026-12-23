// SPDX-License-Identifier: Apache-2.0
//! Tests for purging bytes: preview and confirm, the 410 answers, the tree state, refused
//! re-uploads and the request checks.

use axum::http::{header, StatusCode};
use kipu_core::wire::{FileDecl, PreuploadRequest, PurgeResponse, TreeResponse};
use kipu_core::Digest;
use serde_json::{json, Value};

use crate::config::DEFAULT_STORAGE;
use crate::lifecycle_tests::{
    audit_count, commit_files, fetch, is_problem, push, req, users, users_with, Users,
};
use crate::transfer_tests::{api, call, commit_body, manifest};

const PURGE: &str = "/api/v1/models/ada/m/purge";
const SECRET: &[u8] = b"secret bytes";

async fn purge(u: &Users, token: &str, body: &Value) -> (StatusCode, Value) {
    req(&u.fx, "POST", PURGE, Some(token), Some(body)).await
}

async fn secret_model(u: &Users) -> Digest {
    push(u, "m", "private", &[("f", SECRET), ("other", b"harmless")]).await
}

fn hex_of(data: &[u8]) -> String {
    Digest::blake3_of(data).hex()
}

#[tokio::test]
async fn without_confirm_nothing_is_removed_and_the_preview_names_the_bytes() {
    let u = users().await;
    secret_model(&u).await;
    let body = json!({"path": "f", "reason": "takedown"});
    let (status, value) = purge(&u, &u.ada, &body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let preview: PurgeResponse = serde_json::from_value(value.clone()).unwrap();
    assert!(!preview.purged);
    assert_eq!(preview.blake3, Digest::blake3_of(SECRET));
    assert_eq!(value["blake3"], hex_of(SECRET));
    assert_eq!(preview.size, SECRET.len() as u64);
    assert_eq!(preview.repositories, ["ada/m"]);
    assert_eq!(preview.hidden_repositories, 0);
    let (status, _, bytes) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!((status, bytes.as_bytes()), (StatusCode::OK, SECRET));
    assert_eq!(audit_count(&u.fx, "blob.purge").await, 0);
}

#[tokio::test]
async fn a_confirmed_purge_answers_410_whole_ranged_and_conditional() {
    let u = users().await;
    secret_model(&u).await;
    let (_, headers, _) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    let etag = headers[header::ETAG].to_str().unwrap().to_owned();
    let body = json!({"path": "f", "reason": " court order ", "confirm": true});
    let (status, value) = purge(&u, &u.ada, &body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["purged"], true);
    let path = "/models/ada/m/resolve/main/f";
    let requests: [&[(&str, &str)]; 3] = [
        &[],
        &[("range", "bytes=0-3")],
        &[("if-none-match", etag.as_str())],
    ];
    for extra in requests {
        let (status, _, text) = fetch(&u.fx, path, Some(&u.ada), extra).await;
        assert_eq!(status, StatusCode::GONE, "{extra:?}");
        let problem: Value = serde_json::from_str(&text).unwrap();
        assert!(is_problem(&problem, "purged"));
    }
    let (status, _, text) =
        fetch(&u.fx, "/models/ada/m/resolve/main/other", Some(&u.ada), &[]).await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "harmless"));
    let blob = Digest::blake3_of(SECRET);
    let stone = u.fx.state.meta.tombstone(blob).await.unwrap().unwrap();
    assert_eq!(stone.reason, "court order");
    assert!(stone.refuse_reupload);
    let default =
        u.fx.state
            .blobs
            .get(DEFAULT_STORAGE)
            .expect("default backend");
    assert!(default.head(&blob).await.unwrap().is_none());
}

#[tokio::test]
async fn the_tree_marks_purged_entries() {
    let u = users().await;
    secret_model(&u).await;
    purge(
        &u,
        &u.ada,
        &json!({"path": "f", "reason": "r", "confirm": true}),
    )
    .await;
    let (_, value) = req(
        &u.fx,
        "GET",
        "/api/v1/models/ada/m/tree/main",
        Some(&u.ada),
        None,
    )
    .await;
    let tree: TreeResponse = serde_json::from_value(value).unwrap();
    let states: Vec<(&str, &str)> = tree
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e.state.as_str()))
        .collect();
    assert_eq!(states, [("f", "purged"), ("other", "present")]);
}

#[tokio::test]
async fn purging_twice_is_ok_and_audited_once_with_the_digest_and_reason() {
    let u = users().await;
    secret_model(&u).await;
    let body = json!({"path": "f", "reason": "first", "confirm": true});
    for _ in 0..2 {
        let (status, value) = purge(&u, &u.ada, &body).await;
        assert_eq!((status, &value["purged"]), (StatusCode::OK, &json!(true)));
    }
    assert_eq!(audit_count(&u.fx, "blob.purge").await, 1);
    let events = u.fx.state.meta.list_audit(500).await.unwrap();
    let event = events.iter().find(|e| e.action == "blob.purge").unwrap();
    assert_eq!(event.target, "ada/m");
    let detail: Value = serde_json::from_str(&event.detail).unwrap();
    assert_eq!(detail["reason"], "first");
    assert_eq!(detail["blake3"], Digest::blake3_of(SECRET).to_string());
    let by_hash = json!({"blake3": hex_of(SECRET), "reason": "again"});
    let (_, value) = purge(&u, &u.ada, &by_hash).await;
    assert_eq!(value["size"], SECRET.len());
}

#[tokio::test]
async fn a_blob_can_be_named_by_its_hash_but_only_when_the_model_lists_it() {
    let u = users().await;
    secret_model(&u).await;
    push(&u, "n", "private", &[("g", b"in another model")]).await;
    let body = json!({"blake3": hex_of(SECRET), "reason": "r", "confirm": true});
    assert_eq!(purge(&u, &u.ada, &body).await.1["purged"], true);
    let elsewhere = json!({"blake3": hex_of(b"in another model"), "reason": "r"});
    let (status, value) = purge(&u, &u.ada, &elsewhere).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&value, "not-found"));
    let unknown = json!({"blake3": hex_of(b"never uploaded"), "reason": "r"});
    assert_eq!(purge(&u, &u.ada, &unknown).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_path_is_looked_up_in_the_named_revision() {
    let u = users().await;
    let first = secret_model(&u).await;
    commit_files(&u, "m", &[("f", b"newer")], Some(first)).await;
    let old = json!({"path": "f", "revision": first.to_string(), "reason": "r"});
    assert_eq!(purge(&u, &u.ada, &old).await.1["blake3"], hex_of(SECRET));
    let head = json!({"path": "f", "reason": "r"});
    assert_eq!(purge(&u, &u.ada, &head).await.1["blake3"], hex_of(b"newer"));
    let missing = json!({"path": "nope", "reason": "r"});
    assert_eq!(purge(&u, &u.ada, &missing).await.0, StatusCode::NOT_FOUND);
    let bad_rev = json!({"path": "f", "revision": "no-such", "reason": "r"});
    assert_eq!(purge(&u, &u.ada, &bad_rev).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_malformed_request_is_a_400_and_removes_nothing() {
    let u = users().await;
    secret_model(&u).await;
    let long = "x".repeat(501);
    let cases = [
        json!({"path": "f", "blake3": hex_of(SECRET), "reason": "r", "confirm": true}),
        json!({"reason": "r", "confirm": true}),
        json!({"path": "f", "reason": "", "confirm": true}),
        json!({"path": "f", "reason": "   ", "confirm": true}),
        json!({"path": "f", "reason": long, "confirm": true}),
        json!({"blake3": "not-hex", "reason": "r", "confirm": true}),
        json!({"blake3": hex_of(SECRET).to_uppercase(), "reason": "r", "confirm": true}),
        json!({"path": "f", "confirm": true}),
    ];
    for body in cases {
        let (status, value) = purge(&u, &u.ada, &body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(is_problem(&value, "invalid-request"));
    }
    let exactly = "x".repeat(500);
    let body = json!({"path": "f", "reason": exactly});
    assert_eq!(purge(&u, &u.ada, &body).await.0, StatusCode::OK);
    assert_eq!(audit_count(&u.fx, "blob.purge").await, 0);
}

#[tokio::test]
async fn only_a_repository_admin_with_the_admin_scope_can_purge() {
    let u = users().await;
    secret_model(&u).await;
    let body = json!({"path": "f", "reason": "r", "confirm": true});
    assert_eq!(purge(&u, &u.grace, &body).await.0, StatusCode::NOT_FOUND);
    assert_eq!(
        req(&u.fx, "POST", PURGE, None, Some(&body)).await.0,
        StatusCode::NOT_FOUND
    );
    let write = crate::auth_tests::make_token(
        &u.fx,
        &u.ada_id.to_string(),
        &["models:write"],
        crate::transfer_tests::FAR_FUTURE,
    )
    .await;
    assert_eq!(purge(&u, &write, &body).await.0, StatusCode::FORBIDDEN);
    let public = json!({"visibility": "public"});
    req(
        &u.fx,
        "PATCH",
        "/api/v1/models/ada/m",
        Some(&u.ada),
        Some(&public),
    )
    .await;
    assert_eq!(purge(&u, &u.grace, &body).await.0, StatusCode::FORBIDDEN);
    let (_, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/f", None, &[]).await;
    assert_eq!(text, "secret bytes", "nothing was removed");
}

/// Give `grace` a repository that lists the same bytes as `ada/m`, committed by `ada`.
async fn share_with_grace(u: &Users) {
    let body = json!({"namespace": "grace", "name": "x"});
    let (status, _) = req(&u.fx, "POST", "/api/v1/models", Some(&u.grace), Some(&body)).await;
    assert_eq!(status, StatusCode::CREATED);
    let m = manifest(u.ada_id, &[("copy", SECRET)], Vec::new());
    let path = "/api/v1/models/grace/x/commit";
    let (status, value) = call(
        &u.fx,
        api("POST", path, Some(&u.ada), Some(&commit_body(&m, None))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

#[tokio::test]
async fn the_preview_lists_only_the_callers_repositories_and_counts_the_rest() {
    let u = users().await;
    secret_model(&u).await;
    share_with_grace(&u).await;
    let body = json!({"blake3": hex_of(SECRET), "reason": "r"});
    let (_, value) = purge(&u, &u.ada, &body).await;
    assert_eq!(value["repositories"], json!(["ada/m", "grace/x"]));
    assert_eq!(value["hidden_repositories"], 0, "an administrator sees all");
    let theirs = "/api/v1/models/grace/x/purge";
    let (status, value) = req(&u.fx, "POST", theirs, Some(&u.grace), Some(&body)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["repositories"], json!(["grace/x"]));
    assert_eq!(value["hidden_repositories"], 1);
}

async fn preupload_status(u: &Users, data: &[u8]) -> (StatusCode, Value) {
    let decl = FileDecl {
        path: "again".to_owned(),
        size: data.len() as u64,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let path = "/api/v1/models/ada/m/preupload";
    req(&u.fx, "POST", path, Some(&u.ada), Some(&body)).await
}

#[tokio::test]
async fn purged_bytes_cannot_be_uploaded_again_by_default() {
    let u = users().await;
    secret_model(&u).await;
    purge(
        &u,
        &u.ada,
        &json!({"path": "f", "reason": "r", "confirm": true}),
    )
    .await;
    let (status, value) = preupload_status(&u, SECRET).await;
    assert_eq!(status, StatusCode::GONE, "{value}");
    assert!(is_problem(&value, "purged"));
    assert_eq!(
        value["detail"],
        "These bytes were removed and cannot be uploaded again."
    );
    let fine = preupload_status(&u, b"fresh bytes").await;
    assert_eq!(fine.0, StatusCode::OK);
}

#[tokio::test]
async fn one_purged_digest_refuses_the_whole_preupload() {
    let u = users().await;
    secret_model(&u).await;
    purge(
        &u,
        &u.ada,
        &json!({"path": "f", "reason": "r", "confirm": true}),
    )
    .await;
    let files = [(&b"fresh bytes"[..], "a"), (SECRET, "b")].map(|(data, path)| FileDecl {
        path: path.to_owned(),
        size: data.len() as u64,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    });
    let body = serde_json::to_value(PreuploadRequest {
        files: files.to_vec(),
    })
    .unwrap();
    let path = "/api/v1/models/ada/m/preupload";
    let (status, _) = req(&u.fx, "POST", path, Some(&u.ada), Some(&body)).await;
    assert_eq!(status, StatusCode::GONE);
}

#[tokio::test]
async fn with_reupload_allowed_the_bytes_come_back() {
    let u = users_with(|config| config.limits.refuse_purged_reupload = false).await;
    secret_model(&u).await;
    purge(
        &u,
        &u.ada,
        &json!({"path": "f", "reason": "r", "confirm": true}),
    )
    .await;
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!(status, StatusCode::GONE);
    let (status, value) = preupload_status(&u, SECRET).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        value["missing"].as_array().unwrap().len(),
        1,
        "it must be sent again"
    );
    let sent = crate::transfer_tests::upload(&u.fx, &u.ada, "m", SECRET).await;
    assert_eq!(sent, StatusCode::CREATED);
    let (status, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "secret bytes"));
}

#[tokio::test]
async fn the_files_page_marks_a_purged_file_and_offers_no_download() {
    use crate::auth_tests::{get_with, session_value_of, sign_in};
    use crate::tests::{send, text_of, HTML, PASSWORD};

    let u = users().await;
    secret_model(&u).await;
    let body = json!({"path": "f", "reason": "takedown", "confirm": true});
    assert_eq!(purge(&u, &u.ada, &body).await.0, StatusCode::OK);
    let response = sign_in(&u.fx, "ada", PASSWORD, None).await;
    let cookie = format!("kipu_session={}", session_value_of(&response).unwrap());
    let page = send(
        &u.fx.app,
        get_with("/models/ada/m/files", Some(&cookie), Some(HTML)),
    )
    .await;
    let html = text_of(page).await;
    assert!(html.contains("Purged"), "the purged file is marked");
    assert!(!html.contains("aria-label=\"Download f\""));
    assert!(
        html.contains("aria-label=\"Download other\""),
        "others still download"
    );
}
