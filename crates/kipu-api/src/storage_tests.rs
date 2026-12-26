// SPDX-License-Identifier: Apache-2.0
//! Repositories on several backends: bytes go to the repository's backend, a copy on another
//! backend does not count as stored, purge clears every backend, the administration page lists
//! every backend, and a repository on a backend the configuration no longer has is refused.

use std::fs;

use axum::body::Body;
use axum::http::{header, HeaderMap, Request, StatusCode};
use kipu_core::wire::{CompleteRequest, FileDecl, PreuploadRequest, PreuploadResponse};
use kipu_core::{Digest, Visibility};
use kipu_meta::NewRepo;
use serde_json::{json, Value};
use tempfile::TempDir;

use crate::auth_tests::{account_id, get_with, make_token};
use crate::config::{Config, StorageKind, DEFAULT_STORAGE};
use crate::lifecycle_tests::fetch;
use crate::s3_settings::{CredentialRef, S3Settings};
use crate::settings_tests::session_for;
use crate::state::AppState;
use crate::tests::{
    complete_setup, fixture, fixture_with_config, get, send, text_of, Fixture, HTML, PASSWORD,
};
use crate::transfer_tests::{api, call, commit, commit_body, manifest, upload, FAR_FUTURE};

const DATA: &[u8] = b"bytes shared by two repositories";
const ARCHIVE: &str = "archive";
const SECRET_KEY: &str = "SECRETKEYVALUE0123456789";
const ACCESS_KEY: &str = "ACCESSKEYVALUE0123";

/// A server with `default` and a second local backend called `archive`, and `ada` with a write
/// token. The returned directory holds the second backend and must outlive the test.
async fn two_backends() -> (Fixture, String, TempDir) {
    let archive = TempDir::new().unwrap();
    let root = archive.path().to_path_buf();
    let fx = fixture_with_config(move |config| {
        config
            .storage
            .insert(ARCHIVE.to_owned(), StorageKind::Local { root });
    })
    .await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &["models:write"], FAR_FUTURE).await;
    (fx, token, archive)
}

/// Create `ada/name` on the named backend through the JSON API.
async fn create_on(
    fx: &Fixture,
    token: &str,
    name: &str,
    visibility: &str,
    storage: &str,
) -> StatusCode {
    let body = json!({
        "namespace": "ada",
        "name": name,
        "visibility": visibility,
        "storage": storage,
    });
    call(fx, api("POST", "/api/v1/models", Some(token), Some(&body)))
        .await
        .0
}

/// A repository of `ada` on the named backend, created without the HTTP API.
async fn repo_on(fx: &Fixture, name: &str, backend: &str) {
    let new = NewRepo {
        namespace: "ada".to_owned(),
        name: name.to_owned(),
        visibility: Visibility::Private,
        storage_backend: backend.to_owned(),
    };
    fx.state.meta.create_repo(new).await.unwrap();
}

/// The declaration of `DATA` with the given SHA-256.
fn decl(sha256: Digest) -> FileDecl {
    FileDecl {
        path: "f".to_owned(),
        size: DATA.len() as u64,
        blake3: Digest::blake3_of(DATA),
        sha256,
    }
}

async fn preupload(fx: &Fixture, token: &str, name: &str, file: FileDecl) -> PreuploadResponse {
    let body = serde_json::to_value(PreuploadRequest { files: vec![file] }).unwrap();
    let path = format!("/api/v1/models/ada/{name}/preupload");
    let (status, value) = call(fx, api("POST", &path, Some(token), Some(&body))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    serde_json::from_value(value).unwrap()
}

/// Send `DATA` as the one part of a session.
async fn put_data(fx: &Fixture, token: &str, url: &str) -> StatusCode {
    let request = Request::builder()
        .method("PUT")
        .uri(url.replace("{n}", "1"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(DATA.to_vec()))
        .unwrap();
    send(&fx.app, request).await.status()
}

async fn complete(fx: &Fixture, token: &str, url: &str, sha256: Digest) -> (StatusCode, Value) {
    let body = serde_json::to_value(CompleteRequest {
        blake3: Digest::blake3_of(DATA),
        sha256,
    })
    .unwrap();
    call(fx, api("POST", url, Some(token), Some(&body))).await
}

/// Whether the bytes of `DATA` are in the store of `backend`.
async fn present_on(fx: &Fixture, backend: &str) -> bool {
    let store = fx.state.blobs.get(backend).unwrap();
    store
        .head(&Digest::blake3_of(DATA))
        .await
        .unwrap()
        .is_some()
}

/// Whether the metadata locates `DATA` on `backend`.
async fn located_on(fx: &Fixture, backend: &str) -> bool {
    fx.state
        .meta
        .blob_on(Digest::blake3_of(DATA), backend)
        .await
        .unwrap()
        .is_some()
}

/// Upload each file, then commit them as `ada` to `name` on `main`.
async fn commit_to(fx: &Fixture, token: &str, name: &str, files: &[(&str, &[u8])]) {
    let author = account_id(fx, "ada").await;
    for (_, data) in files {
        assert_eq!(upload(fx, token, name, data).await, StatusCode::CREATED);
    }
    let m = manifest(author, files, Vec::new());
    let (status, value) = commit(fx, token, name, &commit_body(&m, None)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
}

fn resolve_path(name: &str) -> String {
    format!("/models/ada/{name}/resolve/main/f")
}

/// A GET of the file `f` of `ada/name` with the given token and extra headers.
async fn read(
    fx: &Fixture,
    token: Option<&str>,
    name: &str,
    extra: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    fetch(fx, &resolve_path(name), token, extra).await
}

/// The administration page of `ada` as text, with its status.
async fn storage_page(fx: &Fixture) -> (StatusCode, String) {
    let cookie = session_for(fx, "ada", PASSWORD).await;
    let response = send(
        &fx.app,
        get_with("/admin/storage", Some(&cookie), Some(HTML)),
    )
    .await;
    let status = response.status();
    (status, text_of(response).await)
}

/// Create `ada/a` on `archive` with [`DATA`] in it, and an empty `ada/d` on `default`.
async fn filled_archive_and_empty_default(fx: &Fixture, token: &str) {
    assert_eq!(
        create_on(fx, token, "a", "private", ARCHIVE).await,
        StatusCode::CREATED
    );
    commit_to(fx, token, "a", &[("f", DATA)]).await;
    assert_eq!(
        create_on(fx, token, "d", "private", DEFAULT_STORAGE).await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn an_archive_model_keeps_its_bytes_only_on_archive_and_serves_them() {
    let (fx, token, _archive) = two_backends().await;
    assert_eq!(
        create_on(&fx, &token, "a", "private", ARCHIVE).await,
        StatusCode::CREATED
    );
    commit_to(&fx, &token, "a", &[("f", DATA)]).await;
    assert!(present_on(&fx, ARCHIVE).await);
    assert!(!present_on(&fx, DEFAULT_STORAGE).await);
    let (status, _, body) = read(&fx, Some(&token), "a", &[]).await;
    assert_eq!((status, body.as_bytes()), (StatusCode::OK, DATA));
    let (status, _, body) = read(&fx, Some(&token), "a", &[("range", "bytes=0-4")]).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::PARTIAL_CONTENT, "bytes")
    );
}

#[tokio::test]
async fn the_same_bytes_on_default_are_uploaded_again_and_land_there() {
    let (fx, token, _archive) = two_backends().await;
    filled_archive_and_empty_default(&fx, &token).await;
    let plan = preupload(&fx, &token, "d", decl(Digest::sha256_of(DATA))).await;
    assert_eq!(plan.missing.len(), 1);
    assert_eq!(upload(&fx, &token, "d", DATA).await, StatusCode::CREATED);
    assert!(present_on(&fx, DEFAULT_STORAGE).await);
    assert!(located_on(&fx, DEFAULT_STORAGE).await);
    assert!(located_on(&fx, ARCHIVE).await);
}

#[tokio::test]
async fn a_commit_on_default_naming_a_digest_not_yet_uploaded_there_is_refused() {
    let (fx, token, _archive) = two_backends().await;
    filled_archive_and_empty_default(&fx, &token).await;
    let body = json!({
        "ref": "refs/heads/main",
        "expected_head": null,
        "message": "m",
        "changes": [{"op": "put", "path": "f", "blake3": Digest::blake3_of(DATA).hex()}],
    });
    let (status, value) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/d/commit",
            Some(&token),
            Some(&body),
        ),
    )
    .await;
    assert!(status.is_client_error(), "{status} {value}");
    assert!(!located_on(&fx, DEFAULT_STORAGE).await);
}

#[tokio::test]
async fn a_manifest_commit_naming_a_digest_absent_from_its_backend_is_refused() {
    let (fx, token, _archive) = two_backends().await;
    filled_archive_and_empty_default(&fx, &token).await;
    let author = account_id(&fx, "ada").await;
    let m = manifest(author, &[("f", DATA)], Vec::new());
    let (status, value) = commit(&fx, &token, "d", &commit_body(&m, None)).await;
    assert!(status.is_client_error(), "{status} {value}");
}

#[tokio::test]
async fn a_failed_digest_check_deletes_the_bytes_only_on_the_repositorys_backend() {
    let (fx, token, _archive) = two_backends().await;
    assert_eq!(
        create_on(&fx, &token, "d", "private", DEFAULT_STORAGE).await,
        StatusCode::CREATED
    );
    assert_eq!(upload(&fx, &token, "d", DATA).await, StatusCode::CREATED);
    repo_on(&fx, "archived", ARCHIVE).await;
    let wrong = Digest::sha256_of(b"other bytes");
    let plan = preupload(&fx, &token, "archived", decl(wrong)).await;
    let missing = &plan.missing[0];
    assert_eq!(
        put_data(&fx, &token, &missing.part_url).await,
        StatusCode::NO_CONTENT
    );
    let (status, problem) = complete(&fx, &token, &missing.complete_url, wrong).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert!(!present_on(&fx, ARCHIVE).await);
    assert!(present_on(&fx, DEFAULT_STORAGE).await);
    assert!(!located_on(&fx, ARCHIVE).await);
}

#[tokio::test]
async fn card_and_view_only_text_work_on_archive() {
    let (fx, token, _archive) = two_backends().await;
    assert_eq!(
        create_on(&fx, &token, "v", "view_only", ARCHIVE).await,
        StatusCode::CREATED
    );
    let readme: &[u8] = b"# Archived card\n\nSmall text.\n";
    let notes: &[u8] = b"small notes";
    commit_to(
        &fx,
        &token,
        "v",
        &[("README.md", readme), ("notes.txt", notes), ("f", DATA)],
    )
    .await;
    let card = send(&fx.app, get("/models/ada/v", Some(HTML))).await;
    assert_eq!(card.status(), StatusCode::OK);
    assert!(text_of(card).await.contains("Archived card"));
    let (status, _, body) = fetch(&fx, "/models/ada/v/resolve/main/notes.txt", None, &[]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "small notes"));
    let (status, _, _) = fetch(&fx, "/models/ada/v/resolve/main/f", None, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_purge_removes_the_bytes_from_both_backends_and_both_models_answer_410() {
    let (fx, token, _archive) = two_backends().await;
    filled_archive_and_empty_default(&fx, &token).await;
    commit_to(&fx, &token, "d", &[("f", DATA)]).await;
    assert!(present_on(&fx, ARCHIVE).await && present_on(&fx, DEFAULT_STORAGE).await);
    let id = account_id(&fx, "ada").await;
    let admin = make_token(&fx, &id.to_string(), &["models:admin"], FAR_FUTURE).await;
    let body = json!({"path": "f", "reason": "takedown", "confirm": true});
    let (status, value) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/a/purge",
            Some(&admin),
            Some(&body),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(!present_on(&fx, ARCHIVE).await);
    assert!(!present_on(&fx, DEFAULT_STORAGE).await);
    for name in ["a", "d"] {
        let (status, _, _) = read(&fx, Some(&token), name, &[]).await;
        assert_eq!(status, StatusCode::GONE, "{name}");
    }
}

#[tokio::test]
async fn an_unknown_storage_name_is_400_and_does_not_list_the_backends() {
    let (fx, token, _archive) = two_backends().await;
    let body = json!({"namespace": "ada", "name": "m", "storage": "nowhere"});
    let (status, value) = call(
        &fx,
        api("POST", "/api/v1/models", Some(&token), Some(&body)),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    let text = value.to_string();
    assert!(!text.contains(ARCHIVE), "{text}");
    assert!(!text.contains(DEFAULT_STORAGE), "{text}");
}

#[tokio::test]
async fn the_new_model_form_shows_a_storage_select_only_with_two_backends() {
    let (fx, _token, _archive) = two_backends().await;
    let cookie = session_for(&fx, "ada", PASSWORD).await;
    let response = send(&fx.app, get_with("/models/new", Some(&cookie), Some(HTML))).await;
    let html = text_of(response).await;
    assert!(html.contains("name=\"storage\""), "{html}");
    let single = fixture().await;
    complete_setup(&single, "ada", PASSWORD).await;
    let cookie = session_for(&single, "ada", PASSWORD).await;
    let response = send(
        &single.app,
        get_with("/models/new", Some(&cookie), Some(HTML)),
    )
    .await;
    let html = text_of(response).await;
    assert!(!html.contains("name=\"storage\""), "{html}");
}

#[tokio::test]
async fn the_storage_page_lists_both_backends_with_their_totals() {
    let (fx, token, _archive) = two_backends().await;
    filled_archive_and_empty_default(&fx, &token).await;
    commit_to(&fx, &token, "d", &[("f", DATA)]).await;
    let (status, body) = storage_page(&fx).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains(ARCHIVE) && body.contains(DEFAULT_STORAGE),
        "{body}"
    );
    assert_eq!(body.matches("<span>Available</span>").count(), 2, "{body}");
}

#[tokio::test]
async fn a_backend_whose_directory_was_removed_shows_as_unavailable() {
    let (fx, _token, archive) = two_backends().await;
    fs::remove_dir_all(archive.path()).unwrap();
    let (status, body) = storage_page(&fx).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(ARCHIVE), "{body}");
    assert!(body.contains("Unavailable"), "{body}");
    assert!(
        body.contains("The storage directory cannot be read."),
        "{body}"
    );
}

#[tokio::test]
async fn a_repository_whose_backend_left_the_configuration_answers_500_and_no_other_backend_serves_it(
) {
    let (fx, token, _archive) = two_backends().await;
    assert_eq!(
        create_on(&fx, &token, "a", "private", ARCHIVE).await,
        StatusCode::CREATED
    );
    commit_to(&fx, &token, "a", &[("f", DATA)]).await;
    let data = fx.data_dir();
    let Fixture { dir, .. } = fx;
    let state = AppState::open(Config::defaults(data)).await.unwrap();
    let app = crate::router(state.clone());
    let fx = Fixture { dir, state, app };
    let (status, _, _) = read(&fx, Some(&token), "a", &[]).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    let id = account_id(&fx, "ada").await;
    let admin = make_token(&fx, &id.to_string(), &["models:admin"], FAR_FUTURE).await;
    let body = json!({"path": "f", "reason": "takedown", "confirm": true});
    let (status, _) = call(
        &fx,
        api(
            "POST",
            "/api/v1/models/ada/a/purge",
            Some(&admin),
            Some(&body),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(fx
        .state
        .meta
        .tombstone(Digest::blake3_of(DATA))
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn an_unreachable_s3_backend_does_not_stop_the_server_and_shows_unavailable() {
    let creds = TempDir::new().unwrap();
    let file = creds.path().join("creds");
    fs::write(&file, format!("{ACCESS_KEY}:{SECRET_KEY}\n")).unwrap();
    let settings = S3Settings {
        endpoint: "http://127.0.0.1:9".to_owned(),
        region: "us-east-1".to_owned(),
        bucket: "models".to_owned(),
        prefix: String::new(),
        path_style: true,
        part_size_mib: 32,
        credentials: CredentialRef::File(file),
    };
    let fx = fixture_with_config(move |config| {
        config
            .storage
            .insert(ARCHIVE.to_owned(), StorageKind::S3(settings));
    })
    .await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (status, body) = storage_page(&fx).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Unavailable"), "{body}");
    assert!(body.contains("127.0.0.1:9/models"), "{body}");
    assert!(!body.contains(SECRET_KEY), "{body}");
    assert!(!body.contains(ACCESS_KEY), "{body}");
}

#[tokio::test]
async fn a_repository_on_a_backend_the_configuration_lacks_answers_500_at_completion() {
    let (fx, token, _archive) = two_backends().await;
    repo_on(&fx, "lost", "gone").await;
    let plan = preupload(&fx, &token, "lost", decl(Digest::sha256_of(DATA))).await;
    let missing = &plan.missing[0];
    assert_eq!(
        put_data(&fx, &token, &missing.part_url).await,
        StatusCode::NO_CONTENT
    );
    let (status, problem) =
        complete(&fx, &token, &missing.complete_url, Digest::sha256_of(DATA)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{problem}");
    assert!(!located_on(&fx, "gone").await);
}

#[tokio::test]
async fn a_server_refuses_to_start_when_a_used_backend_has_no_files() {
    let (fx, token, archive) = two_backends().await;
    let created = create_on(&fx, &token, "m", "private", ARCHIVE).await;
    assert_eq!(created, StatusCode::CREATED);
    assert_eq!(upload(&fx, &token, "m", DATA).await, StatusCode::CREATED);
    let config = (*fx.state.config).clone();
    AppState::open(config.clone())
        .await
        .expect("the files are there");

    let mounted = archive.path().join("blobs");
    let away = archive.path().join("away");
    fs::rename(&mounted, &away).unwrap();
    let refused = AppState::open(config.clone()).await.unwrap_err();
    let text = refused.to_string();
    assert!(
        text.contains("lists 1 files in storage \"archive\"") && text.contains("mounted"),
        "{text}"
    );
    assert!(!mounted.exists(), "a refused start creates nothing");

    fs::rename(&away, &mounted).unwrap();
    AppState::open(config).await.expect("the files are back");
}
