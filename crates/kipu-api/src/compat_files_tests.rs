// SPDX-License-Identifier: Apache-2.0
//! Tests for the file route of the Hugging Face compatibility layer: the forms of `{rev}`, `HEAD`
//! without the blob, validators and ranges, paths with spaces and unicode, purged and hidden
//! files, the error answers, writes, and the setup gate.

use axum::http::{Method, StatusCode};
use kipu_core::wire::CreateRefRequest;
use kipu_core::Digest;
use serde_json::json;

use crate::access_tests::{account, put_access, token_with};
use crate::auth_tests::account_id;
use crate::compat_test_client::{commit_of, get, hf};
use crate::lifecycle_tests::{push, users, Users};
use crate::tests::{fixture, Fixture};
use crate::transfer_tests::{api, call};

const FILE: &[u8] = b"weights of the model, a few bytes long";
const NOTES: &[u8] = b"a readme that anyone may read";
const UNKNOWN_REV: &str = "1234567890abcdef1234567890abcdef12345678";
const WRONG_TOKEN: &str = "kipu_0000000000000000000000000000000000000000000000000000000000000000";

/// The path of file `file` at revision `rev` of `ns/name`, both already percent-encoded.
fn resolve(ns: &str, name: &str, rev: &str, file: &str) -> String {
    format!("/hf/{ns}/{name}/resolve/{rev}/{file}")
}

/// The blob of `data` on the default backend of `fx`.
fn blob_file(fx: &Fixture, data: &[u8]) -> std::path::PathBuf {
    let hex = Digest::blake3_of(data).hex();
    fx.data_dir()
        .join("blobs")
        .join("blake3")
        .join(&hex[..2])
        .join(&hex[2..4])
        .join(&hex)
}

/// `ada/m` with `f` holding `FILE` on `main`, public. Returns its revision.
async fn model_m(u: &Users) -> Digest {
    push(u, "m", "public", &[("f", FILE)]).await
}

#[tokio::test]
async fn every_form_of_the_revision_finds_the_same_file() {
    let u = users().await;
    let revision = model_m(&u).await;
    let tag = json!(CreateRefRequest {
        name: "refs/tags/rel/1".to_owned(),
        revision,
    });
    let (status, _) = call(
        &u.fx,
        api(
            "POST",
            "/api/v1/models/ada/m/refs",
            Some(&u.ada),
            Some(&tag),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let full = revision.hex();
    let forms = [
        commit_of(&revision),
        full.clone(),
        format!("blake3:{full}"),
        "main".to_owned(),
        "rel%2F1".to_owned(),
    ];
    for form in forms {
        let reply = get(&u.fx, &resolve("ada", "m", &form, "f"), Some(&u.ada)).await;
        assert_eq!(reply.status, StatusCode::OK, "{form}");
        assert_eq!(reply.body, FILE, "{form}");
        assert_eq!(reply.header("x-repo-commit"), commit_of(&revision));
    }
}

#[tokio::test]
async fn an_unknown_revision_is_missing_in_every_form() {
    let u = users().await;
    model_m(&u).await;
    let other = Digest::blake3_of(b"no such revision").hex();
    for form in [
        UNKNOWN_REV.to_owned(),
        other,
        "blake3:".to_owned() + UNKNOWN_REV,
        "nope".to_owned(),
    ] {
        let reply = get(&u.fx, &resolve("ada", "m", &form, "f"), Some(&u.ada)).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{form}");
        assert_eq!(reply.error().0, "RevisionNotFound", "{form}");
    }
}

#[tokio::test]
async fn head_answers_from_the_metadata_when_the_blob_is_gone() {
    let u = users().await;
    model_m(&u).await;
    std::fs::remove_file(blob_file(&u.fx, FILE)).unwrap();
    let path = resolve("ada", "m", "main", "f");
    let head = hf(&u.fx, Method::HEAD, &path, Some(&u.ada), &[], "").await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.header("content-length"), FILE.len().to_string());
    assert_eq!(head.body, Vec::<u8>::new());
    let sha = Digest::sha256_of(FILE).hex();
    assert_eq!(head.header("etag"), format!("\"{sha}\""));
    assert_eq!(head.header("x-linked-etag"), format!("\"{sha}\""));
    assert_eq!(head.header("x-linked-size"), FILE.len().to_string());
    assert_eq!(head.header("x-repo-commit").len(), 40);
    let get_reply = get(&u.fx, &path, Some(&u.ada)).await;
    assert_eq!(get_reply.status, StatusCode::NOT_FOUND);
    assert_eq!(
        get_reply.error(),
        ("EntryNotFound".into(), "The bytes were removed.".into())
    );
}

#[tokio::test]
async fn head_and_get_carry_the_same_identity_headers() {
    let u = users().await;
    model_m(&u).await;
    let path = resolve("ada", "m", "main", "f");
    let head = hf(&u.fx, Method::HEAD, &path, None, &[], "").await;
    let full = get(&u.fx, &path, None).await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(head.header("etag"), full.header("etag"));
    assert_eq!(head.header("x-linked-etag"), full.header("x-linked-etag"));
    assert_eq!(head.header("x-repo-commit"), full.header("x-repo-commit"));
    assert_eq!(full.header("content-length"), FILE.len().to_string());
    assert_eq!(full.body, FILE);
}

#[tokio::test]
async fn if_none_match_with_the_etag_is_not_modified() {
    let u = users().await;
    model_m(&u).await;
    let path = resolve("ada", "m", "main", "f");
    let etag = get(&u.fx, &path, None).await.header("etag").to_owned();
    let same = hf(
        &u.fx,
        Method::GET,
        &path,
        None,
        &[("if-none-match", &etag)],
        "",
    )
    .await;
    assert_eq!(same.status, StatusCode::NOT_MODIFIED);
    assert_eq!(same.body, Vec::<u8>::new());
    let other = format!("\"{}\"", Digest::blake3_of(b"other").hex());
    let changed = hf(
        &u.fx,
        Method::GET,
        &path,
        None,
        &[("if-none-match", &other)],
        "",
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK);
    let head = hf(
        &u.fx,
        Method::HEAD,
        &path,
        None,
        &[("if-none-match", &etag)],
        "",
    )
    .await;
    assert_eq!(head.status, StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn ranges_answer_206_and_unsatisfiable_ones_416() {
    let u = users().await;
    model_m(&u).await;
    let path = resolve("ada", "m", "main", "f");
    let size = FILE.len();
    let partial = hf(
        &u.fx,
        Method::GET,
        &path,
        None,
        &[("range", "bytes=0-4")],
        "",
    )
    .await;
    assert_eq!(partial.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(partial.body, &FILE[..5]);
    assert_eq!(partial.header("content-range"), format!("bytes 0-4/{size}"));
    let suffix = hf(
        &u.fx,
        Method::GET,
        &path,
        None,
        &[("range", "bytes=-3")],
        "",
    )
    .await;
    assert_eq!(suffix.body, &FILE[size - 3..]);
    let far = hf(
        &u.fx,
        Method::GET,
        &path,
        None,
        &[("range", "bytes=500-600")],
        "",
    )
    .await;
    assert_eq!(far.status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(far.header("content-range"), format!("bytes */{size}"));
}

#[tokio::test]
async fn a_file_in_a_folder_with_spaces_and_unicode_is_found_by_its_encoded_path() {
    let u = users().await;
    let path = "dir with spaces/né file.txt";
    push(&u, "m", "public", &[(path, NOTES)]).await;
    let encoded = resolve("ada", "m", "main", "dir%20with%20spaces/n%C3%A9%20file.txt");
    let reply = get(&u.fx, &encoded, Some(&u.ada)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, NOTES);
    assert!(reply.header("content-disposition").contains("attachment"));
    let head = hf(&u.fx, Method::HEAD, &encoded, Some(&u.ada), &[], "").await;
    assert_eq!(head.header("x-linked-size"), NOTES.len().to_string());
}

#[tokio::test]
async fn a_path_that_names_no_file_is_an_entry_not_found() {
    let u = users().await;
    model_m(&u).await;
    for path in ["missing", "f/child"] {
        let reply = get(&u.fx, &resolve("ada", "m", "main", path), Some(&u.ada)).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.error().0, "EntryNotFound", "{path}");
    }
}

#[tokio::test]
async fn a_purged_file_is_gone_for_get_and_head() {
    let u = users().await;
    model_m(&u).await;
    let body = json!({"path": "f", "reason": "court order", "confirm": true});
    let purge = "/api/v1/models/ada/m/purge";
    let (status, _) = call(&u.fx, api("POST", purge, Some(&u.ada), Some(&body))).await;
    assert_eq!(status, StatusCode::OK);
    let path = resolve("ada", "m", "main", "f");
    let gone = get(&u.fx, &path, Some(&u.ada)).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert_eq!(gone.error().1, "The bytes were removed.");
    let head = hf(&u.fx, Method::HEAD, &path, Some(&u.ada), &[], "").await;
    assert_eq!(head.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_refused_bearer_token_is_a_401_error_below_hf() {
    let u = users().await;
    model_m(&u).await;
    let reply = get(&u.fx, &resolve("ada", "m", "main", "f"), Some(WRONG_TOKEN)).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reply.header("www-authenticate"), "Bearer");
    assert_eq!(reply.error().0, "InvalidToken");
    assert_eq!(
        reply.error().1,
        "Invalid credentials in Authorization header"
    );
}

#[tokio::test]
async fn a_token_without_the_read_scope_is_forbidden() {
    let u = users().await;
    model_m(&u).await;
    let owner = account_id(&u.fx, "ada").await;
    let token = token_with(&u.fx, owner, &["orgs:admin"], &[]).await;
    let reply = get(&u.fx, &resolve("ada", "m", "main", "f"), Some(&token)).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(reply.error().0, "Forbidden");
}

#[tokio::test]
async fn a_token_limited_to_other_namespaces_sees_the_model_as_missing() {
    let u = users().await;
    model_m(&u).await;
    let owner = account_id(&u.fx, "ada").await;
    let token = token_with(&u.fx, owner, &["models:read"], &["acme"]).await;
    let reply = get(&u.fx, &resolve("ada", "m", "main", "f"), Some(&token)).await;
    let missing = get(&u.fx, &resolve("ada", "nothing", "main", "f"), Some(&u.ada)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.error(), ("RepoNotFound".into(), missing.error().1));
}

/// Four models, one per visibility, and the answer that anonymous, stranger and member callers
/// get for `f`. The member holds a read grant on each model; the stranger holds none.
#[tokio::test]
async fn each_visibility_answers_anonymous_stranger_and_member_as_the_access_rules_say() {
    let u = users().await;
    let (_, stranger) = account(&u.fx, "carol").await;
    let (_, member) = account(&u.fx, "mona").await;
    for (name, visibility) in [
        ("pub", "public"),
        ("int", "internal"),
        ("priv", "private"),
        ("view", "view_only"),
    ] {
        push(&u, name, visibility, &[("f", FILE), ("notes.txt", NOTES)]).await;
        let grant = put_access(&u.fx, &u.ada, ("ada", name), ("account", "mona"), "read").await;
        assert_eq!(grant.0, StatusCode::NO_CONTENT, "{name}");
    }
    let expected = [
        ("pub", [StatusCode::OK, StatusCode::OK, StatusCode::OK]),
        (
            "int",
            [StatusCode::UNAUTHORIZED, StatusCode::OK, StatusCode::OK],
        ),
        (
            "priv",
            [
                StatusCode::UNAUTHORIZED,
                StatusCode::NOT_FOUND,
                StatusCode::OK,
            ],
        ),
        (
            "view",
            [StatusCode::FORBIDDEN, StatusCode::FORBIDDEN, StatusCode::OK],
        ),
    ];
    let callers = [None, Some(stranger.as_str()), Some(member.as_str())];
    for (name, statuses) in expected {
        for (caller, status) in callers.iter().zip(statuses) {
            let reply = get(&u.fx, &resolve("ada", name, "main", "f"), *caller).await;
            assert_eq!(reply.status, status, "{name} {caller:?}");
        }
    }
    let notes = get(&u.fx, &resolve("ada", "view", "main", "notes.txt"), None).await;
    assert_eq!(notes.status, StatusCode::OK);
    assert_eq!(notes.body, NOTES);
}

#[tokio::test]
async fn a_hidden_model_answers_exactly_like_a_missing_one() {
    let u = users().await;
    let (_, stranger) = account(&u.fx, "carol").await;
    push(&u, "priv", "private", &[("f", FILE)]).await;
    let hidden = resolve("ada", "priv", "main", "f");
    let missing = resolve("ada", "gone", "main", "f");
    for caller in [None, Some(stranger.as_str())] {
        let a = get(&u.fx, &hidden, caller).await;
        let b = get(&u.fx, &missing, caller).await;
        assert_eq!(a.status, b.status, "{caller:?}");
        assert_eq!(a.body, b.body, "{caller:?}");
        assert_eq!(a.without_request_id(), b.without_request_id(), "{caller:?}");
        assert_eq!(a.error().0, "RepoNotFound");
    }
}

#[tokio::test]
async fn writes_are_refused_with_the_read_only_sentence() {
    let u = users().await;
    model_m(&u).await;
    let path = resolve("ada", "m", "main", "f");
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        for token in [None, Some(u.ada.as_str())] {
            let reply = hf(&u.fx, method.clone(), &path, token, &[], "").await;
            assert_eq!(reply.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
            assert_eq!(reply.error().1, "This address is read-only. Use kipu push.");
        }
    }
    let api = hf(&u.fx, Method::POST, "/hf/api/models/ada/m", None, &[], "").await;
    assert_eq!(api.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn names_without_a_namespace_and_other_kinds_are_repo_not_found() {
    let u = users().await;
    model_m(&u).await;
    for path in [
        "/hf/api/models/gpt2",
        "/hf/datasets/ada/m/resolve/main/f",
        "/hf/spaces/ada/m",
    ] {
        let reply = get(&u.fx, path, Some(&u.ada)).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.error().0, "RepoNotFound", "{path}");
    }
    let unknown = get(&u.fx, "/hf/ada/m/whatever", Some(&u.ada)).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.error().0, "NotFound");
}

#[tokio::test]
async fn before_setup_is_finished_every_hf_answer_is_a_503_error() {
    let fx = fixture().await;
    let reply = get(&fx, &resolve("ada", "m", "main", "f"), None).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.error().0, "SetupRequired");
    let head = hf(
        &fx,
        Method::HEAD,
        &resolve("ada", "m", "main", "f"),
        None,
        &[],
        "",
    )
    .await;
    assert_eq!(head.status, StatusCode::SERVICE_UNAVAILABLE);
}
