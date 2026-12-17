// SPDX-License-Identifier: Apache-2.0
//! Tests for the read endpoints and the account calls, against the mock server.

use kipu_core::manifest::Mode;

use crate::http::Http;
use crate::mock_fixtures::{assert_problem, Fixture};
use crate::mock_server::TOKEN;
use crate::{Client, ClientConfig, ClientError};

#[tokio::test]
async fn whoami_returns_the_account_and_a_trailing_slash_is_ignored() {
    let fx = Fixture::new().await;
    let client = Client::new(ClientConfig {
        endpoint: format!("{}/", fx.mock.endpoint()),
        token: Some(TOKEN.to_owned()),
        cache_dir: fx.cache.path().to_path_buf(),
    })
    .expect("client");
    let me = client.whoami().await.expect("whoami");
    assert_eq!(me.handle, "alice");
    assert!(me.id.starts_with("acct_"));
    assert_eq!(me.id, fx.mock.with(|state| state.account.clone()));
}

#[tokio::test]
async fn a_request_without_a_token_is_unauthenticated() {
    let fx = Fixture::new().await;
    let client = Client::new(ClientConfig {
        endpoint: fx.mock.endpoint().to_owned(),
        token: None,
        cache_dir: fx.cache.path().to_path_buf(),
    })
    .expect("client");
    let err = client.whoami().await.expect_err("no token");
    assert_problem(err, 401, "unauthenticated");
}

#[tokio::test]
async fn an_endpoint_nobody_listens_on_is_a_transport_error() {
    let fx = Fixture::new().await;
    let client = Client::new(ClientConfig {
        endpoint: "http://127.0.0.1:1".to_owned(),
        token: Some(TOKEN.to_owned()),
        cache_dir: fx.cache.path().to_path_buf(),
    })
    .expect("client");
    let err = client.whoami().await.expect_err("nothing is listening");
    assert!(matches!(err, ClientError::Http(_)), "{err:?}");
}

#[tokio::test]
async fn creating_a_name_twice_is_name_taken() {
    let fx = Fixture::new().await;
    let client = fx.client();
    let model = client
        .create_model("alice", "resnet", Some("public"))
        .await
        .expect("create");
    assert_eq!(model.visibility, "public");
    assert_eq!(model.default_branch, "main");
    let err = client
        .create_model("alice", "resnet", None)
        .await
        .expect_err("the name is taken");
    assert_problem(err, 409, "name-taken");
}

#[tokio::test]
async fn an_unknown_model_is_not_found() {
    let fx = Fixture::new().await;
    let err = fx
        .client()
        .get_model("alice", "missing")
        .await
        .expect_err("no such model");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn listing_pages_with_a_cursor_until_the_last_page() {
    let fx = Fixture::new().await;
    let client = fx.client();
    for name in ["a", "b", "c"] {
        client
            .create_model("alice", name, None)
            .await
            .expect("create");
    }
    let first = client.list_models(None, 2).await.expect("first page");
    assert_eq!(first.models.len(), 2);
    assert_eq!(first.next_cursor.as_deref(), Some("2"));
    let last = client
        .list_models(first.next_cursor.as_deref(), 2)
        .await
        .expect("last page");
    assert_eq!(last.models.len(), 1);
    assert_eq!(last.models[0].name, "c");
    assert_eq!(last.next_cursor, None);
}

#[tokio::test]
async fn refs_tree_and_history_describe_a_seeded_revision() {
    let fx = Fixture::new().await;
    let revision = fx.mock.seed_revision(&[
        ("a.txt", b"aaa", Mode::File),
        ("run.sh", b"#!/bin/sh", Mode::Exec),
    ]);
    let client = fx.client();

    let refs = client.refs("alice", "model").await.expect("refs");
    assert_eq!(refs.refs.len(), 1);
    assert_eq!(refs.refs[0].name, "refs/heads/main");
    assert_eq!(refs.refs[0].revision, revision);

    let tree = client
        .tree("alice", "model", "main")
        .await
        .expect("tree by branch");
    assert_eq!(tree.revision, revision);
    assert_eq!(tree.entries.len(), 2);
    assert_eq!(tree.entries[1].mode, Mode::Exec);

    let by_id = client
        .tree("alice", "model", &revision.to_string())
        .await
        .expect("tree by revision id");
    assert_eq!(by_id.entries, tree.entries);

    let history = client
        .commits("alice", "model", "main", None, 10)
        .await
        .expect("history");
    assert_eq!(history.commits.len(), 1);
    assert_eq!(history.commits[0].message, "seed");
    assert_eq!(history.next_cursor, None);
}

#[tokio::test]
async fn a_tree_that_does_not_exist_is_not_found() {
    let fx = Fixture::new().await;
    let err = fx
        .client()
        .tree("alice", "model", "nope")
        .await
        .expect_err("no such branch");
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn an_error_without_a_problem_body_keeps_the_status_and_no_slug() {
    let fx = Fixture::new().await;
    let http = Http::new(fx.mock.endpoint(), Some(TOKEN)).expect("transport");
    let err = http
        .json::<serde_json::Value>(http.get("/api/v1/no-such-route"))
        .await
        .expect_err("unrouted path");
    assert_problem(err, 404, "");
}

#[test]
fn the_client_debug_output_never_shows_the_token() {
    let client = Client::new(ClientConfig {
        endpoint: "https://kipu.example.internal".to_owned(),
        token: Some("kipu_secret_value".to_owned()),
        cache_dir: std::path::PathBuf::from("/c"),
    })
    .expect("client");
    let text = format!("{client:?}");
    assert!(!text.contains("kipu_secret_value"), "{text}");
    assert!(text.contains("endpoint"), "{text}");
}
