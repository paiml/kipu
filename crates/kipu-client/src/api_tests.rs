// SPDX-License-Identifier: Apache-2.0
//! Tests for the read endpoints and the account calls, against the mock server.

use kipu_core::manifest::Mode;

use crate::http::Http;
use crate::mock_fixtures::{assert_problem, Fixture};
use crate::mock_server::TOKEN;
use crate::{Client, ClientConfig, ClientError, ModelSearch};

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

#[tokio::test]
async fn plain_listing_sends_only_the_limit_and_the_cursor() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("alice", "a", None)
        .await
        .expect("create");
    client.list_models(Some("0"), 7).await.expect("listing");
    assert_eq!(
        fx.mock
            .count(|line| line == "GET /api/v1/models?limit=7&cursor=0"),
        1
    );
}

#[tokio::test]
async fn search_sends_each_set_filter_under_its_wire_name() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("alice", "resnet", None)
        .await
        .expect("create");
    let search = ModelSearch {
        text: Some("res".to_owned()),
        category: Some("image".to_owned()),
        library: Some("torch".to_owned()),
        license: Some("mit".to_owned()),
        namespace: Some("alice".to_owned()),
        sort: Some("updated".to_owned()),
    };
    let page = client
        .search_models(&search, None, 5)
        .await
        .expect("search");
    assert_eq!(page.models.len(), 1);
    assert_eq!(page.total, Some(1));
    let logged = "GET /api/v1/models?q=res&category=image&library=torch&license=mit\
                  &namespace=alice&sort=updated&limit=5";
    assert_eq!(fx.mock.count(|line| line == logged), 1);
}

#[tokio::test]
async fn search_text_is_percent_encoded_and_matches_literally() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("alice", "resnet", None)
        .await
        .expect("create");
    let hostile = "a&b=c d+e#f%g/h?i\u{e9}";
    let search = ModelSearch {
        text: Some(hostile.to_owned()),
        ..ModelSearch::default()
    };
    let page = client
        .search_models(&search, None, 10)
        .await
        .expect("search");
    assert!(page.models.is_empty(), "{page:?}");
    assert_eq!(page.total, Some(0));
    let encoded = "q=a%26b%3Dc%20d%2Be%23f%25g%2Fh%3Fi%C3%A9";
    assert_eq!(
        fx.mock
            .count(|line| line.contains(encoded) && line.contains("limit=10")),
        1
    );
}

#[tokio::test]
async fn search_text_ignores_case_and_matches_part_of_the_name() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("alice", "ResNet", None)
        .await
        .expect("create");
    client
        .create_model("bob", "vgg", None)
        .await
        .expect("create");
    let search = ModelSearch {
        text: Some("RESNET".to_owned()),
        ..ModelSearch::default()
    };
    let page = client
        .search_models(&search, None, 10)
        .await
        .expect("search");
    let names: Vec<&str> = page.models.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["ResNet"]);
}

#[tokio::test]
async fn an_unknown_sort_order_is_refused() {
    let fx = Fixture::new().await;
    let client = fx.client();
    let search = ModelSearch {
        sort: Some("popularity".to_owned()),
        ..ModelSearch::default()
    };
    let err = client
        .search_models(&search, None, 10)
        .await
        .expect_err("unknown sort");
    assert_problem(err, 400, "invalid-request");
}
