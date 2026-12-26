// SPDX-License-Identifier: Apache-2.0
//! Attempts to make the list of models name a repository the caller may not see. Each test asks
//! through the real router: the JSON list, the landing page, the Models view, the page of a
//! namespace, the sidebar counts, sorts and cursors, and the changes that move a model into or
//! out of a caller's view.

use axum::http::StatusCode;
use serde_json::{json, Value};

use crate::access_tests::{account, delete_access, put_access, set_visibility, token_with};
use crate::auth_tests::account_id;
use crate::browser_tests::{browser, page, Browser};
use crate::lifecycle_tests::{push, users, Users};
use crate::tests::{get, send, text_of, Fixture};
use crate::transfer_tests::{api, call};

/// The private model of the world, and the words of its card. No visitor may see any of them.
const SECRET_NAME: &str = "ada/vault-zq";
const SECRET_WORDS: [&str; 4] = ["vault-zq", "zqsecretword", "pvtcat-zq", "lib-pvtcat-zq"];
/// The public models of the world, in name order.
const OPEN: [&str; 3] = ["ada/open-a", "ada/open-b", "ada/open-c"];

/// A model `ada/<name>` with `visibility`, whose card names `tag` as its task and library and
/// has `word` in its body.
async fn model(u: &Users, name: &str, visibility: &str, tag: &str, word: &str) {
    let card = format!(
        "---\npipeline_tag: {tag}\nlibrary_name: lib-{tag}\n---\n# Card\n\n{word} body text\n"
    );
    let files = [
        ("README.md", card.as_bytes()),
        ("weights.bin", b"0123".as_slice()),
    ];
    push(u, name, visibility, &files).await;
}

/// The world: `ada/vault-zq` is private with the secret words; `ada/open-a`, `ada/open-b` and
/// `ada/open-c` are public. `grace` is an ordinary account with no grant on anything.
async fn world() -> Users {
    let u = users().await;
    model(&u, "vault-zq", "private", "pvtcat-zq", "zqsecretword").await;
    for name in ["open-a", "open-b", "open-c"] {
        model(&u, name, "public", "open-cat", "zqopenword").await;
    }
    u
}

fn strs(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn name_of(model: &Value) -> String {
    format!(
        "{}/{}",
        model["namespace"].as_str().unwrap_or_default(),
        model["name"].as_str().unwrap_or_default()
    )
}

/// The names of the models of a listing body.
fn names_in(body: &Value) -> Vec<String> {
    body["models"]
        .as_array()
        .map(|models| models.iter().map(name_of).collect())
        .unwrap_or_default()
}

/// `GET /api/v1/models<query>` with an optional bearer token. Must answer 200. When the query
/// has neither a page size nor a cursor, its `total` must equal the number of models it lists.
/// Returns those names.
async fn names(fx: &Fixture, token: Option<&str>, query: &str) -> Vec<String> {
    let path = format!("/api/v1/models{query}");
    let (status, body) = call(fx, api("GET", &path, token, None)).await;
    assert_eq!(status, StatusCode::OK, "{query}: {body}");
    let found = names_in(&body);
    if !query.contains("limit") && !query.contains("cursor") {
        assert_eq!(
            body["total"].as_u64(),
            Some(found.len() as u64),
            "{query}: total"
        );
    }
    found
}

/// Assert that `query` lists no model at all.
async fn nothing(fx: &Fixture, token: Option<&str>, query: &str) {
    assert_eq!(
        names(fx, token, query).await,
        Vec::<String>::new(),
        "{query}"
    );
}

/// Every name a listing reaches by following `next_cursor` from `query`, one page at a time.
async fn walk(fx: &Fixture, token: Option<&str>, query: &str) -> Vec<String> {
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..100 {
        let page_query = match &cursor {
            Some(c) => format!("{query}&cursor={c}"),
            None => query.to_owned(),
        };
        let path = format!("/api/v1/models{page_query}");
        let (status, body) = call(fx, api("GET", &path, token, None)).await;
        assert_eq!(status, StatusCode::OK, "{page_query}: {body}");
        seen.extend(names_in(&body));
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            return seen;
        }
    }
    panic!("{query}: the cursors do not end");
}

/// The page at `path` for a visitor with no session. Must answer 200.
async fn visitor_page(fx: &Fixture, path: &str) -> String {
    let response = send(&fx.app, get(path, None)).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    text_of(response).await
}

/// The page at `path` for the signed-in person of `who`. Must answer 200.
async fn signed_page(fx: &Fixture, who: &Browser, path: &str) -> String {
    let (status, html) = page(fx, who, path).await;
    assert_eq!(status, StatusCode::OK, "{path}");
    html
}

/// Assert that a page names none of the secret words of the world.
fn assert_no_secret_words(path: &str, html: &str) {
    for word in SECRET_WORDS {
        assert!(!html.contains(word), "{path} shows `{word}`");
    }
}

/// Assert that a page links to no model of the secret name.
fn assert_no_secret_link(path: &str, html: &str) {
    let link = format!("/models/{SECRET_NAME}");
    assert!(!html.contains(&link), "{path} links {link}");
}

#[tokio::test]
async fn no_json_listing_names_the_private_model_or_its_words() {
    let u = world().await;
    let queries = [
        "?",
        "?q=vault",
        "?q=zqsecretword",
        "?q=pvtcat",
        "?category=pvtcat-zq",
        "?task=pvtcat-zq",
        "?tag=pvtcat-zq",
        "?library=lib-pvtcat-zq",
        "?namespace=ada",
        "?owner=ada",
        "?q=zqopenword&sort=size",
        "?sort=updated",
        "?sort=size&limit=1",
        "?cursor=ada/open-a",
    ];
    for query in queries {
        for token in [None, Some(u.grace.as_str())] {
            let found = names(&u.fx, token, query).await;
            assert!(
                !found.contains(&SECRET_NAME.to_owned()),
                "{query}: {found:?}"
            );
        }
    }
    nothing(&u.fx, None, "?q=zqsecretword").await;
    nothing(&u.fx, None, "?category=pvtcat-zq").await;
    assert_eq!(names(&u.fx, None, "?q=zqopenword").await, strs(&OPEN));
    let admin = names(&u.fx, Some(&u.ada), "?q=zqsecretword").await;
    assert_eq!(admin, strs(&[SECRET_NAME]), "the administrator sees it");
}

#[tokio::test]
async fn no_page_names_the_private_model_or_its_words_to_a_visitor() {
    let u = world().await;
    for path in [
        "/",
        "/models",
        "/models?page=99",
        "/models?sort=size",
        "/models/ada",
    ] {
        let html = visitor_page(&u.fx, path).await;
        assert_no_secret_words(path, &html);
    }
    for path in [
        "/models?q=zqsecretword",
        "/models?q=vault",
        "/models?category=pvtcat-zq",
        "/models?library=lib-pvtcat-zq",
    ] {
        let html = visitor_page(&u.fx, path).await;
        assert_no_secret_link(path, &html);
    }
    let grace = browser(&u.fx, "grace").await;
    for path in ["/models", "/models?page=99", "/models/ada"] {
        let html = signed_page(&u.fx, &grace, path).await;
        assert_no_secret_words(path, &html);
    }
    let html = signed_page(&u.fx, &grace, "/models?category=pvtcat-zq").await;
    assert_no_secret_link("/models?category=pvtcat-zq", &html);
}

#[tokio::test]
async fn sorts_and_cursors_walk_only_what_a_visitor_may_see() {
    let u = world().await;
    for query in [
        "?limit=1",
        "?limit=1&sort=name",
        "?limit=1&sort=updated",
        "?limit=1&sort=size",
        "?limit=2&sort=size",
    ] {
        let seen = walk(&u.fx, None, query).await;
        assert!(!seen.contains(&SECRET_NAME.to_owned()), "{query}: {seen:?}");
        assert_eq!(seen.len(), OPEN.len(), "{query}");
    }
    let admin = walk(&u.fx, Some(&u.ada), "?limit=1&sort=size").await;
    assert_eq!(
        admin.len(),
        OPEN.len() + 1,
        "the administrator walks all four"
    );
    assert_eq!(
        names(&u.fx, None, "?cursor=ada/open-a").await,
        strs(&["ada/open-b", "ada/open-c"])
    );
    nothing(&u.fx, None, "?cursor=ada/vault-zq").await;
    nothing(&u.fx, None, "?cursor=ada/open-c").await;
}

#[tokio::test]
async fn a_visibility_change_moves_the_model_in_and_out_of_a_visitors_list() {
    let u = world().await;
    let status = set_visibility(&u.fx, &u.ada, ("ada", "vault-zq"), "public").await;
    assert!(status.is_success(), "{status}");
    assert_eq!(
        names(&u.fx, None, "?q=zqsecretword").await,
        strs(&[SECRET_NAME])
    );
    let html = visitor_page(&u.fx, "/models?q=zqsecretword").await;
    assert!(
        html.contains("/models/ada/vault-zq"),
        "public model is listed"
    );

    let status = set_visibility(&u.fx, &u.ada, ("ada", "vault-zq"), "private").await;
    assert!(status.is_success(), "{status}");
    nothing(&u.fx, None, "?q=zqsecretword").await;
    let found = names(&u.fx, None, "?").await;
    assert!(found.iter().all(|n| n != SECRET_NAME), "{found:?}");
    let html = visitor_page(&u.fx, "/models").await;
    assert_no_secret_words("/models", &html);
}

#[tokio::test]
async fn a_grant_shows_the_model_to_its_holder_until_it_is_revoked() {
    let u = world().await;
    let grace = browser(&u.fx, "grace").await;
    nothing(&u.fx, Some(&u.grace), "?q=zqsecretword").await;

    let (status, body) = put_access(
        &u.fx,
        &u.ada,
        ("ada", "vault-zq"),
        ("account", "grace"),
        "read",
    )
    .await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        names(&u.fx, Some(&u.grace), "?q=zqsecretword").await,
        strs(&[SECRET_NAME])
    );
    let html = signed_page(&u.fx, &grace, "/models").await;
    assert!(html.contains("/models/ada/vault-zq"), "the holder sees it");

    let (status, body) =
        delete_access(&u.fx, &u.ada, ("ada", "vault-zq"), ("account", "grace")).await;
    assert!(status.is_success(), "{status} {body}");
    nothing(&u.fx, Some(&u.grace), "?q=zqsecretword").await;
    nothing(&u.fx, Some(&u.grace), "?category=pvtcat-zq").await;
    for path in [
        "/models",
        "/models/ada",
        "/models?category=pvtcat-zq",
        "/models?q=zqsecretword",
    ] {
        let html = signed_page(&u.fx, &grace, path).await;
        assert_no_secret_link(path, &html);
    }
}

#[tokio::test]
async fn soft_deletion_hides_a_model_and_restore_brings_it_back() {
    let u = world().await;
    let open = "/api/v1/models/ada/open-a";
    let (status, body) = call(&u.fx, api("DELETE", open, Some(&u.ada), None)).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(
        names(&u.fx, None, "?q=zqopenword").await,
        strs(&["ada/open-b", "ada/open-c"])
    );
    let found = names(&u.fx, Some(&u.grace), "?namespace=ada").await;
    assert!(found.iter().all(|n| n != "ada/open-a"), "{found:?}");

    let restore = "/api/v1/models/ada/open-a/restore";
    let (status, body) = call(&u.fx, api("POST", restore, Some(&u.ada), None)).await;
    assert!(status.is_success(), "{status} {body}");
    assert_eq!(names(&u.fx, None, "?q=zqopenword").await.len(), OPEN.len());

    let secret = "/api/v1/models/ada/vault-zq";
    let (status, body) = call(&u.fx, api("DELETE", secret, Some(&u.ada), None)).await;
    assert!(status.is_success(), "{status} {body}");
    let restore = "/api/v1/models/ada/vault-zq/restore";
    let (status, body) = call(&u.fx, api("POST", restore, Some(&u.ada), None)).await;
    assert!(status.is_success(), "{status} {body}");
    nothing(&u.fx, None, "?q=zqsecretword").await;
    let html = visitor_page(&u.fx, "/models").await;
    assert_no_secret_words("/models", &html);
}

#[tokio::test]
async fn a_purged_card_leaves_the_search_index_at_once() {
    let u = world().await;
    model(&u, "purged-zq", "public", "purgecat-zq", "zqpurgeword").await;
    assert_eq!(
        names(&u.fx, None, "?q=zqpurgeword").await,
        strs(&["ada/purged-zq"])
    );
    assert_eq!(
        names(&u.fx, None, "?category=purgecat-zq").await,
        strs(&["ada/purged-zq"])
    );
    let body = json!({"path": "README.md", "reason": "takedown", "confirm": true});
    let purge = "/api/v1/models/ada/purged-zq/purge";
    let (status, value) = call(&u.fx, api("POST", purge, Some(&u.ada), Some(&body))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    nothing(&u.fx, None, "?q=zqpurgeword").await;
    nothing(&u.fx, None, "?category=purgecat-zq").await;
    nothing(&u.fx, None, "?q=purgecat").await;
    let html = visitor_page(&u.fx, "/models?q=zqpurgeword").await;
    assert_no_secret_link("/models?q=zqpurgeword", &html);
}

#[tokio::test]
async fn a_namespace_of_only_private_models_shows_nothing_to_a_visitor() {
    let u = world().await;
    let (_, quiet) = account(&u.fx, "quiet").await;
    let body = json!({"namespace": "quiet", "name": "hidden-zq", "visibility": "private"});
    let (status, value) = call(
        &u.fx,
        api("POST", "/api/v1/models", Some(&quiet), Some(&body)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let html = visitor_page(&u.fx, "/models/quiet").await;
    assert!(!html.contains("hidden-zq"), "the namespace page names it");
    nothing(&u.fx, None, "?namespace=quiet").await;
    nothing(&u.fx, None, "?q=hidden-zq").await;
    assert_eq!(
        names(&u.fx, Some(&quiet), "?q=hidden-zq").await,
        strs(&["quiet/hidden-zq"])
    );
}

#[tokio::test]
async fn a_limited_token_sees_only_its_namespaces_and_its_grants() {
    let u = world().await;
    let (mia_id, _) = account(&u.fx, "mia").await;
    let quiet_only = token_with(&u.fx, mia_id, &["models:read"], &["quiet"]).await;
    nothing(&u.fx, Some(&quiet_only), "?q=zqsecretword").await;
    nothing(&u.fx, Some(&quiet_only), "?").await;
    let grace_id = account_id(&u.fx, "grace").await;
    let ada_only = token_with(&u.fx, grace_id, &["models:read"], &["ada"]).await;
    assert_eq!(names(&u.fx, Some(&ada_only), "?").await, strs(&OPEN));
    nothing(&u.fx, Some(&ada_only), "?q=zqsecretword").await;
    let no_read = token_with(&u.fx, u.ada_id, &["orgs:admin"], &[]).await;
    let (status, body) = call(&u.fx, api("GET", "/api/v1/models", Some(&no_read), None)).await;
    let listed = names_in(&body);
    assert!(status != StatusCode::OK || listed.is_empty(), "{body}");
}

#[tokio::test]
async fn the_count_on_the_models_page_is_the_visible_count_only() {
    let u = world().await;
    let html = visitor_page(&u.fx, "/models").await;
    assert!(html.contains("3 models"), "visitor count: {}", html.len());
    assert!(
        !html.contains("4 models"),
        "visitor count includes the private model"
    );
    let (status, html) = page(&u.fx, &browser(&u.fx, "grace").await, "/models").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("3 models"), "signed-in count");
    assert!(
        !html.contains("4 models"),
        "signed-in count includes the private model"
    );
}
