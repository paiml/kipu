// SPDX-License-Identifier: Apache-2.0
//! Tests of the model list of the compatibility layer, through the router: the search, the author
//! and every form of the filter, each sort, the limits, the pages and their `Link` header, the
//! refusals, and what each caller is shown, compared with the JSON list of `/api/v1/models`.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::{EntityId, OrgRole, Visibility};
use kipu_meta::{ModelIndex, NewRepo};

use crate::access_tests::{account, join, push_to, put_access, token_with, world, World};
use crate::compat_test_client::{get, Reply};
use crate::config::DEFAULT_STORAGE;
use crate::tests::{send, Fixture};
use crate::transfer_tests::{api, call};

/// The list of the clients, below the router.
const LIST: &str = "/hf/api/models";
/// Every model of the world, as `namespace/name`.
const ALL: [&str; 5] = [
    "acme/gamma",
    "ada/alpha",
    "ada/beta",
    "ada/secret",
    "bob/delta",
];
/// Pages followed before a test gives up on a list that does not end.
const MAX_PAGES: usize = 50;
const READ: [&str; 1] = ["models:read"];

/// The world of the list. `ada` owns `ada/alpha` and `ada/beta` (public), `ada/secret` (private,
/// nothing pushed). `bob` owns `bob/delta` (internal). `carol` is a member of `acme`, which owns
/// `acme/gamma` (private, nothing pushed).
struct Lab {
    fx: Fixture,
    ada: String,
    ada_id: EntityId,
    bob_id: EntityId,
    carol_id: EntityId,
}

/// The fields a model card contributes to the index.
struct Card<'a> {
    updated_at: &'a str,
    category: &'a str,
    library: &'a str,
    license: &'a str,
    body: &'a str,
}

/// A repository with `visibility` in `namespace`, created in the store.
async fn make_repo(fx: &Fixture, namespace: &str, name: &str, visibility: Visibility) {
    let new = NewRepo {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        visibility,
        storage_backend: DEFAULT_STORAGE.to_owned(),
    };
    fx.state.meta.create_repo(new).await.unwrap();
}

/// Push one file to `key` as `author` and index the head with the fields of `card`.
async fn push_indexed(
    fx: &Fixture,
    token: &str,
    author: EntityId,
    (ns, name): (&str, &str),
    card: Card<'_>,
) {
    let data = card.body.as_bytes();
    assert!(push_to(fx, token, author, (ns, name), data)
        .await
        .is_success());
    let repo = fx.state.meta.get_repo(ns, name).await.unwrap().unwrap();
    let revision = fx
        .state
        .meta
        .get_ref(repo.id, "refs/heads/main")
        .await
        .unwrap()
        .unwrap();
    let index = ModelIndex {
        repo_id: repo.id,
        revision,
        updated_at: card.updated_at.to_owned(),
        files: 1,
        bytes: data.len() as u64,
        categories: vec![card.category.to_owned()],
        library: Some(card.library.to_owned()),
        license: Some(card.license.to_owned()),
        body: card.body.to_owned(),
    };
    assert!(fx.state.meta.index_model(index).await.unwrap());
}

/// The world described on [`Lab`].
async fn lab() -> Lab {
    let World { fx, ada, ada_id } = world().await;
    let (bob_id, bob) = account(&fx, "bob").await;
    let (carol_id, _) = account(&fx, "carol").await;
    join(&fx, "acme", carol_id, OrgRole::Member, ada_id).await;
    make_repo(&fx, "ada", "alpha", Visibility::Public).await;
    make_repo(&fx, "ada", "beta", Visibility::Public).await;
    make_repo(&fx, "ada", "secret", Visibility::Private).await;
    make_repo(&fx, "bob", "delta", Visibility::Internal).await;
    make_repo(&fx, "acme", "gamma", Visibility::Private).await;
    let (status, _) = put_access(&fx, &ada, ("acme", "gamma"), ("account", "carol"), "read").await;
    assert!(status.is_success());
    let alpha = Card {
        updated_at: "2026-01-01T00:00:00Z",
        category: "text-generation",
        library: "transformers",
        license: "mit",
        body: "alpha bert card",
    };
    let beta = Card {
        updated_at: "2026-03-01T00:00:00Z",
        category: "image-classification",
        library: "timm",
        license: "apache-2.0",
        body: "beta vision model for images",
    };
    let delta = Card {
        updated_at: "2026-02-01T00:00:00Z",
        category: "text-generation",
        library: "transformers",
        license: "mit",
        body: "delta small",
    };
    push_indexed(&fx, &ada, ada_id, ("ada", "alpha"), alpha).await;
    push_indexed(&fx, &ada, ada_id, ("ada", "beta"), beta).await;
    push_indexed(&fx, &bob, bob_id, ("bob", "delta"), delta).await;
    Lab {
        fx,
        ada,
        ada_id,
        bob_id,
        carol_id,
    }
}

/// The `Link` header, or an empty text when there is none.
fn link_of(reply: &Reply) -> &str {
    let link = reply.headers.get(header::LINK);
    link.and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

/// A `GET` of the list with `query` (`?...`), which must be answered with 200.
async fn list(fx: &Fixture, token: Option<&str>, query: &str) -> Reply {
    let reply = get(fx, &format!("{LIST}{query}"), token).await;
    assert_eq!(reply.status, StatusCode::OK, "{query}");
    reply
}

/// A `GET` of the list with `query`, which must be refused with 400 `BadRequest`.
async fn refused(fx: &Fixture, token: Option<&str>, query: &str) {
    let reply = get(fx, &format!("{LIST}{query}"), token).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
    assert_eq!(reply.code(), "BadRequest", "{query}");
    assert!(reply.json()["error"].is_string(), "{query}");
}

/// The `id` of each entry of a list answer.
fn ids_of(reply: &Reply) -> Vec<String> {
    reply
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["id"].as_str().unwrap().to_owned())
        .collect()
}

/// The path and query of the next page, taken from the `Link` header.
fn next_of(reply: &Reply) -> Option<String> {
    let link = link_of(reply);
    let start = link.find(LIST)?;
    let end = start + link[start..].find('>')?;
    Some(link[start..end].to_owned())
}

/// Every page of the list for `query`, followed through the `Link` headers. Returns the ids in
/// order, and every byte that the answers carried, for the check that no hidden name appears.
async fn walk(fx: &Fixture, token: Option<&str>, query: &str) -> (Vec<String>, String) {
    let mut path = format!("{LIST}{query}");
    let mut ids = Vec::new();
    let mut seen = String::new();
    for _ in 0..MAX_PAGES {
        let reply = get(fx, &path, token).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        seen.push_str(&String::from_utf8_lossy(&reply.body));
        seen.push_str(link_of(&reply));
        ids.extend(ids_of(&reply));
        match next_of(&reply) {
            Some(next) => path = next,
            None => return (ids, seen),
        }
    }
    panic!("the pages of {query} do not end");
}

/// Every name the JSON list shows the caller, following its cursors.
async fn json_names(fx: &Fixture, token: Option<&str>) -> Vec<String> {
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(cursor) => format!("/api/v1/models?limit=100&cursor={cursor}"),
            None => "/api/v1/models?limit=100".to_owned(),
        };
        let (status, body) = call(fx, api("GET", &path, token, None)).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        for model in body["models"].as_array().unwrap() {
            let (ns, name) = (&model["namespace"], &model["name"]);
            names.push(format!(
                "{}/{}",
                ns.as_str().unwrap(),
                name.as_str().unwrap()
            ));
        }
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            return sorted(names);
        }
    }
}

/// The text of each name in `names`, sorted.
fn sorted<S: AsRef<str>>(names: impl IntoIterator<Item = S>) -> Vec<String> {
    let mut out: Vec<String> = names.into_iter().map(|n| n.as_ref().to_owned()).collect();
    out.sort();
    out
}

#[tokio::test]
async fn search_author_and_every_filter_form_narrow_the_list() {
    let lab = lab().await;
    let cases: &[(&str, &[&str])] = &[
        ("search=alpha", &["ada/alpha"]),
        ("search=vision", &["ada/beta"]),
        ("search=ADA%2FBE", &["ada/beta"]),
        ("author=bob", &["bob/delta"]),
        ("author=ADA", &["ada/alpha", "ada/beta", "ada/secret"]),
        ("filter=text-generation", &["ada/alpha", "bob/delta"]),
        ("filter=library:timm", &["ada/beta"]),
        ("filter=license:mit", &["ada/alpha", "bob/delta"]),
        ("filter=license:MIT%20", &["ada/alpha", "bob/delta"]),
        (
            "filter=text-generation,library:transformers",
            &["ada/alpha", "bob/delta"],
        ),
        ("filter=text-generation&filter=license:apache-2.0", &[]),
        ("filter=image-classification,library:transformers", &[]),
        (
            "filter=text-generation&filter=transformers&filter=license:mit",
            &["ada/alpha", "bob/delta"],
        ),
        ("filter=text-generation&filter=image-classification", &[]),
        ("pipeline_tag=image-classification", &["ada/beta"]),
        ("pipeline_tag=text-generation&filter=timm", &[]),
        (
            "filter=text-generation&author=ada&search=alpha",
            &["ada/alpha"],
        ),
        ("filter=nothing-here", &[]),
        ("search=zzz", &[]),
    ];
    for (query, want) in cases {
        let (ids, _) = walk(&lab.fx, Some(lab.ada.as_str()), &format!("?{query}")).await;
        assert_eq!(sorted(ids), sorted(want.iter()), "{query}");
    }
}

#[tokio::test]
async fn every_sort_orders_by_the_last_update_and_the_others_are_refused() {
    let lab = lab().await;
    let newest = ["ada/beta", "bob/delta", "ada/alpha"];
    let names = [
        "",
        "?sort=lastModified",
        "?sort=createdAt",
        "?sort=trendingScore",
        "?sort=downloads",
        "?sort=likes",
        "?sort=lastModified&direction=-1",
    ];
    for query in names {
        let (ids, _) = walk(&lab.fx, Some(lab.ada.as_str()), query).await;
        assert_eq!(&ids[..3], newest, "{query}");
        assert_eq!(ids.len(), 5, "{query}");
    }
    for query in ["?sort=name", "?sort=size", "?sort=Likes", "?sort=updated"] {
        refused(&lab.fx, Some(lab.ada.as_str()), query).await;
    }
}

#[tokio::test]
async fn limits_are_cut_to_the_range_and_a_word_is_refused() {
    let lab = lab().await;
    let cases = [
        ("", 5),
        ("?limit=1", 1),
        ("?limit=2", 2),
        ("?limit=0", 1),
        ("?limit=100", 5),
    ];
    for (query, want) in cases {
        let reply = list(&lab.fx, Some(lab.ada.as_str()), query).await;
        assert_eq!(ids_of(&reply).len(), want, "{query}");
    }
    let too_big = list(&lab.fx, Some(lab.ada.as_str()), "?limit=101").await;
    assert_eq!(ids_of(&too_big).len(), 5);
    let two = list(&lab.fx, Some(lab.ada.as_str()), "?limit=2").await;
    assert!(next_of(&two).is_some());
    let five = list(&lab.fx, Some(lab.ada.as_str()), "?limit=5").await;
    assert!(next_of(&five).is_none());
    for query in ["?limit=abc", "?limit=-1", "?limit=1.5"] {
        refused(&lab.fx, Some(lab.ada.as_str()), query).await;
    }
}

#[tokio::test]
async fn every_page_gives_each_model_once() {
    let lab = lab().await;
    for limit in [1, 2, 3] {
        let (ids, _) = walk(&lab.fx, Some(lab.ada.as_str()), &format!("?limit={limit}")).await;
        assert_eq!(sorted(&ids), sorted(ALL), "limit {limit}");
    }
}

#[tokio::test]
async fn the_next_link_keeps_every_parameter_and_escapes_it() {
    let lab = lab().await;
    let query = "?limit=1&filter=text-generation&filter=library:transformers\
                 &unknown=x%20y%26z&sort=lastModified";
    let first = list(&lab.fx, Some(lab.ada.as_str()), query).await;
    let link = link_of(&first);
    for part in [
        "limit=1",
        "filter=text-generation",
        "filter=library%3Atransformers",
        "unknown=x%20y%26z",
        "sort=lastModified",
        "cursor=updated%3A1",
        "rel=\"next\"",
    ] {
        assert!(link.contains(part), "{part} is not in {link}");
    }
    assert!(!link.contains("x y&z"), "the value is not escaped");
    let (ids, _) = walk(&lab.fx, Some(lab.ada.as_str()), query).await;
    assert_eq!(ids, ["bob/delta", "ada/alpha"]);
}

#[tokio::test]
async fn unknown_parameters_are_ignored() {
    let lab = lab().await;
    let plain = walk(&lab.fx, Some(lab.ada.as_str()), "?").await.0;
    let noisy = walk(
        &lab.fx,
        Some(lab.ada.as_str()),
        "?full=true&config=1&expand=siblings&blobs=true",
    )
    .await
    .0;
    assert_eq!(noisy, plain);
    assert_eq!(sorted(plain), sorted(ALL));
}

#[tokio::test]
async fn bad_cursors_and_repeated_values_are_refused() {
    let lab = lab().await;
    for query in [
        "?cursor=garbage",
        "?cursor=size:3",
        "?cursor=updated:x",
        "?cursor=/",
        "?sort=lastModified&cursor=name:3",
    ] {
        refused(&lab.fx, Some(lab.ada.as_str()), query).await;
    }
    for query in [
        "?pipeline_tag=a&pipeline_tag=b",
        "?search=a&search=b",
        "?author=ada&author=bob",
    ] {
        refused(&lab.fx, Some(lab.ada.as_str()), query).await;
    }
}

#[tokio::test]
async fn a_write_below_the_list_is_refused_before_any_route() {
    let lab = lab().await;
    let request = Request::builder()
        .method("POST")
        .uri(LIST)
        .body(Body::empty())
        .unwrap();
    let response = send(&lab.fx.app, request).await;
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.headers()["x-error-code"], "ReadOnly");
}

#[tokio::test]
async fn each_caller_is_shown_what_the_json_list_shows() {
    let lab = lab().await;
    let stranger = token_with(&lab.fx, lab.bob_id, &READ, &[]).await;
    let member = token_with(&lab.fx, lab.carol_id, &READ, &[]).await;
    let limited = token_with(&lab.fx, lab.ada_id, &READ, &["ada"]).await;
    let callers: [(&str, Option<&str>, &[&str]); 5] = [
        ("anonymous", None, &["ada/alpha", "ada/beta"]),
        (
            "stranger",
            Some(stranger.as_str()),
            &["ada/alpha", "ada/beta", "bob/delta"],
        ),
        (
            "member",
            Some(member.as_str()),
            &["acme/gamma", "ada/alpha", "ada/beta", "bob/delta"],
        ),
        (
            "limited",
            Some(limited.as_str()),
            &["ada/alpha", "ada/beta", "ada/secret"],
        ),
        ("admin", Some(lab.ada.as_str()), &ALL),
    ];
    for (label, token, want) in callers {
        let shown = json_names(&lab.fx, token).await;
        assert_eq!(shown, sorted(want), "the JSON list for {label}");
        let (ids, seen) = walk(&lab.fx, token, "?limit=2").await;
        assert_eq!(sorted(ids), shown, "the list for {label}");
        for name in ALL {
            if want.contains(&name) {
                continue;
            }
            let encoded = name.replace('/', "%2F");
            assert!(
                !seen.contains(name) && !seen.contains(&encoded),
                "{label} sees {name}"
            );
        }
    }
}
