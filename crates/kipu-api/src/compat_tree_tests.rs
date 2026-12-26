// SPDX-License-Identifier: Apache-2.0
//! Tests for the tree and paths-info routes of the Hugging Face compatibility layer, and for the
//! listing that they share: folders derived from paths, names that start alike, paging borders,
//! cursors that name nothing, folder digests, expansion, and the answers through the router.

use std::collections::HashMap;

use axum::http::{header, Method, StatusCode};
use kipu_core::wire::LastCommit;
use kipu_core::Digest;
use kipu_meta::EntryRow;
use serde_json::{json, Value};

use crate::compat_items::{page, to_json, Index, Item, Kind};
use crate::compat_test_client::{commit_of, get, hf, Reply};
use crate::lifecycle_tests::{commit_files, push, users, Users};
use crate::tests::Fixture;

const A_TXT: &[u8] = b"the first file, at the top";
const B_TXT: &[u8] = b"the file in the folder a";
const DEEP: &[u8] = b"a file two folders down";
const TOP: &[u8] = b"a readme, changed later";

/// An entry for `path` whose bytes are `data`.
fn row(path: &str, data: &[u8]) -> EntryRow {
    EntryRow {
        path: path.to_owned(),
        blake3: Digest::blake3_of(data),
        size: u64::try_from(data.len()).unwrap(),
        mode: "file".to_owned(),
    }
}

/// Entries for `paths`, each with the path as its content.
fn rows(paths: &[&str]) -> Vec<EntryRow> {
    paths
        .iter()
        .map(|path| row(path, path.as_bytes()))
        .collect()
}

/// The paths of the items of a listing of `folder`, or `None` when it names no folder.
fn listed(entries: &[EntryRow], folder: &str, recursive: bool) -> Option<Vec<String>> {
    let (sha256s, commits) = (HashMap::new(), None);
    let index = Index::new(entries, &sha256s, commits.as_ref());
    index
        .listing(folder, recursive)
        .map(|items| items.into_iter().map(|item| item.path).collect())
}

/// The kinds of the items of the root listing, not recursive.
fn root_kinds(entries: &[EntryRow]) -> Vec<Kind> {
    let (sha256s, commits) = (HashMap::new(), None);
    let index = Index::new(entries, &sha256s, commits.as_ref());
    index
        .listing("", false)
        .unwrap_or_default()
        .into_iter()
        .map(|item| item.kind)
        .collect()
}

/// The items of `folder` in `entries`, not recursive, with the listing's own index.
fn items_of(entries: &[EntryRow], folder: &str) -> Vec<Item> {
    let (sha256s, commits) = (HashMap::new(), None);
    Index::new(entries, &sha256s, commits.as_ref())
        .listing(folder, false)
        .unwrap_or_default()
}

/// A commit for `path` made at `at`, with the message `message`.
fn commit(seed: &[u8], message: &str, at: &str) -> LastCommit {
    LastCommit {
        revision: Digest::blake3_of(seed),
        message: message.to_owned(),
        at: at.to_owned(),
    }
}

#[test]
fn nested_folders_are_derived_from_the_paths() {
    let entries = rows(&["a/b/c.txt", "a/d.txt", "e.txt"]);
    assert_eq!(
        listed(&entries, "", false),
        Some(vec!["a".into(), "e.txt".into()])
    );
    assert_eq!(
        listed(&entries, "a", false),
        Some(vec!["a/b".into(), "a/d.txt".into()])
    );
    assert_eq!(
        listed(&entries, "", true),
        Some(vec![
            "a".into(),
            "a/b".into(),
            "a/b/c.txt".into(),
            "a/d.txt".into(),
            "e.txt".into(),
        ])
    );
    assert_eq!(
        listed(&entries, "a/b", true),
        Some(vec!["a/b/c.txt".into()])
    );
    assert_eq!(root_kinds(&entries), vec![Kind::Directory, Kind::File]);
}

#[test]
fn a_folder_and_a_file_that_start_alike_stay_apart() {
    let entries = rows(&["a/b", "a.txt"]);
    assert_eq!(
        listed(&entries, "", false),
        Some(vec!["a".into(), "a.txt".into()])
    );
    assert_eq!(listed(&entries, "a", false), Some(vec!["a/b".into()]));
    assert_eq!(
        listed(&entries, "", true),
        Some(vec!["a".into(), "a.txt".into(), "a/b".into()])
    );
    assert_eq!(listed(&entries, "a.txt", false), None);
    let file = Index::new(&entries, &HashMap::new(), None).find("a.txt");
    assert_eq!(file.map(|item| item.kind), Some(Kind::File));
}

#[test]
fn a_name_that_is_no_folder_or_names_nothing_is_none() {
    let entries = rows(&["a/b"]);
    assert_eq!(listed(&entries, "missing", false), None);
    assert_eq!(listed(&entries, "a/b", false), None);
    assert_eq!(listed(&entries, "a/b/c", true), None);
    assert_eq!(listed(&[], "", true), Some(Vec::new()));
    let (sha256s, commits) = (HashMap::new(), None);
    let index = Index::new(&entries, &sha256s, commits);
    assert!(index.find("").is_none());
    assert!(index.find("a").is_some());
    assert!(index.find("nope").is_none());
}

#[test]
fn a_page_border_inside_a_folder_continues_after_its_last_path() {
    let entries = rows(&["d/1", "d/2", "d/3", "d/4", "d/5"]);
    let items = items_of(&entries, "d");
    let (first, next) = page(items.clone(), None, 2);
    assert_eq!(names(&first), ["d/1", "d/2"]);
    assert_eq!(next.as_deref(), Some("d/2"));
    let (second, _) = page(items.clone(), next.as_deref(), 2);
    assert_eq!(names(&second), ["d/3", "d/4"]);
    let (last, next) = page(items.clone(), Some("d/4"), 2);
    assert_eq!(names(&last), ["d/5"]);
    assert_eq!(next, None);
    let (exact, next) = page(items, Some("d/3"), 2);
    assert_eq!(names(&exact), ["d/4", "d/5"]);
    assert_eq!(next, None);
}

#[test]
fn a_cursor_that_names_nothing_starts_where_it_sorts() {
    let items = items_of(&rows(&["d/1", "d/3", "d/5"]), "d");
    let (between, _) = page(items.clone(), Some("d/2"), 10);
    assert_eq!(names(&between), ["d/3", "d/5"]);
    let (before, _) = page(items.clone(), Some(""), 10);
    assert_eq!(names(&before), ["d/1", "d/3", "d/5"]);
    let (after, next) = page(items, Some("zzz"), 10);
    assert_eq!(after.len(), 0);
    assert_eq!(next, None);
}

#[test]
fn a_folder_digest_depends_only_on_what_the_folder_holds() {
    let first = vec![row("a/x", b"same"), row("b/x", b"other")];
    let second = first.clone();
    let third = vec![row("a/x", b"same"), row("b/x", b"changed")];
    let oid = |entries: &[EntryRow], path: &str| {
        Index::new(entries, &HashMap::new(), None)
            .find(path)
            .map(|item| item.oid)
            .unwrap_or_default()
    };
    assert_eq!(oid(&first, "a").len(), 40);
    assert_eq!(oid(&first, "a"), oid(&second, "a"));
    assert_ne!(oid(&first, "b"), oid(&third, "b"));
}

#[test]
fn expansion_gives_each_file_its_commit_and_each_folder_the_newest_of_its_files() {
    let entries = rows(&["a/b", "a/c", "a.txt"]);
    let mut commits = HashMap::new();
    commits.insert(
        "a/b".to_owned(),
        commit(b"one", "first", "2026-01-01T00:00:00Z"),
    );
    commits.insert(
        "a/c".to_owned(),
        commit(b"two", "newer\nbody", "2026-03-01T00:00:00Z"),
    );
    commits.insert(
        "a.txt".to_owned(),
        commit(b"three", "third", "2026-02-01T00:00:00Z"),
    );
    let (sha256s, commits) = (HashMap::new(), Some(commits));
    let index = Index::new(&entries, &sha256s, commits.as_ref());
    let root = index.listing("", false).unwrap_or_default();
    let folder = root.iter().find(|item| item.path == "a");
    let newest = folder.and_then(|item| item.last_commit.as_ref());
    assert_eq!(newest.map(|c| c.at.as_str()), Some("2026-03-01T00:00:00Z"));
    let file = root.iter().find(|item| item.path == "a.txt");
    let json = file.map(to_json).unwrap_or_default();
    assert_eq!(json["lastCommit"]["title"], "third");
    assert_eq!(json["lastCommit"]["date"], "2026-02-01T00:00:00.000Z");
    assert_eq!(json["lastCommit"]["id"].as_str().map(str::len), Some(40));
    let folder_json = folder.map(to_json).unwrap_or_default();
    assert_eq!(folder_json["type"], "directory");
    assert_eq!(folder_json["lastCommit"]["title"], "newer");
}

#[test]
fn a_file_with_a_recorded_sha256_carries_its_lfs_identity() {
    let entries = vec![row("weights.bin", B_TXT)];
    let mut sha256s = HashMap::new();
    sha256s.insert(Digest::blake3_of(B_TXT), Digest::sha256_of(B_TXT));
    let index = Index::new(&entries, &sha256s, None);
    let item = index
        .find("weights.bin")
        .map(|item| to_json(&item))
        .unwrap_or_default();
    let sha = Digest::sha256_of(B_TXT).hex();
    let size = B_TXT.len();
    let pointer =
        format!("version https://git-lfs.github.com/spec/v1\noid sha256:{sha}\nsize {size}\n");
    assert_eq!(item["lfs"]["oid"], sha.as_str());
    assert_eq!(item["lfs"]["size"], size);
    assert_eq!(item["lfs"]["pointerSize"], pointer.len());
    assert_eq!(item["type"], "file");
}

#[test]
fn a_folder_has_no_size_and_no_last_commit_without_expansion() {
    let entries = rows(&["a/b"]);
    let folder = Index::new(&entries, &HashMap::new(), None).find("a");
    let value = folder.map(|item| to_json(&item)).unwrap_or_default();
    assert_eq!(value["type"], "directory");
    assert_eq!(value["size"], 0);
    assert_eq!(value["path"], "a");
    assert!(value.get("lastCommit").is_none());
}

fn names(items: &[Item]) -> Vec<&str> {
    items.iter().map(|item| item.path.as_str()).collect()
}

/// The paths of the items of a JSON array answer.
fn paths_of(reply: &Reply) -> Vec<String> {
    let items = reply.json();
    let paths = items.as_array().unwrap().iter().map(|item| &item["path"]);
    paths
        .map(|path| path.as_str().unwrap().to_owned())
        .collect()
}

/// A `POST` of `path` with a JSON body.
async fn post_json(fx: &Fixture, path: &str, token: &str, value: &Value) -> Reply {
    let text = value.to_string();
    let json = [("content-type", "application/json")];
    hf(fx, Method::POST, path, Some(token), &json, &text).await
}

/// `ada/t` on `main`: two commits. The first holds `a.txt`, `a/b.txt`, `a/deep/c.bin` and
/// `top.md`; the second changes `top.md` only. Returns both revisions.
async fn two_commits(u: &Users) -> (Digest, Digest) {
    let first: &[(&str, &[u8])] = &[
        ("a.txt", A_TXT),
        ("a/b.txt", B_TXT),
        ("a/deep/c.bin", DEEP),
        ("top.md", b"first version"),
    ];
    let one = push(u, "t", "public", first).await;
    let second: &[(&str, &[u8])] = &[
        ("a.txt", A_TXT),
        ("a/b.txt", B_TXT),
        ("a/deep/c.bin", DEEP),
        ("top.md", TOP),
    ];
    let two = commit_files(u, "t", second, Some(one)).await;
    (one, two)
}

#[tokio::test]
async fn the_root_lists_folders_and_files_sorted_by_path() {
    let u = users().await;
    two_commits(&u).await;
    let reply = get(&u.fx, "/hf/api/models/ada/t/tree/main", Some(&u.ada)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(paths_of(&reply), ["a", "a.txt", "top.md"]);
    let json = reply.json();
    assert_eq!(json[0]["type"], "directory");
    assert_eq!(json[1]["type"], "file");
    assert_eq!(json[1]["size"], A_TXT.len());
    assert!(json[0].get("lastCommit").is_none());
}

#[tokio::test]
async fn a_recursive_listing_pages_by_a_link_that_keeps_its_parameters() {
    let u = users().await;
    two_commits(&u).await;
    let first = get(
        &u.fx,
        "/hf/api/models/ada/t/tree/main?recursive=True&limit=2",
        Some(&u.ada),
    )
    .await;
    assert_eq!(paths_of(&first), ["a", "a.txt"]);
    let link = first.header("link");
    assert!(link.ends_with("; rel=\"next\""), "{link}");
    assert!(
        link.contains("recursive=True") && link.contains("limit=2"),
        "{link}"
    );
    let target = &link[link.find("/hf/").unwrap()..link.find(">;").unwrap()];
    let second = get(&u.fx, target, Some(&u.ada)).await;
    assert_eq!(paths_of(&second), ["a/b.txt", "a/deep"]);
    let link = second.header("link");
    assert!(link.contains("cursor=a%2Fdeep"), "{link}");
    let last = get(
        &u.fx,
        &link[link.find("/hf/").unwrap()..link.find(">;").unwrap()],
        Some(&u.ada),
    )
    .await;
    assert_eq!(paths_of(&last), ["a/deep/c.bin", "top.md"]);
    assert!(last.headers.get(header::LINK).is_none());
}

#[tokio::test]
async fn a_limit_outside_one_to_a_thousand_is_a_bad_request() {
    let u = users().await;
    two_commits(&u).await;
    for limit in ["0", "1001", "many"] {
        let path = format!("/hf/api/models/ada/t/tree/main?limit={limit}");
        let reply = get(&u.fx, &path, Some(&u.ada)).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{limit}");
        assert_eq!(reply.error().0, "BadRequest", "{limit}");
    }
}

#[tokio::test]
async fn a_folder_lists_its_children_with_or_without_a_trailing_slash() {
    let u = users().await;
    two_commits(&u).await;
    for path in ["a", "a/"] {
        let reply = get(
            &u.fx,
            &format!("/hf/api/models/ada/t/tree/main/{path}"),
            Some(&u.ada),
        )
        .await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert_eq!(paths_of(&reply), ["a/b.txt", "a/deep"], "{path}");
    }
}

#[tokio::test]
async fn a_parameter_sent_twice_is_a_bad_request_in_the_clients_form() {
    let u = users().await;
    two_commits(&u).await;
    let path = "/hf/api/models/ada/t/tree/main?limit=5&limit=6";
    let reply = get(&u.fx, path, Some(&u.ada)).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.error().0, "BadRequest");
}

#[tokio::test]
async fn a_path_that_is_no_folder_or_names_nothing_is_an_entry_not_found() {
    let u = users().await;
    two_commits(&u).await;
    for path in ["a.txt", "nope", "a/../top.md", "a/./b.txt", "a//b.txt"] {
        let reply = get(
            &u.fx,
            &format!("/hf/api/models/ada/t/tree/main/{path}"),
            Some(&u.ada),
        )
        .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.error().0, "EntryNotFound", "{path}");
    }
}

#[tokio::test]
async fn expand_gives_each_item_its_last_commit() {
    let u = users().await;
    let (one, two) = two_commits(&u).await;
    let reply = get(
        &u.fx,
        "/hf/api/models/ada/t/tree/main?expand=true",
        Some(&u.ada),
    )
    .await;
    let json = reply.json();
    let commit_at = |path: &str| {
        json.as_array()
            .unwrap()
            .iter()
            .find(|item| item["path"] == path)
            .map(|item| item["lastCommit"]["id"].clone())
    };
    assert_eq!(commit_at("top.md"), Some(json!(commit_of(&two))));
    assert_eq!(commit_at("a.txt"), Some(json!(commit_of(&one))));
    assert_eq!(commit_at("a"), Some(json!(commit_of(&one))));
}

#[tokio::test]
async fn paths_info_as_json_finds_files_and_folders_and_leaves_out_the_rest() {
    let u = users().await;
    two_commits(&u).await;
    let body = json!({"paths": ["a.txt", "nope", "a", "/top.md/", "a/../top.md", "a.txt"]});
    let path = "/hf/api/models/ada/t/paths-info/main";
    let reply = post_json(&u.fx, path, &u.ada, &body).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(paths_of(&reply), ["a.txt", "a", "top.md"]);
    assert_eq!(reply.json()[1]["type"], "directory");
}

#[tokio::test]
async fn paths_info_as_a_form_reads_repeated_paths_and_expand() {
    let u = users().await;
    let (one, two) = two_commits(&u).await;
    let path = "/hf/api/models/ada/t/paths-info/main";
    let text = "paths=a.txt&paths=top.md&expand=true";
    let reply = hf(
        &u.fx,
        Method::POST,
        path,
        Some(&u.ada),
        &[("content-type", "application/x-www-form-urlencoded")],
        text,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(paths_of(&reply), ["a.txt", "top.md"]);
    let found = reply.json();
    assert_eq!(found[0]["lastCommit"]["id"], json!(commit_of(&one)));
    assert_eq!(found[1]["lastCommit"]["id"], json!(commit_of(&two)));
}

#[tokio::test]
async fn paths_info_refuses_more_than_a_thousand_paths_and_a_bad_body() {
    let u = users().await;
    two_commits(&u).await;
    let path = "/hf/api/models/ada/t/paths-info/main";
    let many: Vec<String> = (0..1001).map(|n| format!("file{n}")).collect();
    let reply = post_json(&u.fx, path, &u.ada, &json!({ "paths": many })).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(reply.error().0, "BadRequest");
    let broken = hf(
        &u.fx,
        Method::POST,
        path,
        Some(&u.ada),
        &[("content-type", "application/json")],
        "{nope",
    )
    .await;
    assert_eq!(broken.status, StatusCode::BAD_REQUEST);
    assert_eq!(broken.error().0, "BadRequest");
}

#[tokio::test]
async fn a_hidden_model_answers_exactly_like_a_missing_one() {
    let u = users().await;
    push(&u, "p", "private", &[("f", B_TXT)]).await;
    let hidden = get(&u.fx, "/hf/api/models/ada/p/tree/main", Some(&u.grace)).await;
    let missing = get(&u.fx, "/hf/api/models/ada/nope/tree/main", Some(&u.grace)).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(hidden.error().0, "RepoNotFound");
    assert_eq!(hidden.status, missing.status);
    assert_eq!(hidden.body, missing.body);
    let anonymous = get(&u.fx, "/hf/api/models/ada/p/tree/main", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    let body = json!({"paths": ["f"]});
    let posted = post_json(
        &u.fx,
        "/hf/api/models/ada/p/paths-info/main",
        &u.grace,
        &body,
    )
    .await;
    assert_eq!(posted.status, StatusCode::NOT_FOUND);
    assert_eq!(posted.error().0, "RepoNotFound");
}
