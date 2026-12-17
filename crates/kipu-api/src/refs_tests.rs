// SPDX-License-Identifier: Apache-2.0
//! Tests for creating and deleting tags and branches over the JSON API.

use axum::http::StatusCode;
use kipu_core::wire::{RefInfo, RefsResponse};
use kipu_core::Digest;
use serde_json::{json, Value};

use crate::auth_tests::make_token;
use crate::lifecycle_tests::{
    audit_count, commit_files, fetch, is_problem, push, req, users, Users,
};
use crate::transfer_tests::FAR_FUTURE;

const REFS: &str = "/api/v1/models/ada/m/refs";

fn tag_body(name: &str, revision: Digest) -> Value {
    json!({"name": name, "revision": revision.to_string()})
}

async fn tag(u: &Users, token: &str, name: &str, revision: Digest) -> (StatusCode, Value) {
    req(
        &u.fx,
        "POST",
        REFS,
        Some(token),
        Some(&tag_body(name, revision)),
    )
    .await
}

async fn ref_names(u: &Users) -> Vec<String> {
    let (_, value) = req(&u.fx, "GET", REFS, Some(&u.ada), None).await;
    let refs: RefsResponse = serde_json::from_value(value).unwrap();
    refs.refs.into_iter().map(|r| r.name).collect()
}

#[tokio::test]
async fn a_tag_is_created_listed_audited_and_resolves_to_its_revision() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    let (status, value) = tag(&u, &u.ada, "refs/tags/v1", first).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let info: RefInfo = serde_json::from_value(value).unwrap();
    assert_eq!(info.name, "refs/tags/v1");
    assert_eq!(info.revision, first);
    assert!(ref_names(&u).await.contains(&"refs/tags/v1".to_owned()));
    commit_files(&u, "m", &[("f", b"two")], Some(first)).await;
    let (_, _, at_tag) = fetch(&u.fx, "/models/ada/m/resolve/v1/f", Some(&u.ada), &[]).await;
    let (_, _, at_main) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_eq!((at_tag.as_str(), at_main.as_str()), ("one", "two"));
    let events = u.fx.state.meta.list_audit(500).await.unwrap();
    let event = events.iter().find(|e| e.action == "tag.create").unwrap();
    assert_eq!(event.target, "ada/m");
    let detail: Value = serde_json::from_str(&event.detail).unwrap();
    assert_eq!(detail["name"], "refs/tags/v1");
    assert_eq!(detail["revision"], first.to_string());
}

#[tokio::test]
async fn a_name_that_is_taken_is_a_409_and_the_tag_does_not_move() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    let second = commit_files(&u, "m", &[("f", b"two")], Some(first)).await;
    assert_eq!(
        tag(&u, &u.ada, "refs/tags/v1", first).await.0,
        StatusCode::CREATED
    );
    let (status, value) = tag(&u, &u.ada, "refs/tags/v1", second).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(is_problem(&value, "name-taken"));
    let (_, _, body) = fetch(&u.fx, "/models/ada/m/resolve/v1/f", Some(&u.ada), &[]).await;
    assert_eq!(body, "one");
}

#[tokio::test]
async fn names_that_are_not_tags_are_a_400() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    let bad = [
        "refs/heads/dev",
        "v1",
        "refs/tags/",
        "refs/tags/../x",
        "refs/tags//x",
        "refs/tags/a/",
        "tags/v1",
        "refs/tags/with space",
        "refs/tags/semi;colon",
        "",
    ];
    for name in bad {
        let (status, value) = tag(&u, &u.ada, name, first).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name:?}");
        assert!(is_problem(&value, "invalid-request"));
    }
    assert_eq!(ref_names(&u).await, ["refs/heads/main"]);
    let (status, _) = req(
        &u.fx,
        "POST",
        REFS,
        Some(&u.ada),
        Some(&json!({"name": "refs/tags/x"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "no revision at all");
}

#[tokio::test]
async fn a_revision_that_is_not_in_the_repository_is_a_404() {
    let u = users().await;
    push(&u, "m", "private", &[("f", b"one")]).await;
    let stranger = Digest::blake3_of(b"no such revision");
    let (status, value) = tag(&u, &u.ada, "refs/tags/v1", stranger).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&value, "not-found"));
    assert_eq!(value["detail"], "No such revision.");
    let other = push(&u, "n", "private", &[("f", b"elsewhere")]).await;
    assert_eq!(
        tag(&u, &u.ada, "refs/tags/v1", other).await.0,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn strangers_and_weak_tokens_cannot_tag() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    assert_eq!(
        tag(&u, &u.grace, "refs/tags/v1", first).await.0,
        StatusCode::NOT_FOUND
    );
    let body = tag_body("refs/tags/v1", first);
    let (anonymous, _) = req(&u.fx, "POST", REFS, None, Some(&body)).await;
    assert_eq!(anonymous, StatusCode::NOT_FOUND);
    let read = make_token(&u.fx, &u.ada_id.to_string(), &["models:read"], FAR_FUTURE).await;
    assert_eq!(
        tag(&u, &read, "refs/tags/v1", first).await.0,
        StatusCode::FORBIDDEN
    );
    let public = req(
        &u.fx,
        "PATCH",
        "/api/v1/models/ada/m",
        Some(&u.ada),
        Some(&json!({"visibility": "public"})),
    )
    .await;
    assert_eq!(public.0, StatusCode::OK);
    assert_eq!(
        tag(&u, &u.grace, "refs/tags/v1", first).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(ref_names(&u).await, ["refs/heads/main"]);
}

#[tokio::test]
async fn a_tag_is_deleted_with_204_and_a_second_delete_is_404() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    tag(&u, &u.ada, "refs/tags/rel/1.0", first).await;
    let path = format!("{REFS}/tags/rel/1.0");
    assert_eq!(
        req(&u.fx, "DELETE", &path, Some(&u.ada), None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(ref_names(&u).await, ["refs/heads/main"]);
    assert_eq!(
        req(&u.fx, "DELETE", &path, Some(&u.ada), None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(audit_count(&u.fx, "ref.delete").await, 1);
}

#[tokio::test]
async fn the_default_branch_cannot_be_deleted_but_another_branch_can() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    let main = format!("{REFS}/heads/main");
    let (status, value) = req(&u.fx, "DELETE", &main, Some(&u.ada), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["detail"], "The default branch cannot be deleted.");
    let release = format!("{REFS}/heads/release");
    assert_eq!(
        req(&u.fx, "DELETE", &release, Some(&u.ada), None).await.0,
        StatusCode::NOT_FOUND
    );
    let moved = u.fx.state.meta.get_ref(
        u.fx.state
            .meta
            .get_repo("ada", "m")
            .await
            .unwrap()
            .unwrap()
            .id,
        "refs/heads/main",
    );
    assert_eq!(moved.await.unwrap(), Some(first));
}

#[tokio::test]
async fn a_second_branch_is_deleted_with_push_rights() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    let repo = u.fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    let at = kipu_core::timestamp::now_rfc3339();
    let created =
        u.fx.state
            .meta
            .create_tag(repo.id, "refs/heads/dev", first, u.ada_id, &at);
    assert!(created.await.unwrap());
    let dev = format!("{REFS}/heads/dev");
    assert_eq!(
        req(&u.fx, "DELETE", &dev, Some(&u.grace), None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        req(&u.fx, "DELETE", &dev, Some(&u.ada), None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(ref_names(&u).await, ["refs/heads/main"]);
}

#[tokio::test]
async fn an_unknown_kind_is_a_404_for_everyone() {
    let u = users().await;
    let first = push(&u, "m", "private", &[("f", b"one")]).await;
    tag(&u, &u.ada, "refs/tags/v1", first).await;
    for kind in ["remotes", "tag", "refs"] {
        let path = format!("{REFS}/{kind}/v1");
        assert_eq!(
            req(&u.fx, "DELETE", &path, Some(&u.ada), None).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert!(ref_names(&u).await.contains(&"refs/tags/v1".to_owned()));
}
