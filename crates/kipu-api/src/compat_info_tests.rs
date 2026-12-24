// SPDX-License-Identifier: Apache-2.0
//! Tests for the model, revision, reference, commit and `whoami-v2` routes of the Hugging Face
//! compatibility layer, through the real router: every field, `blobs`, empty and old models,
//! visibility for each kind of caller, View-only models, paging, handles of authors, and
//! `whoami-v2` for a token, a session and nobody.

use axum::http::{Method, StatusCode};
use kipu_core::wire::CreateRefRequest;
use kipu_core::{timestamp, Digest};
use kipu_meta::{EraseOutcome, OrgProfile};
use serde_json::{json, Value};

use crate::access_tests::{account, put_access, token_with};
use crate::auth_tests::{account_id, signed_in_cookie};
use crate::compat_test_client::{commit_of, get, hf};
use crate::lifecycle_tests::{commit_files, push, users, Users};
use crate::tests::fixture;
use crate::transfer_tests::{api, call, commit, commit_body, create, manifest, upload};

const FILE: &[u8] = b"weights of the model, a few bytes long";
const NOTES: &[u8] = b"a readme that anyone may read";
const UNKNOWN_REV: &str = "1234567890abcdef1234567890abcdef12345678";
const LFS_POINTER: &str =
    "version https://git-lfs.github.com/spec/v1\noid sha256:{sha}\nsize {size}\n";

/// The path of the model information of `ada/name`, with an optional query.
fn info(name: &str, query: &str) -> String {
    format!("/hf/api/models/ada/{name}{query}")
}

/// Assert that `value` is a date in the form the clients accept.
fn assert_date(value: &Value) {
    let text = value.as_str().unwrap();
    assert_eq!(text.len(), 24, "{text}");
    assert_eq!(&text[19..], ".000Z", "{text}");
}

/// Commit `f` again on top of `parent`: a new revision with the same files.
async fn child_of(u: &Users, name: &str, parent: Digest) -> Digest {
    commit_files(u, name, &[("f", FILE)], Some(parent)).await
}

#[tokio::test]
async fn every_field_of_a_model_is_present_with_its_type() {
    let u = users().await;
    let revision = push(&u, "m", "public", &[("f", FILE), ("n", NOTES)]).await;
    let reply = get(&u.fx, &info("m", ""), None).await;
    assert_eq!(reply.status, StatusCode::OK);
    let v = reply.json();
    assert!(v["_id"].is_string());
    assert_eq!(v["id"], "ada/m");
    assert_eq!(v["modelId"], "ada/m");
    assert_eq!(v["author"], "ada");
    assert_eq!(v["sha"], commit_of(&revision));
    assert_date(&v["lastModified"]);
    assert_date(&v["createdAt"]);
    assert_eq!(v["private"], false);
    assert_eq!(v["gated"], false);
    assert_eq!(v["disabled"], false);
    assert_eq!(v["downloads"], 0);
    assert_eq!(v["likes"], 0);
    assert_eq!(v["tags"], json!([]));
    assert!(v["pipeline_tag"].is_null());
    assert!(v["library_name"].is_null());
    assert!(v["cardData"].is_object());
    assert_eq!(
        v["siblings"],
        json!([{"rfilename": "f"}, {"rfilename": "n"}])
    );
    assert!(v.get("usedStorage").is_none());
}

#[tokio::test]
async fn blobs_add_sizes_blob_ids_and_the_sha256_of_each_file() {
    let u = users().await;
    push(&u, "m", "public", &[("f", FILE), ("n", NOTES)]).await;
    let reply = get(&u.fx, &info("m", "?blobs=true"), None).await;
    let v = reply.json();
    let files = [("f", FILE), ("n", NOTES)];
    for (sibling, (name, data)) in v["siblings"].as_array().unwrap().iter().zip(files) {
        let sha = Digest::sha256_of(data).hex();
        assert_eq!(sibling["rfilename"], name);
        assert_eq!(sibling["size"], data.len());
        assert_eq!(sibling["blobId"], Digest::blake3_of(data).hex());
        assert_eq!(sibling["lfs"]["sha256"], sha);
        assert_eq!(sibling["lfs"]["size"], data.len());
        let pointer = LFS_POINTER.replace("{sha}", &sha);
        let pointer = pointer.replace("{size}", &data.len().to_string());
        assert_eq!(sibling["lfs"]["pointerSize"], pointer.len());
    }
    assert_eq!(v["usedStorage"], FILE.len() + NOTES.len());
}

#[tokio::test]
async fn blobs_is_read_when_a_python_client_sends_it_capitalised() {
    let u = users().await;
    push(&u, "m", "public", &[("f", FILE)]).await;
    let reply = get(&u.fx, &info("m", "?blobs=True"), None).await;
    let v = reply.json();
    assert_eq!(v["siblings"][0]["size"], FILE.len());
    assert_eq!(v["usedStorage"], FILE.len());
}

#[tokio::test]
async fn an_empty_model_has_no_revision_fields() {
    let u = users().await;
    assert_eq!(
        create(&u.fx, &u.ada, "empty", "private").await,
        StatusCode::CREATED
    );
    let reply = get(&u.fx, &info("empty", "?blobs=true"), Some(&u.ada)).await;
    assert_eq!(reply.status, StatusCode::OK);
    let v = reply.json();
    assert!(v.get("sha").is_none());
    assert!(v.get("lastModified").is_none());
    assert_date(&v["createdAt"]);
    assert!(v.get("cardData").is_none());
    assert!(v.get("usedStorage").is_none());
    assert_eq!(v["siblings"], json!([]));
    assert_eq!(v["private"], true);
}

#[tokio::test]
async fn refs_list_branches_and_tags_with_the_commit_they_name() {
    let u = users().await;
    let revision = push(&u, "m", "public", &[("f", FILE)]).await;
    let tag = json!(CreateRefRequest {
        name: "refs/tags/rel/1".to_owned(),
        revision,
    });
    let path = "/api/v1/models/ada/m/refs";
    let (status, _) = call(&u.fx, api("POST", path, Some(&u.ada), Some(&tag))).await;
    assert_eq!(status, StatusCode::CREATED);
    let v = get(&u.fx, "/hf/api/models/ada/m/refs", None).await.json();
    let commit = commit_of(&revision);
    assert_eq!(
        v["branches"],
        json!([{"name": "main", "ref": "refs/heads/main", "targetCommit": commit}])
    );
    assert_eq!(
        v["tags"],
        json!([{"name": "rel/1", "ref": "refs/tags/rel/1", "targetCommit": commit}])
    );
    assert_eq!(v["converts"], json!([]));
}

#[tokio::test]
async fn an_old_revision_has_its_own_commit_and_files() {
    let u = users().await;
    let first = push(&u, "m", "public", &[("f", FILE)]).await;
    let second = commit_files(&u, "m", &[("f", FILE), ("n", NOTES)], Some(first)).await;
    let path = format!("/hf/api/models/ada/m/revision/{}", first.hex());
    let old = get(&u.fx, &path, None).await.json();
    assert_eq!(old["sha"], commit_of(&first));
    assert_eq!(old["siblings"], json!([{"rfilename": "f"}]));
    let by_commit = format!("/hf/api/models/ada/m/revision/{}", commit_of(&first));
    assert_eq!(
        get(&u.fx, &by_commit, None).await.json()["sha"],
        commit_of(&first)
    );
    let head = get(&u.fx, &info("m", ""), None).await;
    assert_eq!(head.json()["sha"], commit_of(&second));
    let main = get(&u.fx, "/hf/api/models/ada/m/revision/main", None)
        .await
        .json();
    assert_eq!(main["siblings"].as_array().unwrap().len(), 2);
    let unknown = get(&u.fx, "/hf/api/models/ada/m/revision/nope", None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown.code(), "RevisionNotFound");
}

#[tokio::test]
async fn each_visibility_answers_each_kind_of_caller_as_the_access_rules_say() {
    let u = users().await;
    push(&u, "int", "internal", &[("f", FILE)]).await;
    push(&u, "priv", "private", &[("f", FILE)]).await;
    let (_, bob) = account(&u.fx, "bob").await;
    let (status, _) =
        put_access(&u.fx, &u.ada, ("ada", "priv"), ("account", "grace"), "read").await;
    assert!(status.is_success(), "{status}");
    for (name, anonymous, stranger, member) in [("int", 401, 200, 200), ("priv", 401, 404, 200)] {
        let path = info(name, "");
        let anon = get(&u.fx, &path, None).await;
        assert_eq!(anon.status.as_u16(), anonymous, "{name} anonymous");
        assert_eq!(anon.code(), "RepoNotFound");
        let stranger_reply = get(&u.fx, &path, Some(&bob)).await;
        assert_eq!(stranger_reply.status.as_u16(), stranger, "{name} stranger");
        let member_reply = get(&u.fx, &path, Some(&u.grace)).await;
        assert_eq!(member_reply.status.as_u16(), member, "{name} member");
    }
    let hidden = get(&u.fx, &info("priv", ""), Some(&bob)).await;
    let missing = get(&u.fx, &info("ghost", ""), Some(&bob)).await;
    assert_eq!(missing.status, hidden.status);
    assert_eq!(missing.body, hidden.body);
    assert_eq!(missing.without_request_id(), hidden.without_request_id());
    let owner = get(&u.fx, &info("priv", ""), Some(&u.ada)).await.json();
    assert_eq!(owner["private"], true);
}

#[tokio::test]
async fn a_view_only_model_is_served_as_gated_to_callers_who_cannot_download() {
    let u = users().await;
    push(&u, "vo", "view_only", &[("f", FILE)]).await;
    let anon = get(&u.fx, &info("vo", ""), None).await;
    assert_eq!(anon.status, StatusCode::OK);
    assert_eq!(anon.json()["gated"], "manual");
    let stranger = get(&u.fx, &info("vo", ""), Some(&u.grace)).await;
    assert_eq!(stranger.json()["gated"], "manual");
    let owner = get(&u.fx, &info("vo", ""), Some(&u.ada)).await;
    assert_eq!(owner.json()["gated"], false);
    assert_eq!(owner.json()["private"], true);
}

#[tokio::test]
async fn commit_pages_follow_the_link_and_report_the_total() {
    let u = users().await;
    let mut newest = push(&u, "m", "public", &[("f", FILE)]).await;
    for _ in 0..2 {
        newest = child_of(&u, "m", newest).await;
    }
    let first = get(&u.fx, "/hf/api/models/ada/m/commits/main?limit=2", None).await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.header("x-total-count"), "3");
    let items = first.json();
    assert_eq!(items.as_array().unwrap().len(), 2);
    assert_eq!(items[0]["id"], commit_of(&newest));
    assert_eq!(items[0]["authors"], json!([{"user": "ada"}]));
    assert_eq!(items[0]["title"], "test commit");
    assert_date(&items[0]["date"]);
    let link = first.header("link");
    assert!(link.ends_with("rel=\"next\""), "{link}");
    assert!(link.contains("p=1") && link.contains("limit=2"), "{link}");
    let second = get(&u.fx, "/hf/api/models/ada/m/commits/main?limit=2&p=1", None).await;
    assert_eq!(second.json().as_array().unwrap().len(), 1);
    assert_eq!(second.header("x-total-count"), "3");
    assert!(second.headers.get("link").is_none());
    let all = get(&u.fx, "/hf/api/models/ada/m/commits/main", None).await;
    assert_eq!(all.json().as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn commit_paging_that_is_not_a_number_or_not_in_range_is_a_bad_request() {
    let u = users().await;
    push(&u, "m", "public", &[("f", FILE)]).await;
    for query in ["limit=0", "limit=101", "limit=x", "p=-1"] {
        let path = format!("/hf/api/models/ada/m/commits/main?{query}");
        let reply = get(&u.fx, &path, None).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(reply.code(), "BadRequest", "{query}");
    }
}

#[tokio::test]
async fn an_unknown_revision_has_no_commits() {
    let u = users().await;
    push(&u, "m", "public", &[("f", FILE)]).await;
    let reply = get(
        &u.fx,
        &format!("/hf/api/models/ada/m/commits/{UNKNOWN_REV}"),
        None,
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(reply.code(), "RevisionNotFound");
}

#[tokio::test]
async fn commits_show_the_handle_of_each_author_and_an_erased_author_by_its_pseudonym() {
    let u = users().await;
    let base = push(&u, "m", "public", &[("f", FILE)]).await;
    let grace = account_id(&u.fx, "grace").await;
    let (status, _) = put_access(&u.fx, &u.ada, ("ada", "m"), ("account", "grace"), "write").await;
    assert!(status.is_success(), "{status}");
    assert_eq!(
        upload(&u.fx, &u.grace, "m", NOTES).await,
        StatusCode::CREATED
    );
    let files = [("f", FILE), ("n", NOTES)];
    let body = commit_body(&manifest(grace, &files, vec![base]), Some(base));
    let (status, value) = commit(&u.fx, &u.grace, "m", &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    let path = "/hf/api/models/ada/m/commits/main";
    assert_eq!(
        get(&u.fx, path, None).await.json()[0]["authors"],
        json!([{"user": "grace"}])
    );
    let outcome =
        u.fx.state
            .meta
            .erase_account(grace, &timestamp::now_rfc3339())
            .await
            .unwrap();
    let EraseOutcome::Erased(pseudonym) = outcome else {
        panic!("the account was not erased: {outcome:?}");
    };
    let after = get(&u.fx, path, None).await.json();
    assert_eq!(after[0]["authors"], json!([{"user": pseudonym}]));
    assert_eq!(after[1]["authors"], json!([{"user": "ada"}]));
}

#[tokio::test]
async fn a_token_without_the_read_scope_is_forbidden_and_one_limited_elsewhere_sees_nothing() {
    let u = users().await;
    push(&u, "m", "public", &[("f", FILE)]).await;
    let no_read = token_with(&u.fx, u.ada_id, &["orgs:admin"], &[]).await;
    let forbidden = get(&u.fx, &info("m", ""), Some(&no_read)).await;
    assert_eq!(forbidden.status, StatusCode::FORBIDDEN);
    assert_eq!(forbidden.code(), "Forbidden");
    let grace_id = account_id(&u.fx, "grace").await;
    let elsewhere = token_with(&u.fx, grace_id, &["models:read"], &["bob"]).await;
    let hidden = get(&u.fx, &info("m", ""), Some(&elsewhere)).await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(hidden.code(), "RepoNotFound");
}

#[tokio::test]
async fn whoami_for_a_token_nobody_and_a_session() {
    let u = users().await;
    let acme = OrgProfile::named("Acme");
    u.fx.state
        .meta
        .create_org("acme", acme, u.ada_id)
        .await
        .unwrap();
    let nobody = get(&u.fx, "/hf/api/whoami-v2", None).await;
    assert_eq!(nobody.status, StatusCode::UNAUTHORIZED);
    assert_eq!(nobody.code(), "Unauthorized");
    let v = get(&u.fx, "/hf/api/whoami-v2", Some(&u.ada)).await.json();
    assert_eq!(v["type"], "user");
    assert_eq!(v["id"], u.ada_id.to_string());
    assert_eq!(v["name"], "ada");
    assert_eq!(v["isPro"], false);
    assert!(v["email"].is_string());
    assert_eq!(v["orgs"][0]["name"], "acme");
    assert_eq!(v["orgs"][0]["roleInOrg"], "admin");
    assert_eq!(v["auth"]["type"], "access_token");
    assert_eq!(v["auth"]["accessToken"]["role"], "write");
    assert_date(&v["auth"]["accessToken"]["createdAt"]);
    let read = token_with(&u.fx, u.ada_id, &["models:read"], &[]).await;
    let read_v = get(&u.fx, "/hf/api/whoami-v2", Some(&read)).await.json();
    assert_eq!(read_v["auth"]["accessToken"]["role"], "read");
    assert_eq!(read_v["auth"]["accessToken"]["displayName"], "limited");
}

#[tokio::test]
async fn whoami_for_a_session_has_no_access_token_part() {
    let fx = fixture().await;
    let cookie = signed_in_cookie(&fx).await;
    let reply = hf(
        &fx,
        Method::GET,
        "/hf/api/whoami-v2",
        None,
        &[("cookie", cookie.as_str())],
        "",
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    let v = reply.json();
    assert_eq!(v["name"], "ada");
    assert!(v.get("auth").is_none());
    let account_of = account_id(&fx, "ada").await;
    assert_eq!(v["id"], account_of.to_string());
}
