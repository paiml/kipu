// SPDX-License-Identifier: Apache-2.0
//! The search index is kept in step with the default branch: pushes, the card editor, purges,
//! and the start-up catch-up. Every test goes through the real router, except the catch-up
//! scenarios, which write revisions straight to the store to leave the index behind.

use axum::http::StatusCode;
use kipu_core::wire::CommitResult;
use kipu_core::{Digest, EntityId};
use kipu_meta::{Audience, CommitRequest, EntryRow, FoundModel, ModelFilter, ModelSort};
use serde_json::json;

use crate::auth_tests::make_token;
use crate::browser_tests::{browser, post_form};
use crate::config::DEFAULT_STORAGE;
use crate::model_index::catch_up;
use crate::tests::Fixture;
use crate::transfer_tests::{
    ada, api, call, commit, commit_body, create, manifest, upload, FAR_FUTURE,
};

const MAIN: &str = "refs/heads/main";
const EDIT: &str = "/models/ada/m/edit";
const PURGE: &str = "/api/v1/models/ada/m/purge";
const ADMIN: [&str; 3] = ["models:admin", "models:read", "models:write"];

/// A card whose words are the ones a test searches for.
fn card(task: &str, body: &str) -> String {
    format!("---\npipeline_tag: {task}\ntags:\n- Shared\n---\n# Tiny\n\n{body}\n")
}

/// Upload `files` to `ada/{name}` and commit them on top of `parent` on `ref_name`.
async fn push_to(
    fx: &Fixture,
    token: &str,
    who: EntityId,
    (name, ref_name): (&str, &str),
    files: &[(&str, &[u8])],
    parent: Option<Digest>,
) -> Digest {
    for (_, data) in files {
        assert_eq!(upload(fx, token, name, data).await, StatusCode::CREATED);
    }
    let m = manifest(who, files, parent.into_iter().collect());
    let mut body = commit_body(&m, parent);
    body["ref"] = json!(ref_name);
    let (status, value) = commit(fx, token, name, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

/// Create `ada/m` public with a card, then push it to `main`. Returns the revision.
async fn publish_card(fx: &Fixture, token: &str, who: EntityId, text: &str) -> Digest {
    assert_eq!(create(fx, token, "m", "public").await, StatusCode::CREATED);
    push_to(
        fx,
        token,
        who,
        ("m", MAIN),
        &[("README.md", text.as_bytes())],
        None,
    )
    .await
}

/// Every model the store finds for `text`, for an administrator.
async fn found(fx: &Fixture, text: &str) -> Vec<FoundModel> {
    let audience = Audience {
        everything: true,
        ..Audience::default()
    };
    let filter = ModelFilter {
        text: text.to_owned(),
        ..ModelFilter::default()
    };
    fx.state
        .meta
        .find_models(
            &audience,
            &filter,
            ModelSort::Updated,
            kipu_meta::ModelStart::Skip(0),
            30,
        )
        .await
        .unwrap()
        .models
}

/// The `namespace/name` of every model found for `text`.
async fn names(fx: &Fixture, text: &str) -> Vec<String> {
    found(fx, text)
        .await
        .iter()
        .map(|model| format!("{}/{}", model.repo.namespace, model.repo.name))
        .collect()
}

#[tokio::test]
async fn a_push_makes_the_card_words_findable() {
    let (fx, token, id) = ada().await;
    let text = card("text-generation", "Quokka notes.");
    publish_card(&fx, &token, id, &text).await;
    assert_eq!(names(&fx, "quokka").await, ["ada/m"]);
    assert_eq!(names(&fx, "text generation").await, ["ada/m"]);
    assert_eq!(names(&fx, "shared").await, ["ada/m"]);
    assert_eq!(names(&fx, "wombat").await, Vec::<String>::new());
}

#[tokio::test]
async fn a_second_push_replaces_the_words() {
    let (fx, token, id) = ada().await;
    let first = publish_card(&fx, &token, id, &card("text-generation", "Quokka notes.")).await;
    let second = card("text-generation", "Lemur notes.");
    push_to(
        &fx,
        &token,
        id,
        ("m", MAIN),
        &[("README.md", second.as_bytes())],
        Some(first),
    )
    .await;
    assert_eq!(names(&fx, "quokka").await, Vec::<String>::new());
    assert_eq!(names(&fx, "lemur").await, ["ada/m"]);
}

#[tokio::test]
async fn a_push_to_another_branch_changes_nothing() {
    let (fx, token, id) = ada().await;
    publish_card(&fx, &token, id, &card("text-generation", "Quokka notes.")).await;
    let other = card("text-generation", "Otter notes.");
    push_to(
        &fx,
        &token,
        id,
        ("m", "refs/heads/dev"),
        &[("README.md", other.as_bytes())],
        None,
    )
    .await;
    assert_eq!(names(&fx, "otter").await, Vec::<String>::new());
    assert_eq!(names(&fx, "quokka").await, ["ada/m"]);
}

#[tokio::test]
async fn the_card_editor_replaces_the_words() {
    let (fx, token, id) = ada().await;
    let first = publish_card(&fx, &token, id, &card("text-generation", "Quokka notes.")).await;
    let owner = browser(&fx, "ada").await;
    let head = first.to_string();
    let fields = [
        ("mode", "form"),
        ("expected_head", head.as_str()),
        ("message", "edit"),
        ("action", "save"),
        ("body", "# Tiny\n\nAardvark notes.\n"),
    ];
    let (status, _, _) = post_form(&fx, &owner, EDIT, &fields).await;
    assert!(status.is_redirection(), "{status}");
    assert_eq!(names(&fx, "quokka").await, Vec::<String>::new());
    assert_eq!(names(&fx, "aardvark").await, ["ada/m"]);
}

#[tokio::test]
async fn purging_the_readme_removes_its_words() {
    let (fx, _, id) = ada().await;
    let admin = make_token(&fx, &id.to_string(), &ADMIN, FAR_FUTURE).await;
    publish_card(&fx, &admin, id, &card("text-generation", "Quokka notes.")).await;
    let body = json!({"path": "README.md", "reason": "test", "confirm": true});
    let (status, value) = call(&fx, api("POST", PURGE, Some(&admin), Some(&body))).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(names(&fx, "quokka").await, Vec::<String>::new());
    assert_eq!(names(&fx, "shared").await, Vec::<String>::new());
    assert_eq!(names(&fx, "ada").await, ["ada/m"]);
}

#[tokio::test]
async fn a_broken_front_matter_still_indexes_the_text() {
    let (fx, token, id) = ada().await;
    let text = "---\ntags: [unclosed\n---\n# Tiny\n\nPangolin notes.\n";
    publish_card(&fx, &token, id, text).await;
    assert_eq!(names(&fx, "pangolin").await, ["ada/m"]);
}

/// Write a revision of `ada/{name}` to the store directly, as an instance that was upgraded
/// would hold it: the revision exists but nothing indexed it.
async fn commit_without_index(fx: &Fixture, who: EntityId, name: &str, files: &[(&str, &[u8])]) {
    let repo = fx.state.meta.get_repo("ada", name).await.unwrap().unwrap();
    let m = manifest(who, files, Vec::new());
    let bytes = m.to_canonical_bytes().unwrap();
    let entries = m
        .entries
        .iter()
        .map(|e| EntryRow {
            path: e.path.clone(),
            blake3: e.blake3,
            size: e.size,
            mode: "file".to_owned(),
        })
        .collect();
    let request = CommitRequest {
        repo_id: repo.id,
        ref_name: MAIN.to_owned(),
        expected_head: None,
        revision_id: Digest::blake3_of(&bytes),
        manifest_bytes: bytes,
        author: who,
        created_at: m.created_at.clone(),
        entries,
        signatures: Vec::new(),
    };
    fx.state.meta.commit_revision(request).await.unwrap();
}

#[tokio::test]
async fn catch_up_fills_an_instance_whose_index_rows_were_removed() {
    let (fx, token, id) = ada().await;
    assert_eq!(
        create(&fx, &token, "m", "public").await,
        StatusCode::CREATED
    );
    let text = card("text-generation", "Quokka notes.");
    assert_eq!(
        upload(&fx, &token, "m", text.as_bytes()).await,
        StatusCode::CREATED
    );
    commit_without_index(&fx, id, "m", &[("README.md", text.as_bytes())]).await;
    assert_eq!(names(&fx, "quokka").await, Vec::<String>::new());
    catch_up(&fx.state).await;
    assert_eq!(names(&fx, "quokka").await, ["ada/m"]);
}

#[tokio::test]
async fn catch_up_survives_a_repository_whose_card_bytes_are_missing() {
    let (fx, token, id) = ada().await;
    let text = card("text-generation", "Quokka notes.");
    assert_eq!(
        create(&fx, &token, "m", "public").await,
        StatusCode::CREATED
    );
    assert_eq!(
        upload(&fx, &token, "m", text.as_bytes()).await,
        StatusCode::CREATED
    );
    commit_without_index(&fx, id, "m", &[("README.md", text.as_bytes())]).await;
    assert_eq!(
        create(&fx, &token, "gone", "public").await,
        StatusCode::CREATED
    );
    let lost = card("text-generation", "Lemur notes.");
    assert_eq!(
        upload(&fx, &token, "gone", lost.as_bytes()).await,
        StatusCode::CREATED
    );
    fx.state
        .blobs
        .get(DEFAULT_STORAGE)
        .unwrap()
        .delete(&Digest::blake3_of(lost.as_bytes()))
        .await
        .unwrap();
    commit_without_index(&fx, id, "gone", &[("README.md", lost.as_bytes())]).await;
    catch_up(&fx.state).await;
    assert_eq!(names(&fx, "quokka").await, ["ada/m"]);
    let gone = found(&fx, "gone").await;
    assert_eq!(gone.len(), 1);
    assert!(gone[0].head.is_some());
    assert_eq!(names(&fx, "lemur").await, Vec::<String>::new());
}
