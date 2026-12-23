// SPDX-License-Identifier: Apache-2.0
//! Tests of the card editor pages, through the real router: who may open and save, what a save
//! stores, the refusals, the editing conflict, the preview button and the size limit.

use axum::http::StatusCode;
use kipu_core::wire::{CommitInfo, CommitResult, CommitsResponse, TreeEntry, TreeResponse};
use kipu_core::{Digest, EntityId};

use crate::access_tests::{account, put_access, set_visibility};
use crate::auth_tests::{get_with, make_token};
use crate::browser_tests::{browser, page, post_form, post_with_csrf, Browser};
use crate::card_data::MAX_CARD_BYTES;
use crate::tests::{send, text_of, Fixture, HTML};
use crate::transfer_tests::{
    ada, api, call, commit, commit_body, create, manifest, upload, FAR_FUTURE,
};

const CARD: &str = "---\nlicense: mit\n---\n# Tiny model\n\nSome **bold** text.\n";
const RICH: &str = "---\n# keep this comment\nlicense: mit\nlanguage: en\nmodel-index:\n- name: tiny\n  results: []\n---\n# Tiny model\n\nSome **bold** text.\n";
const BODY: &str = "# Tiny model\n\nSome **bold** text.\n";
const WEIGHTS: &[u8] = b"0123";
const EDIT: &str = "/models/ada/m/edit";
const MODEL: &str = "/models/ada/m";
const MODEL_API: &str = "/api/v1/models/ada/m";
const LINE: &str = "lorem ipsum dolor sit amet consectetur\n";
const CONFLICT_BANNER: &str =
    "Someone else changed this model while you were editing. Copy your text, then reload the page.";
const ADMIN_SCOPES: [&str; 3] = ["models:admin", "models:read", "models:write"];
const FORM_FIELDS: [&str; 10] = [
    "base_model",
    "datasets",
    "language",
    "library_name",
    "license",
    "license_link",
    "license_name",
    "metrics",
    "pipeline_tag",
    "tags",
];

/// The name and value of every field of a post.
type Fields = Vec<(&'static str, String)>;

/// Publish `files` to `m` with `visibility` as `who`. Returns the revision.
async fn card_model(
    fx: &Fixture,
    token: &str,
    who: EntityId,
    visibility: &str,
    files: &[(&str, &[u8])],
) -> Digest {
    assert_eq!(
        create(fx, token, "m", visibility).await,
        StatusCode::CREATED
    );
    publish(fx, token, who, files, None).await
}

/// Upload `files` and commit them on top of `parent`. Returns the new revision.
async fn publish(
    fx: &Fixture,
    token: &str,
    who: EntityId,
    files: &[(&str, &[u8])],
    parent: Option<Digest>,
) -> Digest {
    for (_, data) in files {
        assert_eq!(upload(fx, token, "m", data).await, StatusCode::CREATED);
    }
    let m = manifest(who, files, parent.into_iter().collect());
    let (status, value) = commit(fx, token, "m", &commit_body(&m, parent)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

/// A public `ada/m` with the card and one other file. Returns its revision.
async fn with_card(fx: &Fixture, token: &str, who: EntityId) -> Digest {
    let files: [(&str, &[u8]); 2] = [("README.md", CARD.as_bytes()), ("weights.bin", WEIGHTS)];
    card_model(fx, token, who, "public", &files).await
}

/// The revision at the head of `ada/m`, if it has one.
async fn head_of(fx: &Fixture, token: &str) -> Option<Digest> {
    let (_, value) = call(fx, api("GET", MODEL_API, Some(token), None)).await;
    serde_json::from_value(value["head"].clone()).ok().flatten()
}

/// The commits of `ada/m`, newest first.
async fn history(fx: &Fixture, token: &str) -> Vec<CommitInfo> {
    let path = format!("{MODEL_API}/commits");
    let (_, value) = call(fx, api("GET", &path, Some(token), None)).await;
    serde_json::from_value::<CommitsResponse>(value)
        .unwrap()
        .commits
}

/// The text of `path` at the head of `ada/m`.
async fn stored(fx: &Fixture, token: &str, path: &str) -> String {
    let uri = format!("/models/ada/m/resolve/main/{path}");
    let response = send(&fx.app, api("GET", &uri, Some(token), None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    text_of(response).await
}

/// The entries of `revision` of `ada/m`.
async fn tree(fx: &Fixture, token: &str, revision: Digest) -> Vec<TreeEntry> {
    let path = format!("{MODEL_API}/tree/{revision}");
    let (_, value) = call(fx, api("GET", &path, Some(token), None)).await;
    serde_json::from_value::<TreeResponse>(value)
        .unwrap()
        .entries
}

/// The digest of the file `path` among `entries`.
fn digest_at(entries: &[TreeEntry], path: &str) -> Option<Digest> {
    entries
        .iter()
        .find(|entry| entry.path == path)
        .map(|entry| entry.blake3)
}

/// The text of a revision as the editor's expected head: empty for an empty model.
fn head_text(revision: Option<Digest>) -> String {
    revision.map(|d| d.to_string()).unwrap_or_default()
}

/// Every field of a form-mode post: the body and the message as given, the others empty.
fn form_fields(expected: Option<Digest>, message: &str, body: &str) -> Fields {
    let mut fields: Fields = vec![
        ("mode", "form".to_owned()),
        ("expected_head", head_text(expected)),
        ("message", message.to_owned()),
        ("action", "save".to_owned()),
        ("body", body.to_owned()),
    ];
    fields.extend(FORM_FIELDS.iter().map(|name| (*name, String::new())));
    fields
}

/// The fields of a source-mode post.
fn source_fields(expected: Option<Digest>, message: &str, text: &str) -> Fields {
    vec![
        ("mode", "source".to_owned()),
        ("expected_head", head_text(expected)),
        ("message", message.to_owned()),
        ("action", "save".to_owned()),
        ("text", text.to_owned()),
    ]
}

/// Replace the value of `key` in `fields`.
fn set(fields: &mut Fields, key: &str, value: &str) {
    if let Some(slot) = fields.iter_mut().find(|(name, _)| *name == key) {
        slot.1 = value.to_owned();
    }
}

fn pairs(fields: &Fields) -> Vec<(&str, &str)> {
    fields
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect()
}

/// Post `fields` to the editor of `ada/m` in `session`: the status, the `Location` and the body.
async fn save(fx: &Fixture, session: &Browser, fields: &Fields) -> (StatusCode, String, String) {
    post_form(fx, session, EDIT, &pairs(fields)).await
}

/// A card of exactly `bytes` bytes: front matter, a heading, whole lines and then a run of `x`.
fn card_of_size(bytes: usize) -> String {
    let mut text = String::from("---\nlicense: mit\n---\n# Big\n\n");
    while text.len() + LINE.len() <= bytes {
        text.push_str(LINE);
    }
    let rest = bytes - text.len();
    text.push_str(&"x".repeat(rest));
    text
}

#[tokio::test]
async fn the_editor_opens_for_owners_and_writers_only() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let anonymous = send(&fx.app, get_with(EDIT, None, Some(HTML))).await;
    assert!(anonymous.status().is_redirection());
    let owner = browser(&fx, "ada").await;
    assert_eq!(page(&fx, &owner, EDIT).await.0, StatusCode::OK);
    account(&fx, "carol").await;
    let carol = browser(&fx, "carol").await;
    let admin = make_token(&fx, &id.to_string(), &ADMIN_SCOPES, FAR_FUTURE).await;
    let fields = form_fields(Some(old), "", BODY);
    assert_eq!(page(&fx, &carol, EDIT).await.0, StatusCode::FORBIDDEN);
    assert_eq!(save(&fx, &carol, &fields).await.0, StatusCode::FORBIDDEN);
    put_access(&fx, &admin, ("ada", "m"), ("account", "carol"), "read").await;
    assert_eq!(page(&fx, &carol, EDIT).await.0, StatusCode::FORBIDDEN);
    assert_eq!(save(&fx, &carol, &fields).await.0, StatusCode::FORBIDDEN);
    put_access(&fx, &admin, ("ada", "m"), ("account", "carol"), "write").await;
    assert_eq!(page(&fx, &carol, EDIT).await.0, StatusCode::OK);
    assert_eq!(save(&fx, &carol, &fields).await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_private_model_is_absent_to_strangers() {
    let (fx, token, id) = ada().await;
    let files: [(&str, &[u8]); 1] = [("README.md", CARD.as_bytes())];
    let old = card_model(&fx, &token, id, "private", &files).await;
    account(&fx, "carol").await;
    let carol = browser(&fx, "carol").await;
    let fields = form_fields(Some(old), "", BODY);
    assert_eq!(page(&fx, &carol, EDIT).await.0, StatusCode::NOT_FOUND);
    assert_eq!(save(&fx, &carol, &fields).await.0, StatusCode::NOT_FOUND);
    assert_eq!(head_of(&fx, &token).await, Some(old));
}

#[tokio::test]
async fn a_view_only_model_shows_its_card_but_only_its_owner_saves() {
    let (fx, token, id) = ada().await;
    let files: [(&str, &[u8]); 1] = [("README.md", CARD.as_bytes())];
    let old = card_model(&fx, &token, id, "private", &files).await;
    let admin = make_token(&fx, &id.to_string(), &ADMIN_SCOPES, FAR_FUTURE).await;
    let visibility = set_visibility(&fx, &admin, ("ada", "m"), "view_only").await;
    assert_eq!(visibility, StatusCode::OK);
    account(&fx, "carol").await;
    let carol = browser(&fx, "carol").await;
    let fields = form_fields(Some(old), "", BODY);
    assert_eq!(page(&fx, &carol, EDIT).await.0, StatusCode::FORBIDDEN);
    assert_eq!(save(&fx, &carol, &fields).await.0, StatusCode::FORBIDDEN);
    let owner = browser(&fx, "ada").await;
    assert_eq!(save(&fx, &owner, &fields).await.0, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_form_save_changes_one_field_and_keeps_the_rest_of_the_file() {
    let (fx, token, id) = ada().await;
    let files: [(&str, &[u8]); 2] = [("README.md", RICH.as_bytes()), ("weights.bin", WEIGHTS)];
    let old = card_model(&fx, &token, id, "public", &files).await;
    let weights = digest_at(&tree(&fx, &token, old).await, "weights.bin");
    let session = browser(&fx, "ada").await;
    let mut fields = form_fields(Some(old), "", "# Tiny model\n\nSome **bold** text.\n");
    set(&mut fields, "license", "apache-2.0");
    set(&mut fields, "language", "en");
    assert_eq!(save(&fx, &session, &fields).await.0, StatusCode::SEE_OTHER);
    assert_eq!(
        stored(&fx, &token, "README.md").await,
        RICH.replace("license: mit", "license: apache-2.0")
    );
    let new = head_of(&fx, &token).await.unwrap();
    assert_eq!(
        digest_at(&tree(&fx, &token, new).await, "weights.bin"),
        weights
    );
}

#[tokio::test]
async fn source_mode_stores_the_text_as_typed() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let text = "---\n# typed by hand\nlicense: apache-2.0\n---\n# Typed\n\nText.\n";
    let fields = source_fields(Some(old), "Edit by hand", text);
    let (status, location, _) = save(&fx, &session, &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, MODEL);
    assert_eq!(stored(&fx, &token, "README.md").await, text);
    assert_eq!(history(&fx, &token).await[0].message, "Edit by hand");
}

#[tokio::test]
async fn the_first_card_of_an_empty_model_is_created() {
    let (fx, token, id) = ada().await;
    assert_eq!(
        create(&fx, &token, "m", "public").await,
        StatusCode::CREATED
    );
    let session = browser(&fx, "ada").await;
    assert_eq!(page(&fx, &session, EDIT).await.0, StatusCode::OK);
    let mut fields = form_fields(None, "", "# First\n");
    set(&mut fields, "license", "mit");
    let (status, location, _) = save(&fx, &session, &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, MODEL);
    let text = stored(&fx, &token, "README.md").await;
    assert!(
        text.contains("license: mit") && text.contains("# First"),
        "{text}"
    );
    let log = history(&fx, &token).await;
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].message, "Create README.md");
    assert_eq!(log[0].parents, Vec::<Digest>::new());
    assert_eq!(log[0].author, id.to_string());
}

#[tokio::test]
async fn a_readme_added_to_a_model_that_has_none_keeps_the_other_files() {
    let (fx, token, id) = ada().await;
    let files: [(&str, &[u8]); 1] = [("weights.bin", WEIGHTS)];
    let old = card_model(&fx, &token, id, "public", &files).await;
    let session = browser(&fx, "ada").await;
    assert_eq!(page(&fx, &session, EDIT).await.0, StatusCode::OK);
    let mut fields = form_fields(Some(old), "", "# Added\n");
    set(&mut fields, "license", "mit");
    assert_eq!(save(&fx, &session, &fields).await.0, StatusCode::SEE_OTHER);
    let new = head_of(&fx, &token).await.unwrap();
    assert!(stored(&fx, &token, "README.md").await.contains("# Added"));
    let entries = tree(&fx, &token, new).await;
    assert_eq!(
        digest_at(&entries, "weights.bin"),
        digest_at(&tree(&fx, &token, old).await, "weights.bin")
    );
    let log = history(&fx, &token).await;
    assert_eq!(log[0].message, "Create README.md");
    assert_eq!(log[0].parents, vec![old]);
}

#[tokio::test]
async fn the_new_revision_has_the_author_message_and_parent() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let mut fields = form_fields(Some(old), "Fix the license", BODY);
    set(&mut fields, "license", "apache-2.0");
    assert_eq!(save(&fx, &session, &fields).await.0, StatusCode::SEE_OTHER);
    let log = history(&fx, &token).await;
    assert_eq!(log[0].message, "Fix the license");
    assert_eq!(log[0].author, id.to_string());
    assert_eq!(log[0].parents, vec![old]);
    assert_eq!(head_of(&fx, &token).await, Some(log[0].revision));
    let mut again = form_fields(Some(log[0].revision), "", BODY);
    set(&mut again, "license", "mit");
    assert_eq!(save(&fx, &session, &again).await.0, StatusCode::SEE_OTHER);
    assert_eq!(history(&fx, &token).await[0].message, "Update README.md");
}

#[tokio::test]
async fn saving_without_a_change_makes_no_revision() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let commits = history(&fx, &token).await.len();
    let mut fields = form_fields(Some(old), "", BODY);
    set(&mut fields, "license", "mit");
    let (status, location, _) = save(&fx, &session, &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, MODEL);
    let text_only = source_fields(Some(old), "", CARD);
    assert_eq!(
        save(&fx, &session, &text_only).await.0,
        StatusCode::SEE_OTHER
    );
    assert_eq!(head_of(&fx, &token).await, Some(old));
    assert_eq!(history(&fx, &token).await.len(), commits);
}

#[tokio::test]
async fn a_second_editor_gets_a_conflict_and_nothing_is_overwritten() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let first = browser(&fx, "ada").await;
    let second = browser(&fx, "ada").await;
    let mut license = form_fields(Some(old), "", BODY);
    set(&mut license, "license", "apache-2.0");
    assert_eq!(save(&fx, &first, &license).await.0, StatusCode::SEE_OTHER);
    let moved = head_of(&fx, &token).await;
    let mut late = form_fields(Some(old), "", "# Second editor\n");
    set(&mut late, "license", "mit");
    let (status, _, html) = save(&fx, &second, &late).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(html.contains(CONFLICT_BANNER), "{html}");
    assert!(html.contains("# Second editor"), "typed text was lost");
    assert!(html.contains(&format!("name=\"expected_head\" value=\"{old}\"")));
    assert_eq!(head_of(&fx, &token).await, moved);
    let text = stored(&fx, &token, "README.md").await;
    assert!(text.contains("license: apache-2.0") && text.contains("Some **bold** text."));
}

#[tokio::test]
async fn refused_values_answer_422_with_everything_typed() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let mut fields = form_fields(Some(old), "", "Keep this text\n");
    set(&mut fields, "license", "bad license!");
    set(&mut fields, "tags", "keep-me");
    let (status, _, html) = save(&fx, &session, &fields).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    for typed in ["Keep this text", "keep-me", "bad license!"] {
        assert!(html.contains(typed), "{typed} was lost: {html}");
    }
    let broken = source_fields(
        Some(old),
        "",
        "---\nlicense: [unclosed\n---\n# Typed text\n",
    );
    let (status, _, html) = save(&fx, &session, &broken).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("# Typed text"), "{html}");
    assert_eq!(head_of(&fx, &token).await, Some(old));
}

#[tokio::test]
async fn a_save_with_a_wrong_csrf_value_is_refused() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let fields = form_fields(Some(old), "", BODY);
    let (status, _, _) =
        post_with_csrf(&fx, &session, EDIT, &pairs(&fields), Some("not-the-value")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(head_of(&fx, &token).await, Some(old));
}

#[tokio::test]
async fn the_preview_button_renders_the_draft_and_stores_nothing() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let commits = history(&fx, &token).await.len();
    let mut fields = form_fields(Some(old), "", "# Changed\n\nNew text.\n");
    set(&mut fields, "action", "preview");
    let (status, _, html) = save(&fx, &session, &fields).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("id=\"card-preview\""), "{html}");
    assert!(html.contains("<h1>Changed</h1>"), "{html}");
    assert_eq!(head_of(&fx, &token).await, Some(old));
    assert_eq!(history(&fx, &token).await.len(), commits);
}

#[tokio::test]
async fn a_card_just_under_one_mebibyte_saves_and_one_over_is_refused() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let max = usize::try_from(MAX_CARD_BYTES).unwrap();
    let near = card_of_size(max - 1000);
    let (status, _, _) = save(&fx, &session, &source_fields(Some(old), "", &near)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(stored(&fx, &token, "README.md").await.len(), max - 1000);
    let head = head_of(&fx, &token).await;
    let over = card_of_size(max + 1);
    let (status, _, _) = save(&fx, &session, &source_fields(head, "", &over)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut body_over = form_fields(head, "", &over);
    set(&mut body_over, "license", "mit");
    let (status, _, _) = save(&fx, &session, &body_over).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(head_of(&fx, &token).await, head);
}

#[tokio::test]
async fn browser_line_endings_are_stored_as_lf() {
    let (fx, token, id) = ada().await;
    let old = with_card(&fx, &token, id).await;
    let session = browser(&fx, "ada").await;
    let text = "---\r\nlicense: apache-2.0\r\n---\r\n# Typed\r\n\r\nText.\r\n";
    let source = source_fields(Some(old), "", text);
    assert_eq!(save(&fx, &session, &source).await.0, StatusCode::SEE_OTHER);
    let stored_text = stored(&fx, &token, "README.md").await;
    assert_eq!(
        stored_text,
        "---\nlicense: apache-2.0\n---\n# Typed\n\nText.\n"
    );
    let head = head_of(&fx, &token).await;
    let mut form = form_fields(head, "", "# Form\r\n\r\nBody.\r\n");
    set(&mut form, "license", "mit");
    assert_eq!(save(&fx, &session, &form).await.0, StatusCode::SEE_OTHER);
    let text = stored(&fx, &token, "README.md").await;
    assert!(!text.contains('\r'), "{text:?}");
    assert!(text.ends_with("# Form\n\nBody.\n"), "{text:?}");
}
