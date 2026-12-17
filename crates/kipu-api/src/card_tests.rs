// SPDX-License-Identifier: Apache-2.0
//! The model page: the rendered card, its metadata rail, derived metadata, sanitizing, link
//! resolution and revision selection, through the real router.

use axum::http::StatusCode;
use kipu_core::wire::CommitResult;
use kipu_core::{Digest, EntityId};

use crate::tests::{text_of, Fixture};
use crate::transfer_tests::{ada, commit, commit_body, create, manifest, upload};
use axum::body::Body;
use axum::http::Request;

const CARD: &str = "---\nlicense: apache-2.0\npipeline_tag: text-generation\nlibrary_name: aprender\n\
tags: [demo, small]\nbase_model: [ada/parent, acme/elsewhere]\n---\n# Tiny model\n\nSome **bold** text.\n\n\
![diagram](docs/arch.png)\n\n[notes](./NOTES.md)\n";

/// Create `name`, upload every file and commit them. Returns the revision.
pub(crate) async fn push_files(
    fx: &Fixture,
    token: &str,
    who: EntityId,
    name: &str,
    files: &[(&str, &[u8])],
    parents: Vec<Digest>,
) -> Digest {
    if parents.is_empty() {
        assert_eq!(create(fx, token, name, "public").await, StatusCode::CREATED);
    }
    for (_, data) in files {
        assert_eq!(upload(fx, token, name, data).await, StatusCode::CREATED);
    }
    let head = parents.first().copied();
    let m = manifest(who, files, parents);
    let (status, value) = commit(fx, token, name, &commit_body(&m, head)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

pub(crate) async fn page(fx: &Fixture, path: &str) -> (StatusCode, String) {
    let request = Request::builder()
        .uri(path)
        .header("accept", "text/html")
        .body(Body::empty())
        .unwrap();
    let response = crate::tests::send(&fx.app, request).await;
    let status = response.status();
    (status, text_of(response).await)
}

#[tokio::test]
async fn the_card_is_rendered_with_its_metadata_beside_it() {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "m",
        &[("README.md", CARD.as_bytes())],
        Vec::new(),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("<h1>Tiny model</h1>"), "{html}");
    assert!(html.contains("<strong>bold</strong>"));
    assert!(html.contains("apache-2.0"));
    assert!(html.contains("text-generation"));
    assert!(html.contains("aprender"));
    assert!(html.contains("small"));
}

#[tokio::test]
async fn relative_links_and_images_resolve_to_the_revision_being_shown() {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "r",
        &[("README.md", CARD.as_bytes())],
        Vec::new(),
    )
    .await;
    let (_, html) = page(&fx, "/models/ada/r").await;
    assert!(
        html.contains("/models/ada/r/resolve/main/docs/arch.png"),
        "{html}"
    );
    assert!(html.contains("/models/ada/r/resolve/main/NOTES.md"));
}

#[tokio::test]
async fn unsafe_markup_in_a_card_is_removed() {
    let (fx, token, id) = ada().await;
    let evil = "# T\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(2)>\n\n[go](javascript:alert(3))\n";
    push_files(
        &fx,
        &token,
        id,
        "x",
        &[("README.md", evil.as_bytes())],
        Vec::new(),
    )
    .await;
    let (_, html) = page(&fx, "/models/ada/x").await;
    assert!(!html.contains("alert(1)"), "{html}");
    assert!(!html.contains("onerror"));
    assert!(!html.contains("javascript:"));
}

#[tokio::test]
async fn a_missing_card_and_an_oversized_card_are_explained() {
    let (fx, token, id) = ada().await;
    push_files(&fx, &token, id, "none", &[("a.txt", b"x")], Vec::new()).await;
    let (_, html) = page(&fx, "/models/ada/none").await;
    assert!(html.contains("No model card yet"));
    let big = vec![b'a'; 1024 * 1024 + 1];
    push_files(&fx, &token, id, "big", &[("README.md", &big)], Vec::new()).await;
    let (_, html) = page(&fx, "/models/ada/big").await;
    assert!(html.contains("too large"), "{html}");
}

#[tokio::test]
async fn derived_metadata_comes_from_the_files_not_the_card() {
    let (fx, token, id) = ada().await;
    let header = br#"{"w":{"dtype":"F32","shape":[2,3],"data_offsets":[0,24]},"b":{"dtype":"BF16","shape":[4],"data_offsets":[24,32]}}"#;
    let mut safetensors = (header.len() as u64).to_le_bytes().to_vec();
    safetensors.extend_from_slice(header);
    safetensors.extend_from_slice(&[0u8; 32]);
    let card = b"---\nlicense: mit\n---\nhello\n";
    let files: [(&str, &[u8]); 3] = [
        ("README.md", card),
        ("model.safetensors", &safetensors),
        ("old.pkl", b"pickle"),
    ];
    push_files(&fx, &token, id, "d", &files, Vec::new()).await;
    let (_, html) = page(&fx, "/models/ada/d").await;
    assert!(html.contains("safetensors"), "{html}");
    assert!(html.contains("Runs code when loaded"));
    assert!(html.contains("BF16") && html.contains("F32"));
    assert!(html.contains("10"), "ten parameters");
}

#[tokio::test]
async fn base_models_link_only_when_they_are_visible_models_here() {
    let (fx, token, id) = ada().await;
    push_files(&fx, &token, id, "parent", &[("a.txt", b"x")], Vec::new()).await;
    push_files(
        &fx,
        &token,
        id,
        "child",
        &[("README.md", CARD.as_bytes())],
        Vec::new(),
    )
    .await;
    let (_, html) = page(&fx, "/models/ada/child").await;
    assert!(html.contains("href=\"/models/ada/parent\""), "{html}");
    assert!(html.contains("acme/elsewhere"));
    assert!(!html.contains("href=\"/acme/elsewhere\""));
}

#[tokio::test]
async fn an_older_revision_shows_that_revisions_card() {
    let (fx, token, id) = ada().await;
    let first = push_files(
        &fx,
        &token,
        id,
        "h",
        &[("README.md", b"# First card\n")],
        Vec::new(),
    )
    .await;
    push_files(
        &fx,
        &token,
        id,
        "h",
        &[("README.md", b"# Second card\n")],
        vec![first],
    )
    .await;
    let (_, now) = page(&fx, "/models/ada/h").await;
    assert!(now.contains("Second card"));
    let (status, old) = page(&fx, &format!("/models/ada/h?revision={first}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(old.contains("First card") && !old.contains("Second card"));
    assert!(
        old.contains("?revision="),
        "tab links carry the pinned revision"
    );
    let (missing, _) = page(&fx, "/models/ada/h?revision=no-such-branch").await;
    assert_eq!(missing, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn bad_front_matter_never_blocks_the_page() {
    let (fx, token, id) = ada().await;
    let card = "---\nlicense: [unclosed\n---\n# Still here\n";
    push_files(
        &fx,
        &token,
        id,
        "bad",
        &[("README.md", card.as_bytes())],
        Vec::new(),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/bad").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Still here"));
    assert!(html.contains("could not be read"));
}
