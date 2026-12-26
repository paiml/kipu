// SPDX-License-Identifier: Apache-2.0
//! The model page's `.apr` panel and provenance panel, through the real router: what is shown
//! for well-formed, broken, oversized and hostile files, the limit on how many files are read,
//! the cache, and how hidden base models and view-only models are shown.

use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use kipu_core::wire::CommitResult;
use kipu_core::{Digest, EntityId};
use serde_json::{json, Value};

use crate::auth::percent_encode;
use crate::card_tests::{page, push_files};
use crate::lifecycle_tests::{fetch, push, users_with};
use crate::tests::Fixture;
use crate::transfer_tests::{ada, commit, commit_body, create, manifest, upload};

/// Metadata of a small version 2 file, with every field the panel shows.
const META: &str = r#"{"name":"Tiny","model_type":"causal_lm","architecture":"qwen2","quantization":"Q4_K","license":"apache-2.0","param_count":1777088000,"num_layers":28,"hidden_size":1536,"max_position_embeddings":32768,"vocab_size":151936}"#;

/// A version 2 `.apr` file: a 64-byte header with `flags`, three tensors, the metadata section
/// at offset 64 and a size field that says `claimed` bytes, then `metadata`.
fn apr_with(flags: u16, claimed: u32, metadata: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; 64];
    bytes[..4].copy_from_slice(b"APR\0");
    bytes[4] = 2;
    bytes[6..8].copy_from_slice(&flags.to_le_bytes());
    bytes[8..12].copy_from_slice(&3u32.to_le_bytes());
    bytes[12..20].copy_from_slice(&64u64.to_le_bytes());
    bytes[20..24].copy_from_slice(&claimed.to_le_bytes());
    bytes.extend_from_slice(metadata);
    bytes
}

/// A version 2 `.apr` file whose size field is exact.
fn apr(flags: u16, metadata: &str) -> Vec<u8> {
    let claimed = u32::try_from(metadata.len()).unwrap();
    apr_with(flags, claimed, metadata.as_bytes())
}

/// Create `name` with `visibility`, upload the files and commit them as `who`, with the
/// provenance object if there is one. Returns the revision.
async fn push_with(
    fx: &Fixture,
    token: &str,
    who: EntityId,
    (name, visibility): (&str, &str),
    files: &[(&str, &[u8])],
    provenance: Option<Value>,
) -> Digest {
    assert_eq!(
        create(fx, token, name, visibility).await,
        StatusCode::CREATED
    );
    for (_, data) in files {
        assert_eq!(upload(fx, token, name, data).await, StatusCode::CREATED);
    }
    let mut m = manifest(who, files, Vec::new());
    m.provenance = provenance;
    let (status, value) = commit(fx, token, name, &commit_body(&m, None)).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

/// Every file named `name` under `dir`.
fn files_named(dir: &Path, name: &str, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files_named(&path, name, found);
        } else if path.file_name().and_then(|f| f.to_str()) == Some(name) {
            found.push(path);
        }
    }
}

#[tokio::test]
async fn the_header_and_metadata_of_an_apr_file_are_shown_with_its_signed_flag() {
    let (fx, token, id) = ada().await;
    let file = apr(0x08, META);
    push_files(
        &fx,
        &token,
        id,
        "m",
        &[("model.apr", file.as_slice())],
        Vec::new(),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("aria-label=\"APR files\""), "{html}");
    for shown in [
        "model.apr",
        "APR v2.0",
        "Tiny",
        "causal_lm",
        "qwen2",
        "Q4_K",
        "apache-2.0",
        "Signed inside the file; Kipu does not check it.",
    ] {
        assert!(html.contains(shown), "missing {shown}: {html}");
    }
}

#[tokio::test]
async fn a_broken_apr_file_shows_no_panel_and_no_error() {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "m",
        &[
            ("bad.apr", b"APR\0 not a header"),
            ("README.md", b"# Plain\n"),
        ],
        Vec::new(),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Plain"), "{html}");
    assert!(!html.contains("aria-label=\"APR files\""), "{html}");
    assert!(!html.contains("bad.apr"), "{html}");
}

#[tokio::test]
async fn a_file_claiming_a_huge_metadata_section_shows_its_header_only() {
    let (fx, token, id) = ada().await;
    let file = apr_with(0, 16 * 1024 * 1024, META.as_bytes());
    push_files(
        &fx,
        &token,
        id,
        "m",
        &[("huge.apr", file.as_slice())],
        Vec::new(),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("APR v2.0"), "{html}");
    assert!(!html.contains("Tiny"), "metadata must not be read: {html}");
}

#[tokio::test]
async fn the_second_view_reads_no_blob_again() {
    let (fx, token, id) = ada().await;
    let file = apr(0, META);
    push_files(
        &fx,
        &token,
        id,
        "m",
        &[("model.apr", file.as_slice())],
        Vec::new(),
    )
    .await;
    let (_, first) = page(&fx, "/models/ada/m").await;
    assert!(first.contains("Tiny"), "{first}");
    let mut blobs = Vec::new();
    files_named(&fx.data_dir(), &Digest::blake3_of(&file).hex(), &mut blobs);
    assert!(!blobs.is_empty(), "the stored blob was not found");
    for blob in &blobs {
        std::fs::write(blob, vec![0u8; file.len()]).unwrap();
    }
    let (status, second) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        second.contains("Tiny"),
        "the panel was read again: {second}"
    );
}

#[tokio::test]
async fn only_the_first_four_apr_files_are_shown() {
    let (fx, token, id) = ada().await;
    let files: Vec<(String, Vec<u8>)> = (1..=5)
        .map(|n| (format!("e{n}.apr"), apr(0, META)))
        .collect();
    let refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, data)| (path.as_str(), data.as_slice()))
        .collect();
    push_files(&fx, &token, id, "m", &refs, Vec::new()).await;
    let (status, html) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    for shown in ["e1.apr", "e2.apr", "e3.apr", "e4.apr"] {
        assert!(html.contains(shown), "missing {shown}");
    }
    assert!(!html.contains("e5.apr"), "a fifth file was read: {html}");
}

#[tokio::test]
async fn provenance_is_shown_with_base_models_linked_at_their_revision() {
    let (fx, token, id) = ada().await;
    let parent = push_with(
        &fx,
        &token,
        id,
        ("parent", "public"),
        &[("a.txt", b"x")],
        None,
    )
    .await;
    let training = format!("sha256:{}", "ab".repeat(32));
    let provenance = json!({
        "builder": "kipu-builder",
        "base_models": [format!("ada/parent@{parent}")],
        "datasets": ["open/data"],
        "training_config": training,
        "tool": {"version": 3}
    });
    push_with(
        &fx,
        &token,
        id,
        ("child", "public"),
        &[("a.txt", b"y")],
        Some(provenance),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/child").await;
    assert_eq!(status, StatusCode::OK);
    let link = format!(
        "href=\"/models/ada/parent?revision={}\"",
        percent_encode(&parent.to_string())
    );
    for shown in ["kipu-builder", "open/data", &training, "tool", &link] {
        assert!(html.contains(shown), "missing {shown}: {html}");
    }
}

#[tokio::test]
async fn a_hidden_base_model_is_plain_text_like_a_missing_one() {
    let (fx, token, id) = ada().await;
    let secret = ("secret", "private");
    push_with(&fx, &token, id, secret, &[("a.txt", b"x")], None).await;
    let provenance = Some(json!({"base_models": ["ada/secret", "ada/nothere"]}));
    let child = ("child", "public");
    push_with(&fx, &token, id, child, &[("a.txt", b"y")], provenance).await;
    let (status, html) = page(&fx, "/models/ada/child").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!html.contains("href=\"/models/ada/secret\""), "{html}");
    assert!(html.contains("<li>ada/secret</li>"), "{html}");
    assert!(html.contains("<li>ada/nothere</li>"), "{html}");
}

#[tokio::test]
async fn hostile_text_in_metadata_and_provenance_is_escaped() {
    let (fx, token, id) = ada().await;
    let hostile =
        r#"{"name":"<img src=x onerror=alert(1)>","architecture":"\"><script>x</script>"}"#;
    let file = apr(0, hostile);
    let provenance = json!({
        "builder": "<script>alert(2)</script>",
        "<b>key</b>": "<i>value</i>"
    });
    push_with(
        &fx,
        &token,
        id,
        ("m", "public"),
        &[("h.apr", file.as_slice())],
        Some(provenance),
    )
    .await;
    let (status, html) = page(&fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    for raw in ["<img src=x", "<script>", "<b>key", "<i>value"] {
        assert!(!html.contains(raw), "unescaped {raw}: {html}");
    }
    assert!(html.contains("&lt;img src=x"), "{html}");
    assert!(html.contains("&lt;script&gt;alert(2)"), "{html}");
}

#[tokio::test]
async fn a_view_only_model_shows_the_panel_but_not_the_bytes() {
    let u = users_with(|_| {}).await;
    let file = apr(0, META);
    push(
        &u,
        "m",
        "view_only",
        &[
            ("weights.apr", file.as_slice()),
            ("README.md", b"# Shown\n"),
        ],
    )
    .await;
    let (status, html) = page(&u.fx, "/models/ada/m").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("weights.apr") && html.contains("Tiny"),
        "{html}"
    );
    let (download, _, body) =
        fetch(&u.fx, "/models/ada/m/resolve/main/weights.apr", None, &[]).await;
    assert_ne!(download, StatusCode::OK);
    assert!(!body.contains("causal_lm"), "{body}");
}
