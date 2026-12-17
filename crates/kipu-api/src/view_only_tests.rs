// SPDX-License-Identifier: Apache-2.0
//! Tests for View-only repositories: what readers without a grant can still fetch, and what stays
//! behind the `view-only` refusal.

use axum::http::{header, StatusCode};
use serde_json::{json, Value};

use crate::lifecycle_tests::{fetch, is_problem, push, req, users_with, Users};
use crate::view_only::image_paths;

const README: &str = "# Model\n\n![chart](img/chart.png)\n\n<img alt=\"x\" src='logo.svg'>\n\
                      ![up](../escape.png) ![abs](https://example.org/a.png) ![root](/other.png)\n";
const WEIGHTS: &[u8] = b"weights weights weights";

/// A View-only model with text files, a README that shows two images, and other files.
async fn model() -> Users {
    let u = users_with(|config| config.limits.view_only_text_bytes = 400).await;
    let big_json = format!("{{\"k\": \"{}\"}}", "x".repeat(600));
    let files: [(&str, &[u8]); 8] = [
        ("README.md", README.as_bytes()),
        ("weights.bin", WEIGHTS),
        ("notes.txt", b"small notes"),
        ("docs/CONFIG.JSON", b"{\"a\": 1}"),
        ("big.json", big_json.as_bytes()),
        ("img/chart.png", b"png-bytes"),
        ("logo.svg", b"<svg/>"),
        ("other.png", b"not in the readme"),
    ];
    push(&u, "m", "view_only", &files).await;
    u
}

fn view_only_problem(text: &str) -> bool {
    let value: Value = serde_json::from_str(text).unwrap();
    is_problem(&value, "view-only")
}

#[tokio::test]
async fn anonymous_readers_see_the_tree_and_card_but_not_the_weights() {
    let u = model().await;
    let (status, _) = req(&u.fx, "GET", "/api/v1/models/ada/m", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, tree) = req(&u.fx, "GET", "/api/v1/models/ada/m/tree/main", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(tree["entries"].as_array().unwrap().len(), 8);
    let path = "/models/ada/m/resolve/main/weights.bin";
    let (status, _, text) = fetch(&u.fx, path, None, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(view_only_problem(&text));
}

#[tokio::test]
async fn ranged_and_conditional_requests_get_the_same_refusal() {
    let u = model().await;
    let path = "/models/ada/m/resolve/main/weights.bin";
    let (_, headers, _) = fetch(&u.fx, path, Some(&u.ada), &[]).await;
    let etag = headers[header::ETAG].to_str().unwrap().to_owned();
    let requests: [&[(&str, &str)]; 3] = [
        &[("range", "bytes=0-3")],
        &[("if-none-match", etag.as_str())],
        &[("range", "bytes=0-3"), ("if-none-match", etag.as_str())],
    ];
    for extra in requests {
        let (status, _, text) = fetch(&u.fx, path, None, extra).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{extra:?}");
        assert!(view_only_problem(&text));
    }
}

#[tokio::test]
async fn a_signed_in_user_without_a_grant_is_treated_like_a_stranger() {
    let u = model().await;
    let path = "/models/ada/m/resolve/main/weights.bin";
    let (status, _, text) = fetch(&u.fx, path, Some(&u.grace), &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(view_only_problem(&text));
    let (status, _, text) = fetch(
        &u.fx,
        "/models/ada/m/resolve/main/notes.txt",
        Some(&u.grace),
        &[],
    )
    .await;
    assert_eq!((status, text.as_str()), (StatusCode::OK, "small notes"));
}

#[tokio::test]
async fn the_owner_downloads_everything_with_ranges() {
    let u = model().await;
    let path = "/models/ada/m/resolve/main/weights.bin";
    let (status, _, text) = fetch(&u.fx, path, Some(&u.ada), &[]).await;
    assert_eq!((status, text.as_bytes()), (StatusCode::OK, WEIGHTS));
    let (status, _, text) = fetch(&u.fx, path, Some(&u.ada), &[("range", "bytes=0-6")]).await;
    assert_eq!(
        (status, text.as_str()),
        (StatusCode::PARTIAL_CONTENT, "weights")
    );
}

#[tokio::test]
async fn small_text_files_are_served_as_downloads_whatever_the_case_of_the_extension() {
    let u = model().await;
    for (path, want) in [
        ("README.md", README),
        ("notes.txt", "small notes"),
        ("docs/CONFIG.JSON", "{\"a\": 1}"),
    ] {
        let url = format!("/models/ada/m/resolve/main/{path}");
        let (status, headers, text) = fetch(&u.fx, &url, None, &[]).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(text, want);
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert!(headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment"));
    }
    let (status, _, _) = fetch(
        &u.fx,
        "/models/ada/m/resolve/main/docs/CONFIG.JSON",
        None,
        &[("range", "bytes=1-2")],
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
}

#[tokio::test]
async fn text_over_the_limit_stays_refused() {
    let u = model().await;
    let (status, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/big.json", None, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(view_only_problem(&text));
    let (status, _, _) = fetch(
        &u.fx,
        "/models/ada/m/resolve/main/big.json",
        Some(&u.ada),
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn images_the_readme_shows_are_served_and_other_images_are_not() {
    let u = model().await;
    for (path, want) in [("img/chart.png", "png-bytes"), ("logo.svg", "<svg/>")] {
        let (status, _, text) = fetch(
            &u.fx,
            &format!("/models/ada/m/resolve/main/{path}"),
            None,
            &[],
        )
        .await;
        assert_eq!((status, text.as_str()), (StatusCode::OK, want), "{path}");
    }
    let (status, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/other.png", None, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(view_only_problem(&text));
}

#[tokio::test]
async fn a_missing_file_is_a_404_and_a_hidden_model_stays_hidden() {
    let u = model().await;
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/main/none.txt", None, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/nobranch/notes.txt", None, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let private = json!({"visibility": "private"});
    req(
        &u.fx,
        "PATCH",
        "/api/v1/models/ada/m",
        Some(&u.ada),
        Some(&private),
    )
    .await;
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/main/notes.txt", None, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_purged_text_file_is_gone_even_for_view_only_readers() {
    let u = model().await;
    let body = json!({"path": "notes.txt", "reason": "r", "confirm": true});
    req(
        &u.fx,
        "POST",
        "/api/v1/models/ada/m/purge",
        Some(&u.ada),
        Some(&body),
    )
    .await;
    let (status, _, text) = fetch(&u.fx, "/models/ada/m/resolve/main/notes.txt", None, &[]).await;
    assert_eq!(status, StatusCode::GONE);
    assert!(is_problem(&serde_json::from_str(&text).unwrap(), "purged"));
}

#[tokio::test]
async fn images_of_an_oversized_readme_are_not_served() {
    let u = users_with(|config| config.limits.view_only_text_bytes = 10).await;
    push(
        &u,
        "m",
        "view_only",
        &[("README.md", README.as_bytes()), ("logo.svg", b"<svg/>")],
    )
    .await;
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/main/logo.svg", None, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[test]
fn image_references_are_found_in_markdown_and_html() {
    assert_eq!(
        image_paths(README),
        ["img/chart.png", "logo.svg"],
        "escaping, absolute and root-relative URLs are dropped"
    );
}

#[test]
fn references_are_normalized_and_cannot_leave_the_root() {
    let text = "![a](./a/../b.png?raw=1#top) ![b](dir/%73ub.png) ![c](<spaced.png> \"title\") \
                ![d](a/../../x.png) ![e](mailto:x) ![f](#frag) ![g]() <IMG SRC=up.PNG width=3>";
    assert_eq!(
        image_paths(text),
        ["b.png", "dir/sub.png", "spaced.png", "up.PNG"]
    );
}

#[test]
fn unfinished_markup_is_ignored() {
    for text in [
        "![a](b.png",
        "![a]",
        "<img src=\"x.png",
        "<img",
        "![",
        "",
        "](a.png)",
    ] {
        assert!(image_paths(text).is_empty(), "{text:?}");
    }
}
