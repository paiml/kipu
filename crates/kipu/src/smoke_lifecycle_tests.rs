// SPDX-License-Identifier: Apache-2.0
//! Tests for the lifecycle smoke steps: the names they use, the order they run in, and runs
//! against an in-process server with tokens of different strength.

use kipu_client::{Client, ClientConfig};

use crate::smoke::{run_to, table};
use crate::smoke_lifecycle::{tag_name, throwaway_name};
use crate::smoke_tests::{live_server, live_server_with};

#[test]
fn the_names_carry_the_run_id() {
    assert_eq!(tag_name(42), "smoke-42");
    assert_eq!(throwaway_name(42), "kipu-smoke-42");
    assert_ne!(tag_name(1), tag_name(2));
}

#[test]
fn the_lifecycle_steps_run_between_the_second_commit_and_the_last_two_steps() {
    let names: Vec<&str> = table().iter().map(|step| step.name).collect();
    let from = names.iter().position(|n| *n == "second commit").unwrap() + 1;
    assert_eq!(
        names[from..],
        [
            "tag",
            "view-only",
            "purge",
            "delete and restore",
            "visibility",
            "card page"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_by_an_administrator_leaves_no_throwaway_model_and_a_private_smoke_model() {
    let (dir, endpoint, token) = live_server().await;
    let mut out = Vec::new();
    run_to(&endpoint, &token, 1, &mut out).await.unwrap();
    let text = String::from_utf8(out).unwrap();
    for name in ["tag", "view-only", "purge", "delete and restore"] {
        assert!(text.contains(&format!("ok    {name}  (")), "{text}");
    }
    assert!(!text.contains("stays soft-deleted"), "{text}");
    let client = Client::new(ClientConfig {
        endpoint,
        token: Some(token),
        cache_dir: dir.path().join("cache"),
    })
    .unwrap();
    assert_eq!(client.deleted_models().await.unwrap().models.len(), 0);
    let model = client.get_model("ada", "kipu-smoke").await.unwrap();
    assert_eq!(model.visibility, "private");
    let refs = client.refs("ada", "kipu-smoke").await.unwrap();
    assert!(refs.refs.iter().all(|r| !r.name.starts_with("refs/tags/")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_without_the_admin_scope_stops_at_the_view_only_step() {
    let (_dir, endpoint, token) = live_server_with(&["models:write"]).await;
    let mut out = Vec::new();
    let err = run_to(&endpoint, &token, 1, &mut out).await.unwrap_err();
    assert!(err.to_string().contains("view-only"), "{err}");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("ok    tag  ("), "{text}");
    assert!(text.contains("FAIL  view-only: "), "{text}");
    assert!(!text.contains("ok    purge"), "{text}");
}
