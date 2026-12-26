// SPDX-License-Identifier: Apache-2.0
//! End to end: the real `kipu-client` against a real server on a loopback socket.
//! Server and client are
//! tested against each other, so a drift between them fails here.

use std::fs;
use std::path::Path;

use kipu_client::{Client, ClientConfig, ClientError, PullOptions, PullReport, PushOptions};
use tempfile::TempDir;
use tokio::net::TcpListener;

use crate::auth_tests::{account_id, make_token};
use crate::tests::{complete_setup, fixture, Fixture, PASSWORD};

const FAR_FUTURE: &str = "2999-01-01T00:00:00Z";
/// Larger than one 32 MiB part, so the file is sent in two.
const BIG_FILE: usize = 33 * 1024 * 1024;

/// A running server and a client signed in as `ada`.
struct Live {
    _fx: Fixture,
    _cache: TempDir,
    client: Client,
}

/// Serve `fx` on a free port and return a client that signs in with `token`. The cache directory
/// is returned and must outlive the client.
pub(crate) async fn client_for(fx: &Fixture, token: &str) -> (Client, TempDir) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(crate::serve_on(
        listener,
        fx.state.clone(),
        std::future::pending(),
    ));
    let cache = TempDir::new().unwrap();
    let client = Client::new(ClientConfig {
        endpoint,
        token: Some(token.to_owned()),
        cache_dir: cache.path().to_path_buf(),
    })
    .unwrap();
    (client, cache)
}

/// Pull `main` of `ada/demo` into a new directory.
pub(crate) async fn pull_demo(client: &Client) -> (PullReport, TempDir) {
    let checkout = TempDir::new().unwrap();
    let options = PullOptions::default();
    let pulled = client
        .pull("ada", "demo", "main", checkout.path(), &options)
        .await
        .unwrap();
    (pulled, checkout)
}

/// A server and a client with a write token.
async fn live() -> Live {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &id.to_string(), &["models:write"], FAR_FUTURE).await;
    let (client, cache) = client_for(&fx, &token).await;
    Live {
        _fx: fx,
        _cache: cache,
        client,
    }
}

fn options(message: &str) -> PushOptions {
    PushOptions {
        message: message.to_owned(),
        ..PushOptions::default()
    }
}

/// Deterministic bytes that do not repeat on part boundaries.
fn filler(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((i * 31 + i / 4099) % 251).unwrap_or(0))
        .collect()
}

fn write_project(dir: &Path) {
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(dir.join("README.md"), "# demo\n").unwrap();
    fs::write(dir.join("sub/config.json"), "{\"layers\": 4}\n").unwrap();
    fs::write(dir.join("empty.txt"), "").unwrap();
    fs::write(dir.join("weights.bin"), filler(BIG_FILE)).unwrap();
}

#[tokio::test]
async fn push_then_pull_returns_the_same_bytes_in_two_parts() {
    let live = live().await;
    let client = &live.client;
    client
        .create_model("ada", "demo", Some("public"))
        .await
        .unwrap();
    let project = TempDir::new().unwrap();
    write_project(project.path());
    let pushed = client
        .push("ada", "demo", project.path(), &options("first"))
        .await
        .unwrap();
    assert_eq!(pushed.files, 4);
    assert_eq!(pushed.uploaded_files, 4, "an empty file is one empty part");
    let (pulled, checkout) = pull_demo(client).await;
    assert_eq!(pulled.revision, pushed.revision);
    assert_eq!(pulled.files, 4);
    for name in ["README.md", "sub/config.json", "empty.txt", "weights.bin"] {
        let want = fs::read(project.path().join(name)).unwrap();
        assert_eq!(
            fs::read(checkout.path().join(name)).unwrap(),
            want,
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_repeat_push_is_unchanged_and_a_change_makes_a_second_commit() {
    let live = live().await;
    let client = &live.client;
    client.create_model("ada", "again", None).await.unwrap();
    let project = TempDir::new().unwrap();
    write_project(project.path());
    let first = client
        .push("ada", "again", project.path(), &options("one"))
        .await
        .unwrap();
    let repeat = client
        .push("ada", "again", project.path(), &options("one"))
        .await
        .unwrap();
    assert!(repeat.unchanged);
    assert_eq!(repeat.revision, first.revision);
    fs::write(project.path().join("README.md"), "# demo v2\n").unwrap();
    let second = client
        .push("ada", "again", project.path(), &options("two"))
        .await
        .unwrap();
    assert_eq!(second.previous, Some(first.revision));
    assert_eq!(second.uploaded_files, 1, "only the changed file is sent");
    let log = client
        .commits("ada", "again", "main", None, 10)
        .await
        .unwrap();
    let messages: Vec<&str> = log.commits.iter().map(|c| c.message.as_str()).collect();
    assert_eq!(messages, ["two", "one"]);
    let tree = client.tree("ada", "again", "main").await.unwrap();
    assert_eq!(tree.entries.len(), 4);
    let readme = tree.entries.iter().find(|e| e.path == "README.md").unwrap();
    assert_eq!(readme.last_commit.as_ref().unwrap().message, "two");
}

#[tokio::test]
async fn a_second_pull_uses_the_cache_and_a_pinned_revision_is_stable() {
    let live = live().await;
    let client = &live.client;
    client.create_model("ada", "cached", None).await.unwrap();
    let project = TempDir::new().unwrap();
    fs::write(project.path().join("a.txt"), "alpha").unwrap();
    let first = client
        .push("ada", "cached", project.path(), &options("a"))
        .await
        .unwrap();
    fs::write(project.path().join("a.txt"), "beta").unwrap();
    client
        .push("ada", "cached", project.path(), &options("b"))
        .await
        .unwrap();
    let pinned = TempDir::new().unwrap();
    let spec = first.revision.to_string();
    let report = client
        .pull(
            "ada",
            "cached",
            &spec,
            pinned.path(),
            &PullOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(report.downloaded_files, 1);
    assert_eq!(
        fs::read_to_string(pinned.path().join("a.txt")).unwrap(),
        "alpha"
    );
    let again = TempDir::new().unwrap();
    let cached = client
        .pull(
            "ada",
            "cached",
            &spec,
            again.path(),
            &PullOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!((cached.downloaded_files, cached.from_cache_files), (0, 1));
}

#[tokio::test]
async fn a_push_to_a_missing_or_foreign_model_is_a_clear_error() {
    let live = live().await;
    let project = TempDir::new().unwrap();
    fs::write(project.path().join("a.txt"), "x").unwrap();
    let err = live
        .client
        .push("ada", "absent", project.path(), &options("m"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Problem { status: 404, .. }),
        "{err}"
    );
    let who = live.client.whoami().await.unwrap();
    assert_eq!(who.handle, "ada");
}
