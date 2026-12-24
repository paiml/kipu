// SPDX-License-Identifier: Apache-2.0
//! Tests for `kipu smoke`: the helpers, the step runner, and whole runs against an in-process
//! server with a real administrator and token.

use std::fs;
use std::path::Path;

use anyhow::anyhow;
use kipu_api::config::Config;
use kipu_api::operator::issue_token;
use kipu_api::setup::bootstrap_admin;
use kipu_api::state::{open_store, AppState};
use tempfile::TempDir;
use tokio::net::TcpListener;

use crate::smoke::{run_steps, run_to, Outcome, Step, StepFuture};
use crate::smoke_support::{
    files_equal, matches_at, new_run_id, run_document, same_files, write_random_file, write_source,
    Prng, Scratch, CHUNK, LARGE, RUN, SMALL, SMALL_LEN,
};

/// A step counter for the runner tests.
#[derive(Default)]
struct Counter {
    runs: u32,
}

fn passing(counter: &mut Counter) -> StepFuture<'_> {
    Box::pin(async move {
        counter.runs += 1;
        Ok(Outcome::Passed(None))
    })
}

fn failing(counter: &mut Counter) -> StepFuture<'_> {
    Box::pin(async move {
        counter.runs += 1;
        Err(anyhow!("the reason"))
    })
}

fn skipping(counter: &mut Counter) -> StepFuture<'_> {
    Box::pin(async move {
        counter.runs += 1;
        Ok(Outcome::Skipped("no uploader here".to_owned()))
    })
}

#[tokio::test]
async fn the_runner_stops_at_the_first_failure_and_names_its_step() {
    let steps = [
        Step {
            name: "first",
            run: passing,
        },
        Step {
            name: "second",
            run: failing,
        },
        Step {
            name: "third",
            run: passing,
        },
    ];
    let mut counter = Counter::default();
    let mut out = Vec::new();
    let err = run_steps(&steps, &mut counter, &mut out).await.unwrap_err();
    assert_eq!(counter.runs, 2, "the third step must not run");
    assert!(err.to_string().contains("second"), "{err}");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("ok    first  ("), "{text}");
    assert!(text.contains("FAIL  second: the reason"), "{text}");
    assert!(!text.contains("third"), "{text}");
}

#[tokio::test]
async fn the_runner_counts_passes_and_reports_skips_without_failing() {
    let steps = [
        Step {
            name: "gate",
            run: skipping,
        },
        Step {
            name: "work",
            run: passing,
        },
    ];
    let mut counter = Counter::default();
    let mut out = Vec::new();
    let passed = run_steps(&steps, &mut counter, &mut out).await.unwrap();
    assert_eq!(passed, 1, "a skipped step is not counted as passed");
    assert_eq!(counter.runs, 2);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("skip  gate: no uploader here"), "{text}");
    assert!(text.contains("ok    work  ("), "{text}");
}

#[test]
fn generated_files_have_exactly_the_requested_length() {
    let dir = TempDir::new().unwrap();
    let chunk = u64::try_from(CHUNK).unwrap();
    for len in [0, 1, SMALL_LEN, chunk + 5] {
        let path = dir.path().join(format!("{len}.bin"));
        write_random_file(&path, len, 9).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), len);
    }
}

#[test]
fn the_same_seed_gives_the_same_bytes_and_another_seed_different_ones() {
    let dir = TempDir::new().unwrap();
    let (a, b, c) = (
        dir.path().join("a"),
        dir.path().join("b"),
        dir.path().join("c"),
    );
    write_random_file(&a, 4096, 1).unwrap();
    write_random_file(&b, 4096, 1).unwrap();
    write_random_file(&c, 4096, 2).unwrap();
    assert!(files_equal(&a, &b).unwrap());
    assert!(!files_equal(&a, &c).unwrap());
    let mut first = Prng::new(3);
    let mut second = Prng::new(3);
    assert_eq!(first.next_u64(), second.next_u64());
}

#[test]
fn a_source_tree_has_the_four_files_with_their_sizes() {
    let dir = TempDir::new().unwrap();
    write_source(dir.path(), 7, 1).unwrap();
    let size = |name: &str| fs::metadata(dir.path().join(name)).unwrap().len();
    assert_eq!(size(SMALL), SMALL_LEN);
    assert_eq!(size(LARGE), 1024 * 1024);
    assert_eq!(size("nested/dir/empty.txt"), 0);
    let run = fs::read_to_string(dir.path().join(RUN)).unwrap();
    assert_eq!(run, run_document(7, 1));
}

#[test]
fn the_run_document_names_the_run_and_the_step() {
    assert_eq!(run_document(42, 2), "{\"run_id\":\"42\",\"step\":2}\n");
    assert!(new_run_id() > 0);
}

#[test]
fn run_ids_and_scratch_directories_never_repeat_across_threads() {
    let threads: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(|| (0..500).map(|_| new_run_id()).collect::<Vec<_>>()))
        .collect();
    let mut ids: Vec<u64> = threads
        .into_iter()
        .flat_map(|thread| thread.join().unwrap())
        .collect();
    let total = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), total);

    let scratches: Vec<_> = (0..200).map(|_| Scratch::create("run").unwrap()).collect();
    assert_eq!(scratches.len(), 200);
}

#[test]
fn equal_files_compare_equal_and_a_single_changed_byte_does_not() {
    let dir = TempDir::new().unwrap();
    let (a, b, short) = (
        dir.path().join("a"),
        dir.path().join("b"),
        dir.path().join("short"),
    );
    write_random_file(&a, 2 * u64::try_from(CHUNK).unwrap() + 3, 4).unwrap();
    fs::copy(&a, &b).unwrap();
    assert!(files_equal(&a, &b).unwrap());
    let mut bytes = fs::read(&b).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&b, &bytes).unwrap();
    assert!(!files_equal(&a, &b).unwrap());
    fs::write(&short, &bytes[..last]).unwrap();
    assert!(
        !files_equal(&a, &short).unwrap(),
        "different lengths differ"
    );
    let (e1, e2) = (dir.path().join("e1"), dir.path().join("e2"));
    fs::write(&e1, b"").unwrap();
    fs::write(&e2, b"").unwrap();
    assert!(files_equal(&e1, &e2).unwrap());
}

#[test]
fn a_range_matches_only_the_bytes_at_its_offset() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("data");
    write_random_file(&path, 2 * u64::try_from(CHUNK).unwrap() + 9, 5).unwrap();
    let whole = fs::read(&path).unwrap();
    assert!(matches_at(&path, 0, &whole).unwrap());
    assert!(matches_at(&path, 10, &whole[10..20]).unwrap());
    assert!(!matches_at(&path, 11, &whole[10..20]).unwrap());
    let mut altered = whole.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    assert!(!matches_at(&path, 0, &altered).unwrap());
    let beyond = u64::try_from(whole.len()).unwrap();
    assert!(!matches_at(&path, beyond, &[1]).unwrap());
}

#[test]
fn same_files_names_the_first_file_that_differs() {
    let source = TempDir::new().unwrap();
    let copy = TempDir::new().unwrap();
    write_source(source.path(), 11, 1).unwrap();
    for name in [SMALL, LARGE, RUN] {
        fs::copy(source.path().join(name), copy.path().join(name)).unwrap();
    }
    fs::create_dir_all(copy.path().join("nested/dir")).unwrap();
    fs::write(copy.path().join("nested/dir/empty.txt"), b"").unwrap();
    same_files(source.path(), copy.path()).unwrap();
    fs::write(copy.path().join(SMALL), b"changed").unwrap();
    let err = same_files(source.path(), copy.path()).unwrap_err();
    assert!(err.to_string().contains(SMALL), "{err}");
}

#[test]
fn a_scratch_directory_exists_until_it_is_dropped() {
    let path = {
        let scratch = Scratch::create("unit").unwrap();
        fs::write(scratch.join("inside.txt"), b"x").unwrap();
        assert!(scratch.path().is_dir());
        scratch.path().to_path_buf()
    };
    assert!(!Path::new(&path).exists(), "{}", path.display());
}

/// An administrator `ada` on a fresh server, with a token that administers models. The server runs
/// until the test ends. The temporary directory is returned so that it outlives the server.
pub(crate) async fn live_server() -> (TempDir, String, String) {
    live_server_with(&["models:admin"]).await
}

/// The same server, with a token that carries `scopes`.
pub(crate) async fn live_server_with(scopes: &[&str]) -> (TempDir, String, String) {
    let dir = TempDir::new().unwrap();
    let config = Config::defaults(dir.path().join("data"));
    let store = open_store(&config).await.unwrap();
    let password = dir.path().join("password");
    fs::write(&password, "correct horse battery").unwrap();
    bootstrap_admin(store.as_ref(), &config, "ada", &password)
        .await
        .unwrap();
    let state = AppState::open(config).await.unwrap();
    let scopes: Vec<String> = scopes.iter().map(|scope| (*scope).to_owned()).collect();
    let token = issue_token(state.meta.as_ref(), "ada", "smoke", &scopes, 1)
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(kipu_api::serve_on(listener, state, std::future::pending()));
    (dir, endpoint, token)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_full_run_passes_twice_against_one_server_with_a_large_file() {
    let (_dir, endpoint, token) = live_server().await;
    let mut first = Vec::new();
    run_to(&endpoint, &token, 33, &mut first).await.unwrap();
    let first = String::from_utf8(first).unwrap();
    for name in [
        "health",
        "identity",
        "protocol guard",
        "model",
        "push",
        "pull",
        "warm pull",
        "ranges",
        "unchanged push",
        "second commit",
        "tag",
        "view-only",
        "purge",
        "delete and restore",
        "visibility",
    ] {
        assert!(
            first.contains(&format!("ok    {name}  (")),
            "{name}: {first}"
        );
    }
    assert!(first.contains("smoke passed: "), "{first}");
    let mut second = Vec::new();
    run_to(&endpoint, &token, 33, &mut second).await.unwrap();
    let second = String::from_utf8(second).unwrap();
    assert!(second.contains("ok    second commit  ("), "{second}");
    assert!(second.contains("smoke passed: "), "{second}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_token_stops_the_run_at_the_identity_step() {
    let (_dir, endpoint, _token) = live_server().await;
    let mut out = Vec::new();
    let err = run_to(&endpoint, "kipu_not_the_real_token", 1, &mut out)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("identity"), "{err}");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("ok    health  ("), "{text}");
    assert!(text.contains("FAIL  identity: "), "{text}");
    assert!(!text.contains("ok    identity"), "{text}");
    assert!(!text.contains("kipu_not_the_real_token"), "{text}");
}

#[test]
fn the_run_writes_its_large_file_at_the_size_it_names() {
    let scratch = Scratch::create("sized").unwrap();
    write_source(scratch.path(), 3, 2).unwrap();
    let size = fs::metadata(scratch.join(LARGE)).unwrap().len();
    assert_eq!(size, 2 * 1024 * 1024);
}
