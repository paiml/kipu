// SPDX-License-Identifier: Apache-2.0
//! Garbage collection under faults and races: a backend that fails on demand, a run that stops
//! between two of its steps, an upload and a commit that meet a run, and random operations that
//! must leave every reachable file readable and nothing unreachable stored.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use kipu_core::timestamp;
use kipu_core::wire::CommitResult;
use kipu_core::wire_jobs::{FsckStorage, GcReport, GcStorage, JobInfo, JobReport};
use kipu_core::Digest;
use kipu_storage::{BlobStore, ByteStream, Capabilities, Result, StorageError};
use serde_json::json;
use tokio::sync::Semaphore;

use crate::fsck::check;
use crate::gc::collect;
use crate::lifecycle_tests::{commit_files, fetch, push, req, users_with, Users};
use crate::transfer_tests::{commit, manifest, upload};

const DEFAULT: &str = "default";
/// A time long before any run, used to age the marks of revisions and blobs.
const OLD: &str = "2020-01-01T00:00:00Z";
/// A cutoff after `OLD` and before any run, so that everything marked `OLD` is due.
const LATER: &str = "2021-01-01T00:00:00Z";
const MAIN: &str = "refs/heads/main";
const POOL: [&[u8]; 6] = [
    b"alpha", b"bravo", b"charlie", b"delta", b"echo", b"foxtrot",
];
const PATHS: [&str; 3] = ["a", "b", "c"];
const SEED: u64 = 0x2026_0517_9e37_79b9;
const ROUNDS: usize = 6;
const OPS_PER_ROUND: usize = 20;

/// A boxed future with the lifetimes of the `BlobStore` methods.
type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A backend that fails list, get or delete on demand, and can hold a delete until released.
/// Every other call goes to the real store underneath.
struct Faulty {
    inner: Arc<dyn BlobStore>,
    fail_list: AtomicBool,
    fail_get: AtomicBool,
    fail_delete: AtomicBool,
    hold_delete: AtomicBool,
    /// Gets one permit each time a held delete is reached.
    reached: Semaphore,
    /// A held delete waits for one permit from here before it goes on.
    gate: Semaphore,
}

impl Faulty {
    fn new(inner: Arc<dyn BlobStore>) -> Self {
        Self {
            inner,
            fail_list: AtomicBool::new(false),
            fail_get: AtomicBool::new(false),
            fail_delete: AtomicBool::new(false),
            hold_delete: AtomicBool::new(false),
            reached: Semaphore::new(0),
            gate: Semaphore::new(0),
        }
    }
}

/// The error every injected failure returns.
fn injected() -> StorageError {
    StorageError::Io(io::Error::other("injected failure"))
}

impl BlobStore for Faulty {
    fn put<'l0, 'l1, 'at>(
        &'l0 self,
        expected: &'l1 kipu_core::Digest,
        data: ByteStream,
    ) -> Boxed<'at, Result<u64>>
    where
        'l0: 'at,
        'l1: 'at,
        Self: 'at,
    {
        Box::pin(async move { self.inner.put(expected, data).await })
    }

    fn get<'l0, 'l1, 'at>(
        &'l0 self,
        digest: &'l1 Digest,
        range: Option<Range<u64>>,
    ) -> Boxed<'at, Result<ByteStream>>
    where
        'l0: 'at,
        'l1: 'at,
        Self: 'at,
    {
        Box::pin(async move {
            if self.fail_get.load(Ordering::SeqCst) {
                return Err(injected());
            }
            self.inner.get(digest, range).await
        })
    }

    fn head<'l0, 'l1, 'at>(&'l0 self, digest: &'l1 Digest) -> Boxed<'at, Result<Option<u64>>>
    where
        'l0: 'at,
        'l1: 'at,
        Self: 'at,
    {
        Box::pin(async move { self.inner.head(digest).await })
    }

    fn delete<'l0, 'l1, 'at>(&'l0 self, digest: &'l1 Digest) -> Boxed<'at, Result<()>>
    where
        'l0: 'at,
        'l1: 'at,
        Self: 'at,
    {
        Box::pin(async move {
            if self.fail_delete.load(Ordering::SeqCst) {
                return Err(injected());
            }
            if self.hold_delete.load(Ordering::SeqCst) {
                self.reached.add_permits(1);
                if let Ok(permit) = self.gate.acquire().await {
                    permit.forget();
                }
            }
            self.inner.delete(digest).await
        })
    }

    fn list<'l0, 'l1, 'at>(&'l0 self, prefix: &'l1 str) -> Boxed<'at, Result<Vec<Digest>>>
    where
        'l0: 'at,
        'l1: 'at,
        Self: 'at,
    {
        Box::pin(async move {
            if self.fail_list.load(Ordering::SeqCst) {
                return Err(injected());
            }
            self.inner.list(prefix).await
        })
    }

    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn probe<'l0, 'at>(&'l0 self) -> Boxed<'at, Result<()>>
    where
        'l0: 'at,
        Self: 'at,
    {
        Box::pin(async move { self.inner.probe().await })
    }
}

/// Users whose default backend is a `Faulty` store over the real one. The router is rebuilt so
/// that every request reaches the faulty store.
async fn faulty_users() -> (Users, Arc<Faulty>) {
    let mut u = graced(0).await;
    let inner = Arc::clone(
        u.fx.state
            .blobs
            .get(DEFAULT)
            .expect("the default backend exists"),
    );
    let faulty = Arc::new(Faulty::new(inner));
    let blobs = (*u.fx.state.blobs)
        .clone()
        .with_store(DEFAULT, faulty.clone());
    u.fx.state.blobs = Arc::new(blobs);
    u.fx.app = crate::router(u.fx.state.clone());
    (u, faulty)
}

/// Users on a server whose grace period is `grace_days` days.
async fn graced(grace_days: i64) -> Users {
    users_with(|config| config.gc.grace_days = grace_days).await
}

/// Run a garbage collection now, with or without confirmation.
async fn run(u: &Users, confirm: bool) -> GcReport {
    collect(&u.fx.state, confirm).await.unwrap()
}

/// The part of the report that describes the default backend.
fn default_storage(report: &GcReport) -> &GcStorage {
    report
        .storages
        .iter()
        .find(|storage| storage.storage == DEFAULT)
        .expect("the default backend is in the report")
}

/// Whether the default backend holds bytes with this content.
async fn stored(u: &Users, data: &[u8]) -> bool {
    let store =
        u.fx.state
            .blobs
            .get(DEFAULT)
            .expect("the default backend exists");
    store
        .head(&Digest::blake3_of(data))
        .await
        .unwrap()
        .is_some()
}

/// Put bytes straight into the default backend, without a row or a location.
async fn put_untracked(u: &Users, data: &[u8]) {
    let store =
        u.fx.state
            .blobs
            .get(DEFAULT)
            .expect("the default backend exists");
    let stream = kipu_storage::bytes_stream(data.to_vec());
    store.put(&Digest::blake3_of(data), stream).await.unwrap();
}

/// Record that every unused revision and every unused blob was found unused in 2020.
async fn found_long_ago(u: &Users) {
    u.fx.state.meta.mark_revisions(OLD).await.unwrap();
    u.fx.state.meta.mark_blobs(DEFAULT, &[], OLD).await.unwrap();
}

/// Upload `files` and commit them as the next revision of `branch` of `name`, whose head is
/// `head` (none for a new branch). Returns the new revision.
async fn commit_on(
    u: &Users,
    name: &str,
    branch: &str,
    head: Option<Digest>,
    files: &[(&str, &[u8])],
) -> Digest {
    for (_, data) in files {
        assert_eq!(upload(&u.fx, &u.ada, name, data).await, StatusCode::CREATED);
    }
    let parents: Vec<Digest> = head.into_iter().collect();
    let body = json!({
        "ref": branch,
        "expected_head": head.map(|d| d.to_string()),
        "manifest": manifest(u.ada_id, files, parents),
    });
    let (status, value) = commit(&u.fx, &u.ada, name, &body).await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    serde_json::from_value::<CommitResult>(value)
        .unwrap()
        .revision
}

/// Delete the reference `reference`, such as `refs/heads/feature`, of `name`.
async fn delete_ref(u: &Users, name: &str, reference: &str) {
    let path = format!("/api/v1/models/ada/{name}/{reference}");
    let (status, value) = req(&u.fx, "DELETE", &path, Some(&u.ada), None).await;
    assert!(status.is_success(), "{status} {value}");
}

/// Run a garbage collection as a job over the API and wait until it ends.
async fn gc_job(u: &Users, confirm: bool) -> JobInfo {
    let body = json!({"kind": "gc", "confirm": confirm});
    let (status, value) = req(
        &u.fx,
        "POST",
        "/api/v1/admin/jobs",
        Some(&u.ada),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{value}");
    let id = value["id"].as_u64().expect("the job has an id");
    for _ in 0..12_000 {
        let path = format!("/api/v1/admin/jobs/{id}");
        let (status, value) = req(&u.fx, "GET", &path, Some(&u.ada), None).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        if value["state"] != "running" {
            return serde_json::from_value(value).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the job did not end");
}

/// The integrity check of the default backend, which reads the listing and the records only.
async fn fsck_default(u: &Users) -> FsckStorage {
    let report = check(&u.fx.state, None, false).await.unwrap();
    report
        .storages
        .into_iter()
        .find(|storage| storage.storage == DEFAULT)
        .expect("the default backend is checked")
}

/// Assert that the check found no damage, and exactly `untracked` bytes without a location.
fn assert_clean_but_untracked(storage: &FsckStorage, untracked: u64) {
    let damage = (
        storage.missing,
        storage.wrong_size,
        storage.corrupt,
        storage.unreadable,
    );
    assert_eq!(damage, (0, 0, 0, 0), "{storage:?}");
    assert_eq!(storage.untracked, untracked, "{storage:?}");
    assert!(storage.problems.is_empty() && storage.error.is_none());
}

/// Pull file `path` of revision `revision` of model `name` and compare its bytes.
async fn assert_pulls(u: &Users, name: &str, revision: &str, path: &str, data: &[u8]) {
    let url = format!("/models/ada/{name}/resolve/{revision}/{path}");
    let (status, _, text) = fetch(&u.fx, &url, Some(&u.ada), &[]).await;
    assert_eq!((status, text.as_bytes()), (StatusCode::OK, data), "{url}");
}

#[tokio::test]
async fn a_failing_delete_is_counted_and_the_run_ends_failed_and_the_next_run_removes_the_bytes() {
    let (u, faulty) = faulty_users().await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    commit_on(&u, "m", "refs/heads/feature", None, &[("g", b"notes")]).await;
    delete_ref(&u, "m", "refs/heads/feature").await;
    faulty.fail_delete.store(true, Ordering::SeqCst);
    let job = gc_job(&u, true).await;
    assert_eq!(job.state, "failed");
    let Some(JobReport::Gc(report)) = job.report else {
        panic!("the job reports a garbage collection");
    };
    let storage = default_storage(&report);
    assert_eq!((storage.failed, storage.removed.files), (1, 0));
    assert!(
        stored(&u, b"notes").await,
        "a failed delete leaves the bytes"
    );
    faulty.fail_delete.store(false, Ordering::SeqCst);
    let report = run(&u, true).await;
    assert_eq!(default_storage(&report).removed.files, 1);
    assert!(!stored(&u, b"notes").await);
    assert_clean_but_untracked(&fsck_default(&u).await, 0);
}

#[tokio::test]
async fn a_run_stopped_after_claim_leaves_every_model_readable_and_the_next_run_finishes() {
    let (u, _) = faulty_users().await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    push(&u, "n", "private", &[("f", b"other")]).await;
    commit_on(&u, "m", "refs/heads/feature", None, &[("g", b"notes")]).await;
    delete_ref(&u, "m", "refs/heads/feature").await;
    found_long_ago(&u).await;
    u.fx.state.meta.prune_revisions(LATER).await.unwrap();
    let now = timestamp::now_rfc3339();
    let digest = Digest::blake3_of(b"notes");
    let claimed =
        u.fx.state
            .meta
            .claim_blob(DEFAULT, digest, LATER, &now)
            .await;
    assert!(claimed.unwrap(), "the unused blob is claimed");
    assert!(
        stored(&u, b"notes").await,
        "the bytes stay until the delete"
    );
    assert_pulls(&u, "m", "main", "f", b"weights").await;
    assert_pulls(&u, "n", "main", "f", b"other").await;
    assert_clean_but_untracked(&fsck_default(&u).await, 1);
    let report = run(&u, true).await;
    assert_eq!(default_storage(&report).removed.files, 1);
    assert!(!stored(&u, b"notes").await);
    assert_clean_but_untracked(&fsck_default(&u).await, 0);
    assert_pulls(&u, "m", "main", "f", b"weights").await;
}

/// Wait until the delete of the run is reached, check that an upload of the same bytes waits for
/// it, then let the delete go and finish the upload. Returns the upload's revision.
async fn commit_while_deleting(u: &Users, faulty: &Faulty, main: Digest) -> Digest {
    if let Ok(permit) = faulty.reached.acquire().await {
        permit.forget();
    }
    let files: [(&str, &[u8]); 2] = [("f", b"weights"), ("g", b"notes")];
    let mut pending = Box::pin(commit_files(u, "m", &files, Some(main)));
    let early = tokio::time::timeout(Duration::from_millis(200), pending.as_mut()).await;
    assert!(early.is_err(), "the upload waits for the delete");
    faulty.gate.add_permits(1);
    pending.await
}

#[tokio::test]
async fn an_upload_of_a_digest_being_removed_waits_and_then_stores_it_again() {
    let (u, faulty) = faulty_users().await;
    let main = push(&u, "m", "private", &[("f", b"weights")]).await;
    commit_on(&u, "m", "refs/heads/feature", None, &[("g", b"notes")]).await;
    delete_ref(&u, "m", "refs/heads/feature").await;
    faulty.hold_delete.store(true, Ordering::SeqCst);
    let (report, revision) = tokio::join!(
        collect(&u.fx.state, true),
        commit_while_deleting(&u, &faulty, main)
    );
    let report = report.unwrap();
    assert_eq!(default_storage(&report).removed.files, 1);
    assert_ne!(revision, main);
    assert!(
        stored(&u, b"notes").await,
        "the upload stores the file again"
    );
    assert_pulls(&u, "m", "main", "g", b"notes").await;
    assert_clean_but_untracked(&fsck_default(&u).await, 0);
}

#[tokio::test]
async fn a_commit_of_a_due_blob_between_marking_and_claiming_keeps_it() {
    let (u, _) = faulty_users().await;
    let main = push(&u, "m", "private", &[("f", b"weights")]).await;
    commit_on(&u, "m", "refs/heads/feature", None, &[("g", b"notes")]).await;
    delete_ref(&u, "m", "refs/heads/feature").await;
    found_long_ago(&u).await;
    let files: [(&str, &[u8]); 2] = [("f", b"weights"), ("g", b"notes")];
    commit_files(&u, "m", &files, Some(main)).await;
    let now = timestamp::now_rfc3339();
    let digest = Digest::blake3_of(b"notes");
    let claimed =
        u.fx.state
            .meta
            .claim_blob(DEFAULT, digest, LATER, &now)
            .await;
    assert!(!claimed.unwrap(), "the commit wins over the claim");
    let report = run(&u, true).await;
    assert_eq!(default_storage(&report).removed.files, 0);
    assert!(stored(&u, b"notes").await);
    assert_pulls(&u, "m", "main", "g", b"notes").await;
}

#[tokio::test]
async fn a_backend_that_cannot_list_or_read_is_reported_and_recovers() {
    let (u, faulty) = faulty_users().await;
    push(&u, "m", "private", &[("f", b"weights")]).await;
    put_untracked(&u, b"loose").await;
    faulty.fail_list.store(true, Ordering::SeqCst);
    let report = run(&u, true).await;
    let storage = default_storage(&report);
    assert!(storage.error.is_some());
    assert_eq!(storage.removed.files, 0);
    assert!(stored(&u, b"loose").await);
    faulty.fail_list.store(false, Ordering::SeqCst);
    faulty.fail_get.store(true, Ordering::SeqCst);
    let (status, _, _) = fetch(&u.fx, "/models/ada/m/resolve/main/f", Some(&u.ada), &[]).await;
    assert_ne!(status, StatusCode::OK);
    faulty.fail_get.store(false, Ordering::SeqCst);
    assert_pulls(&u, "m", "main", "f", b"weights").await;
    let report = run(&u, true).await;
    assert_eq!(default_storage(&report).removed.files, 1);
}

/// One model of the random test: its references and every revision ever committed to it.
struct Model {
    name: String,
    deleted: bool,
    refs: BTreeMap<String, Digest>,
    history: HashMap<Digest, Snapshot>,
}

/// A revision as the test knows it: its parents and the whole tree it lists.
struct Snapshot {
    parents: Vec<Digest>,
    files: BTreeMap<String, Vec<u8>>,
}

/// A xorshift generator; the same seed gives the same operations every time.
struct Rng(u64);

impl Rng {
    /// A number below `n`, for `n` greater than zero.
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % n as u64).unwrap_or(0)
    }

    /// One of `items`, or none when there are none.
    fn pick<T>(&mut self, items: Vec<T>) -> Option<T> {
        if items.is_empty() {
            return None;
        }
        let index = self.below(items.len());
        items.into_iter().nth(index)
    }
}

/// Every revision reachable from a reference of `model`, its ancestors included.
fn reachable(model: &Model) -> HashSet<Digest> {
    let mut seen = HashSet::new();
    let mut todo: Vec<Digest> = model.refs.values().copied().collect();
    while let Some(revision) = todo.pop() {
        if seen.insert(revision) {
            todo.extend(model.history[&revision].parents.iter().copied());
        }
    }
    seen
}

/// Check that every file of every revision reachable from `model` can be read.
async fn assert_reachable_reads(u: &Users, model: &Model) {
    for revision in reachable(model) {
        for (path, data) in &model.history[&revision].files {
            assert_pulls(u, &model.name, &revision.to_string(), path, data).await;
        }
    }
}

/// The references of `model` that start with `prefix`, except the default branch.
fn refs_under(model: &Model, prefix: &str) -> Vec<String> {
    model
        .refs
        .keys()
        .filter(|key| key.starts_with(prefix) && key.as_str() != MAIN)
        .cloned()
        .collect()
}

/// Commit a new revision of a random branch of `model`, built from the head's tree with one to
/// two files changed. Contents come from a small pool, so that blobs are shared.
async fn push_random(u: &Users, model: &mut Model, rng: &mut Rng) {
    let branches = [
        "refs/heads/main",
        "refs/heads/b0",
        "refs/heads/b1",
        "refs/heads/b2",
    ];
    let branch = branches[rng.below(branches.len())];
    let head = model.refs.get(branch).copied();
    let mut files = head
        .map(|revision| model.history[&revision].files.clone())
        .unwrap_or_default();
    for _ in 0..=rng.below(2) {
        let path = PATHS[rng.below(PATHS.len())];
        let data = POOL[rng.below(POOL.len())];
        files.insert(path.to_owned(), data.to_vec());
    }
    let listed: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(path, data)| (path.as_str(), data.as_slice()))
        .collect();
    let revision = commit_on(u, &model.name, branch, head, &listed).await;
    let parents: Vec<Digest> = head.into_iter().collect();
    model.history.insert(revision, Snapshot { parents, files });
    model.refs.insert(branch.to_owned(), revision);
}

/// Tag the head of a random reference of `model` with the next tag name.
async fn tag_random(u: &Users, model: &mut Model, rng: &mut Rng, tags: &mut u32) {
    let keys: Vec<String> = model.refs.keys().cloned().collect();
    let Some(target) = rng.pick(keys) else { return };
    *tags += 1;
    let name = format!("refs/tags/t{tags}");
    let revision = model.refs[&target];
    let body = json!({"name": name, "revision": revision.to_string()});
    let path = format!("/api/v1/models/ada/{}/refs", model.name);
    let (status, value) = req(&u.fx, "POST", &path, Some(&u.ada), Some(&body)).await;
    assert!(status.is_success(), "{status} {value}");
    model.refs.insert(name, revision);
}

/// Delete a random reference under `prefix` of `model`, if there is one. The default branch is
/// never a candidate.
async fn delete_random_ref(u: &Users, model: &mut Model, rng: &mut Rng, prefix: &str) {
    let candidates = refs_under(model, prefix);
    if let Some(reference) = rng.pick(candidates) {
        delete_ref(u, &model.name, &reference).await;
        model.refs.remove(&reference);
    }
}

/// Soft delete `model`; its files stay until it is hard deleted.
async fn soft_delete(u: &Users, model: &mut Model) {
    let path = format!("/api/v1/models/ada/{}", model.name);
    let (status, value) = req(&u.fx, "DELETE", &path, Some(&u.ada), None).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    model.deleted = true;
}

/// Restore a soft-deleted `model`.
async fn restore(u: &Users, model: &mut Model) {
    let path = format!("/api/v1/models/ada/{}/restore", model.name);
    let (status, value) = req(&u.fx, "POST", &path, Some(&u.ada), None).await;
    assert!(status.is_success(), "{status} {value}");
    model.deleted = false;
}

/// One random operation on `model`, or nothing when it does not apply to the model's state.
async fn step(u: &Users, model: &mut Model, rng: &mut Rng, tags: &mut u32) {
    match (rng.below(7), model.deleted) {
        (0, false) => push_random(u, model, rng).await,
        (1, false) => delete_random_ref(u, model, rng, "refs/heads/").await,
        (2, false) => tag_random(u, model, rng, tags).await,
        (3, false) => delete_random_ref(u, model, rng, "refs/tags/").await,
        (4, false) => soft_delete(u, model).await,
        (5, true) => restore(u, model).await,
        (6, _) => {
            run(u, true).await;
        }
        _ => {}
    }
}

/// Every file-content digest of every revision reachable from any of `models`.
fn expected_digests(models: &[Model]) -> HashSet<Digest> {
    let mut digests = HashSet::new();
    for model in models {
        for revision in reachable(model) {
            for data in model.history[&revision].files.values() {
                digests.insert(Digest::blake3_of(data));
            }
        }
    }
    digests
}

#[tokio::test]
async fn random_operations_keep_every_reachable_file_and_store_nothing_else() {
    let u = graced(0).await;
    let mut models = Vec::new();
    for name in ["m0", "m1", "m2"] {
        let main = push(&u, name, "private", &[("a", POOL[0])]).await;
        let snapshot = Snapshot {
            parents: Vec::new(),
            files: BTreeMap::from([("a".to_owned(), POOL[0].to_vec())]),
        };
        models.push(Model {
            name: name.to_owned(),
            deleted: false,
            refs: BTreeMap::from([(MAIN.to_owned(), main)]),
            history: HashMap::from([(main, snapshot)]),
        });
    }
    let mut rng = Rng(SEED);
    let mut tags = 0;
    for _ in 0..ROUNDS {
        for _ in 0..OPS_PER_ROUND {
            let index = rng.below(models.len());
            step(&u, &mut models[index], &mut rng, &mut tags).await;
        }
        for model in models.iter().filter(|model| !model.deleted) {
            assert_reachable_reads(&u, model).await;
        }
    }
    for model in models.iter_mut().filter(|model| model.deleted) {
        restore(&u, model).await;
    }
    run(&u, true).await;
    for model in &models {
        assert_reachable_reads(&u, model).await;
    }
    let store =
        u.fx.state
            .blobs
            .get(DEFAULT)
            .expect("the default backend exists");
    let listed: Vec<Digest> = store.list("").await.unwrap();
    let listed_set: HashSet<Digest> = listed.iter().copied().collect();
    assert_eq!(listed.len(), listed_set.len(), "no digest is listed twice");
    assert_eq!(listed_set, expected_digests(&models));
    assert_clean_but_untracked(&fsck_default(&u).await, 0);
    let report = run(&u, true).await;
    assert_eq!(
        (
            default_storage(&report).removed.files,
            report.revisions_removed
        ),
        (0, 0)
    );
}
