// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite search index: the word table that follows the index, and query timing on
//! a large instance.

use std::time::{Duration, Instant};

use kipu_core::Digest;

use super::SqliteStore;
use crate::conformance::{commit, head, new_account, new_repo, request, stage, MAIN};
use crate::search::index_text;
use crate::{Audience, MetadataStore, ModelFilter, ModelIndex, ModelSort, RepoState, SearchStore};

const AT: &str = "2026-12-20T10:00:00Z";
const REPOS: u32 = 10_000;
const QUERIES: usize = 50;

async fn migrated_memory() -> SqliteStore {
    let store = SqliteStore::open_memory().await.expect("open memory");
    store.migrate().await.expect("migrate");
    store
}

/// Commit a card whose content is `label`, on top of `expected`, and return the new head.
async fn push(
    store: &SqliteStore,
    repo: kipu_core::EntityId,
    author: kipu_core::EntityId,
    expected: Option<Digest>,
    label: &str,
) -> Digest {
    let entry = stage(store, "card.md", label.as_bytes())
        .await
        .expect("stage");
    let req = request(repo, MAIN, expected, label, author, vec![entry]);
    commit(store, req).await.expect("commit");
    head(store, repo, MAIN)
        .await
        .expect("head")
        .expect("a head")
}

/// How many word rows of the index match `word`.
async fn word_hits(store: &SqliteStore, word: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM repo_search_words WHERE repo_search_words MATCH ?")
        .bind(word)
        .fetch_one(&store.pool)
        .await
        .expect("count words")
}

fn index_of(repo: kipu_core::EntityId, revision: Digest, body: &str) -> ModelIndex {
    ModelIndex {
        repo_id: repo,
        revision,
        updated_at: AT.to_owned(),
        files: 1,
        bytes: 1,
        categories: Vec::new(),
        library: None,
        license: None,
        body: index_text(body),
    }
}

/// The word table gives the words of the current index, and loses them with the index and with
/// the repository.
#[tokio::test]
async fn word_table_follows_updates_and_deletion() {
    let store = migrated_memory().await;
    let owner = store
        .create_account(new_account("words-owner"))
        .await
        .expect("account")
        .id;
    let repo = store
        .create_repo(new_repo("words-owner", "words-model"))
        .await
        .expect("repository")
        .id;
    let first = push(&store, repo, owner, None, "alphaword card").await;
    assert!(store
        .index_model(index_of(repo, first, "alphaword"))
        .await
        .expect("index"));
    assert_eq!(word_hits(&store, "alphaword*").await, 1);

    let second = push(&store, repo, owner, Some(first), "betaword card").await;
    assert!(store
        .index_model(index_of(repo, second, "betaword"))
        .await
        .expect("index"));
    assert_eq!(
        word_hits(&store, "alphaword*").await,
        0,
        "the old words leave"
    );
    assert_eq!(
        word_hits(&store, "betaword*").await,
        1,
        "the new words arrive"
    );

    let gone = store
        .transition_repo(repo, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .expect("soft delete");
    assert!(gone);
    assert!(store.delete_repo_rows(repo).await.expect("delete rows"));
    assert_eq!(
        word_hits(&store, "betaword*").await,
        0,
        "deleted words leave"
    );
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM repo_search")
        .fetch_one(&store.pool)
        .await
        .expect("count rows");
    assert_eq!(rows, 0);
}

/// A small deterministic generator, so that the timing instance is the same on every run.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

const VISIBILITIES: [&str; 5] = ["public", "view_only", "internal", "gated", "private"];

/// Insert `count` repositories with an index, facets and an owner each, in one transaction.
async fn seed(store: &SqliteStore, count: u32) {
    let mut tx = store.pool.begin().await.expect("begin");
    for ns in 0..100 {
        sqlx::query(
            "INSERT INTO namespaces (handle, kind, owner_id) VALUES (?, 'account', 'seed')",
        )
        .bind(format!("ns{ns:03}"))
        .execute(&mut *tx)
        .await
        .expect("namespace");
    }
    let mut rng = Lcg(7);
    for i in 0..count {
        let id = format!("repo_00000000-0000-4000-8000-{i:012x}");
        let namespace = format!("ns{:03}", rng.below(100));
        let visibility = VISIBILITIES[usize::try_from(rng.below(5)).unwrap_or(0)];
        let name = format!("model-{i}");
        sqlx::query("INSERT INTO repos (id, namespace, name, visibility, storage_backend) VALUES (?, ?, ?, ?, 'local')")
            .bind(&id)
            .bind(&namespace)
            .bind(&name)
            .bind(visibility)
            .execute(&mut *tx)
            .await
            .expect("repo");
        let body: Vec<String> = (0..12)
            .map(|_| format!("word{:03}", rng.below(300)))
            .collect();
        let day = 1 + rng.below(28);
        sqlx::query("INSERT INTO repo_search (repo_id, revision_id, updated_at, files, bytes, topic, body) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(&id)
            .bind(format!("blake3:{i:064}"))
            .bind(format!("2026-11-{day:02}T10:00:00Z"))
            .bind(1 + i64::try_from(rng.below(50)).unwrap_or(0))
            .bind(i64::try_from(rng.below(1_000_000)).unwrap_or(0))
            .bind(format!("cat-{}", rng.below(20)))
            .bind(body.join(" "))
            .execute(&mut *tx)
            .await
            .expect("index");
        seed_facets(&mut tx, &id, &mut rng).await;
    }
    tx.commit().await.expect("commit seed");
}

async fn seed_facets(tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>, id: &str, rng: &mut Lcg) {
    let facets = [
        ("category", format!("cat-{}", rng.below(20))),
        ("category", format!("cat-{}", rng.below(20))),
        ("library", format!("lib-{}", rng.below(10))),
        ("license", format!("lic-{}", rng.below(5))),
    ];
    for (kind, value) in facets {
        sqlx::query("INSERT OR IGNORE INTO repo_facets (repo_id, kind, value) VALUES (?, ?, ?)")
            .bind(id)
            .bind(kind)
            .bind(value)
            .execute(&mut **tx)
            .await
            .expect("facet");
    }
}

/// The audiences and filters of the timing queries: all combinations, varied on purpose.
fn timing_queries() -> Vec<(Audience, ModelFilter, ModelSort)> {
    let audiences = [
        Audience::default(),
        Audience {
            signed_in: true,
            ..Audience::default()
        },
        Audience {
            everything: true,
            ..Audience::default()
        },
        Audience {
            namespaces: vec!["ns001".to_owned()],
            signed_in: true,
            ..Audience::default()
        },
        Audience {
            everything: true,
            only_namespaces: vec!["ns010".to_owned()],
            ..Audience::default()
        },
    ];
    let sorts = [ModelSort::Updated, ModelSort::Name, ModelSort::Size];
    (0..QUERIES)
        .map(|i| {
            let text = match i % 4 {
                0 => String::new(),
                1 => format!("word{:03}", (i * 7) % 300),
                2 => format!("ns0{}", i % 10),
                _ => format!("word{:03} word{:03}", (i * 3) % 300, (i * 11) % 300),
            };
            let filter = ModelFilter {
                text,
                category: (i % 3 == 0).then(|| format!("cat-{}", i % 20)),
                library: (i % 5 == 0).then(|| format!("lib-{}", i % 10)),
                license: (i % 7 == 0).then(|| format!("lic-{}", i % 5)),
                owner: (i % 11 == 0).then(|| format!("ns{:03}", i % 100)),
                tags: Vec::new(),
            };
            (audiences[i % 5].clone(), filter, sorts[i % 3])
        })
        .collect()
}

/// The 95th percentile of the time that a page and its counts take on 10,000 repositories.
#[tokio::test]
#[ignore = "timing test: run with cargo test --release -- --ignored --nocapture"]
async fn list_queries_are_fast_on_ten_thousand_repositories() {
    let store = migrated_memory().await;
    seed(&store, REPOS).await;
    let mut times: Vec<Duration> = Vec::with_capacity(QUERIES);
    for (audience, filter, sort) in timing_queries() {
        let started = Instant::now();
        store
            .find_models(&audience, &filter, sort, crate::ModelStart::Skip(0), 30)
            .await
            .expect("find");
        store
            .count_models(&audience, &filter, 20)
            .await
            .expect("count");
        times.push(started.elapsed());
    }
    times.sort();
    let rank = (QUERIES * 95).div_ceil(100) - 1;
    let p95 = times[rank];
    println!("p95 of find + count over {QUERIES} queries on {REPOS} repositories: {p95:?}");
    assert!(
        p95 < Duration::from_millis(200),
        "95th percentile is {p95:?}, the target is under 200 ms"
    );
}
