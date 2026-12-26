// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite store: jobs.

use std::sync::Arc;

use crate::SqliteStore;
use crate::{JobKind, JobState, MaintenanceStore, MetaError, MetadataStore};

const AT: &str = "2026-03-01T10:00:00Z";

/// Two starts at the same moment on a file database: exactly one run is recorded, the other
/// start is told that a run is going, and the next start works once that run ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_starts_at_once_give_one_run() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = Arc::new(
        SqliteStore::open(dir.path().join("jobs.db"))
            .await
            .expect("open"),
    );
    store.migrate().await.expect("migrate");
    for _ in 0..5 {
        let first = Arc::clone(&store);
        let second = Arc::clone(&store);
        let a = tokio::spawn(async move { first.start_job(JobKind::Gc, "{}", "admin", AT).await });
        let b =
            tokio::spawn(async move { second.start_job(JobKind::Fsck, "{}", "admin", AT).await });
        let results = [
            a.await.expect("join a").expect("start a"),
            b.await.expect("join b").expect("start b"),
        ];
        let winners: Vec<u64> = results.iter().flatten().copied().collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        assert!(store
            .finish_job(winners[0], JobState::Succeeded, "{}", AT)
            .await
            .expect("finish"));
    }
}

/// A refusal that is not the running index stays an error and is not reported as busy.
#[tokio::test]
async fn other_violations_stay_errors() {
    let store = SqliteStore::open_memory().await.expect("open");
    store.migrate().await.expect("migrate");
    let refused = store.start_job(JobKind::Gc, "{}", "", AT).await;
    assert!(matches!(refused, Err(MetaError::Db(_))), "{refused:?}");
    assert!(store
        .latest_job(JobKind::Gc)
        .await
        .expect("latest")
        .is_none());
}
