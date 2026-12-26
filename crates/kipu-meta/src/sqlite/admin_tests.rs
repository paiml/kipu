// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite store: admin.

use crate::conformance::new_account;
use crate::SqliteStore;
use crate::{AdminChange, MetadataStore, NewAccount};

async fn admin(store: &SqliteStore, handle: &str) -> kipu_core::EntityId {
    store
        .create_account(NewAccount {
            instance_admin: true,
            ..new_account(handle)
        })
        .await
        .expect("create admin")
        .id
}

/// Two administrators demoting each other at the same moment: one wins, the other is told
/// it would leave nobody, and the instance keeps exactly one administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_demotions_at_once_leave_one_administrator() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = SqliteStore::open(dir.path().join("race.db"))
        .await
        .expect("open");
    store.migrate().await.expect("migrate");
    let a = admin(&store, "race-a").await;
    let b = admin(&store, "race-b").await;
    for _ in 0..5 {
        store.set_instance_admin(a, true).await.expect("restore a");
        store.set_instance_admin(b, true).await.expect("restore b");
        let (first, second) = tokio::join!(
            store.set_instance_admin(a, false),
            store.set_instance_admin(b, false)
        );
        let results = [first.expect("first"), second.expect("second")];
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == AdminChange::LastAdmin)
                .count(),
            1,
            "{results:?}"
        );
        assert_eq!(store.system_stats().await.expect("stats").admins, 1);
    }
}

/// An administrator who cannot sign in is not a spare: the one who can keeps the role.
#[tokio::test]
async fn a_suspended_administrator_does_not_count() {
    let store = SqliteStore::open_memory().await.expect("open");
    store.migrate().await.expect("migrate");
    let active = admin(&store, "active-admin").await;
    let suspended = admin(&store, "suspended-admin").await;
    sqlx::query("UPDATE accounts SET state = 'suspended' WHERE id = ?")
        .bind(suspended.to_string())
        .execute(&store.pool)
        .await
        .expect("suspend");
    assert_eq!(store.system_stats().await.expect("stats").admins, 1);
    assert_eq!(
        store
            .set_instance_admin(active, false)
            .await
            .expect("demote"),
        AdminChange::LastAdmin
    );
}
