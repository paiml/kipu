// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite store: orgs.

use kipu_core::{EntityId, OrgRole};

use crate::conformance::new_account;
use crate::SqliteStore;
use crate::{MemberChange, MetadataStore, OrgProfile, OrgStore};

const AT: &str = "2026-12-16T10:00:00Z";

async fn account(store: &SqliteStore, handle: &str) -> EntityId {
    store
        .create_account(new_account(handle))
        .await
        .expect("create account")
        .id
}

/// Two owners demoting each other at the same moment: one wins, the other is refused as the
/// last owner, and the organization keeps exactly one owner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_owners_demoting_each_other_leave_one() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = SqliteStore::open(dir.path().join("orgs-race.db"))
        .await
        .expect("open");
    store.migrate().await.expect("migrate");
    let a = account(&store, "race-owner-a").await;
    let b = account(&store, "race-owner-b").await;
    let org = store
        .create_org("race-org", OrgProfile::named("Race"), a)
        .await
        .expect("create org");
    store
        .invite(org.id, b, OrgRole::Owner, a, AT)
        .await
        .expect("invite");
    store
        .accept_invitation(org.id, b)
        .await
        .expect("accept invitation");
    for _ in 0..5 {
        store
            .set_member_role(org.id, a, OrgRole::Owner)
            .await
            .expect("restore a");
        store
            .set_member_role(org.id, b, OrgRole::Owner)
            .await
            .expect("restore b");
        let (first, second) = tokio::join!(
            store.set_member_role(org.id, a, OrgRole::Member),
            store.set_member_role(org.id, b, OrgRole::Member)
        );
        let results = [first.expect("first"), second.expect("second")];
        assert_eq!(
            results
                .iter()
                .filter(|r| **r == MemberChange::LastOwner)
                .count(),
            1,
            "{results:?}"
        );
        let owners = store
            .list_members(org.id)
            .await
            .expect("members")
            .iter()
            .filter(|m| m.role == OrgRole::Owner)
            .count();
        assert_eq!(owners, 1);
    }
}

/// An owner whose account is suspended cannot run the organization, so the active one stays.
#[tokio::test]
async fn a_suspended_owner_is_not_a_spare_owner() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = SqliteStore::open(dir.path().join("orgs-suspended.db"))
        .await
        .expect("open");
    store.migrate().await.expect("migrate");
    let active = account(&store, "active-owner").await;
    let suspended = account(&store, "suspended-owner").await;
    let org = store
        .create_org("half-org", OrgProfile::named("Half"), active)
        .await
        .expect("create org");
    store
        .invite(org.id, suspended, OrgRole::Owner, active, AT)
        .await
        .expect("invite");
    store
        .accept_invitation(org.id, suspended)
        .await
        .expect("accept invitation");
    sqlx::query("UPDATE accounts SET state = 'suspended' WHERE id = ?")
        .bind(suspended.to_string())
        .execute(&store.pool)
        .await
        .expect("suspend");
    let leaving = store.remove_member(org.id, active).await.expect("leave");
    assert_eq!(leaving, MemberChange::LastOwner);
    let removed = store
        .remove_member(org.id, suspended)
        .await
        .expect("remove");
    assert_eq!(removed, MemberChange::Changed);
}
