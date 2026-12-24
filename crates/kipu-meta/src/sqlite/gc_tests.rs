// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite store: gc.

use std::path::Path;

use kipu_core::{Digest, EntityId};
use sqlx::migrate::Migrator;

use crate::conformance::{new_account, new_repo, request, MAIN};
use crate::MetadataStore;
use crate::SqliteStore;

const CREATED: &str = "2026-12-15T10:11:00Z";
const EARLIER: [(&str, &str); 5] = [
    (
        "0001_init.sql",
        include_str!("../../migrations/0001_init.sql"),
    ),
    (
        "0002_instance_admin.sql",
        include_str!("../../migrations/0002_instance_admin.sql"),
    ),
    (
        "0003_upload_sessions.sql",
        include_str!("../../migrations/0003_upload_sessions.sql"),
    ),
    (
        "0004_organizations.sql",
        include_str!("../../migrations/0004_organizations.sql"),
    ),
    (
        "0005_blob_locations.sql",
        include_str!("../../migrations/0005_blob_locations.sql"),
    ),
];

/// Write the migrations that predate 0006 to `dir`, so the migrator can apply only them.
fn write_earlier_migrations(dir: &Path) {
    for (name, sql) in EARLIER {
        std::fs::write(dir.join(name), sql).expect("write migration");
    }
}

/// Insert a revision with plain statements, because 0006 does not exist yet when it is
/// stored. The manifest is kept verbatim, whatever its bytes.
async fn seed_manifest(
    store: &SqliteStore,
    repo: EntityId,
    owner: EntityId,
    manifest: Vec<u8>,
) -> Digest {
    let revision = Digest::blake3_of(&manifest);
    sqlx::query("INSERT INTO revisions (repo_id, id, manifest_bytes, author_id, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(repo.to_string())
        .bind(revision.to_string())
        .bind(manifest)
        .bind(owner.to_string())
        .bind(CREATED)
        .execute(&store.pool)
        .await
        .expect("revision row");
    revision
}

/// A manifest listing `parents`, as stored by the earlier schema.
fn manifest_with_parents(label: &str, parents: &[Digest]) -> Vec<u8> {
    let list: Vec<String> = parents.iter().map(|p| format!("\"{p}\"")).collect();
    format!(
        r#"{{"format":1,"message":"{label}","parents":[{}]}}"#,
        list.join(",")
    )
    .into_bytes()
}

/// The parents recorded for one revision, ordered.
async fn parents_of(store: &SqliteStore, repo: EntityId, revision: Digest) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT parent_id FROM revision_parents \
         WHERE repo_id = ? AND revision_id = ? ORDER BY parent_id",
    )
    .bind(repo.to_string())
    .bind(revision.to_string())
    .fetch_all(&store.pool)
    .await
    .expect("parent rows")
}

/// A file database migrated to 0005 only, with one owner and one repository.
async fn store_before_0006(dir: &Path) -> (SqliteStore, EntityId, EntityId) {
    let earlier = dir.join("earlier");
    std::fs::create_dir(&earlier).expect("create migrations dir");
    write_earlier_migrations(&earlier);
    let store = SqliteStore::open(dir.join("kipu.db"))
        .await
        .expect("open file database");
    Migrator::new(earlier.as_path())
        .await
        .expect("load 0001 to 0005")
        .run(&store.pool)
        .await
        .expect("apply 0001 to 0005");
    let owner = store
        .create_account(new_account("parents"))
        .await
        .expect("account");
    let repo = store
        .create_repo(new_repo("parents", "history"))
        .await
        .expect("repo");
    (store, owner.id, repo.id)
}

#[tokio::test]
async fn migration_fills_parents_from_manifests_stored_before_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (store, owner, repo) = store_before_0006(dir.path()).await;
    let root = seed_manifest(&store, repo, owner, manifest_with_parents("root", &[])).await;
    let second = seed_manifest(
        &store,
        repo,
        owner,
        manifest_with_parents("second", &[root]),
    )
    .await;
    let merge = seed_manifest(
        &store,
        repo,
        owner,
        manifest_with_parents("merge", &[root, second]),
    )
    .await;
    let odd = seed_manifest(&store, repo, owner, b"not json at all".to_vec()).await;

    store.migrate().await.expect("migrate to 0006");

    assert_eq!(parents_of(&store, repo, root).await, Vec::<String>::new());
    assert_eq!(
        parents_of(&store, repo, second).await,
        vec![root.to_string()]
    );
    let mut both = vec![root.to_string(), second.to_string()];
    both.sort();
    assert_eq!(parents_of(&store, repo, merge).await, both);
    assert_eq!(
        parents_of(&store, repo, odd).await,
        Vec::<String>::new(),
        "a manifest that is not JSON records no parents"
    );
}

#[tokio::test]
async fn commits_record_the_head_they_moved_from() {
    let store = SqliteStore::open_memory().await.expect("open memory");
    store.migrate().await.expect("migrate");
    let owner = store
        .create_account(new_account("linear"))
        .await
        .expect("account");
    let repo = store
        .create_repo(new_repo("linear", "line"))
        .await
        .expect("repo");
    let first = request(repo.id, MAIN, None, "one", owner.id, vec![]);
    let first_id = first.revision_id;
    store.commit_revision(first).await.expect("first commit");
    let second = request(repo.id, MAIN, Some(first_id), "two", owner.id, vec![]);
    let second_id = second.revision_id;
    store.commit_revision(second).await.expect("second commit");

    assert_eq!(
        parents_of(&store, repo.id, first_id).await,
        Vec::<String>::new()
    );
    assert_eq!(
        parents_of(&store, repo.id, second_id).await,
        vec![first_id.to_string()]
    );
}
