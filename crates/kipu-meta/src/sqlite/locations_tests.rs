// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite store: locations.

use std::path::Path;

use kipu_core::{Digest, EntityId, Visibility};
use sqlx::migrate::Migrator;

use crate::conformance::{new_account, request, MAIN};
use crate::SqliteStore;
use crate::{EntryRow, MetadataStore, NewRepo};

const CREATED: &str = "2026-12-15T10:11:00Z";
const EARLIER: [(&str, &str); 3] = [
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
];

/// Write the migrations that predate 0005 to `dir`, so the migrator can apply only them.
fn write_earlier_migrations(dir: &Path) {
    for (name, sql) in EARLIER {
        std::fs::write(dir.join(name), sql).expect("write migration");
    }
}

/// Insert a blob, a repository's first revision and its reference with plain statements,
/// because the store's own commit path needs the location table that 0005 creates.
async fn seed_before_0005(
    store: &SqliteStore,
    repo: &crate::Repo,
    owner: EntityId,
    data: &[u8],
) -> Digest {
    let digest = Digest::blake3_of(data);
    let size = i64::try_from(data.len()).expect("small test blob");
    sqlx::query("INSERT INTO blobs (blake3, sha256, size, backend) VALUES (?, ?, ?, ?)")
        .bind(digest.hex())
        .bind(Digest::sha256_of(data).hex())
        .bind(size)
        .bind("local")
        .execute(&store.pool)
        .await
        .expect("blob row");
    let manifest = b"{\"format\":1,\"message\":\"first\"}".to_vec();
    let revision = Digest::blake3_of(&manifest);
    sqlx::query("INSERT INTO revisions (repo_id, id, manifest_bytes, author_id, created_at) VALUES (?, ?, ?, ?, ?)")
        .bind(repo.id.to_string())
        .bind(revision.to_string())
        .bind(manifest)
        .bind(owner.to_string())
        .bind(CREATED)
        .execute(&store.pool)
        .await
        .expect("revision row");
    sqlx::query("INSERT INTO revision_entries (repo_id, revision_id, path, blake3, size, mode) VALUES (?, ?, 'weights.bin', ?, ?, 'file')")
        .bind(repo.id.to_string())
        .bind(revision.to_string())
        .bind(digest.hex())
        .bind(size)
        .execute(&store.pool)
        .await
        .expect("entry row");
    sqlx::query("INSERT INTO refs (repo_id, name, revision_id, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)")
        .bind(repo.id.to_string())
        .bind(MAIN)
        .bind(revision.to_string())
        .bind(CREATED)
        .bind(owner.to_string())
        .execute(&store.pool)
        .await
        .expect("ref row");
    revision
}

/// An owner with one public repository on the local backend.
async fn seed_owner_and_repo(store: &SqliteStore) -> (EntityId, crate::Repo) {
    let owner = store
        .create_account(new_account("owner"))
        .await
        .expect("account");
    let repo = store
        .create_repo(NewRepo {
            namespace: "owner".to_owned(),
            name: "model".to_owned(),
            visibility: Visibility::Public,
            storage_backend: "local".to_owned(),
        })
        .await
        .expect("repo");
    (owner.id, repo)
}

/// The migrated store keeps the blob's location and the old revision, and takes a new commit.
async fn check_migrated(
    store: &SqliteStore,
    repo: &crate::Repo,
    owner: EntityId,
    seeded: (Digest, Digest, &[u8]),
) {
    let (digest, revision, data) = seeded;
    assert_eq!(
        store
            .blob_on(digest, "local")
            .await
            .expect("blob_on")
            .map(|b| b.blake3),
        Some(digest),
        "the existing blob is located on its backend after migrating"
    );
    assert_eq!(
        store.blob_backends(digest).await.expect("backends"),
        vec!["local".to_owned()]
    );
    let files = store
        .list_entries(repo.id, revision)
        .await
        .expect("entries");
    assert_eq!(files.len(), 1, "the earlier revision keeps its file");

    let entry = EntryRow {
        path: "weights.bin".to_owned(),
        blake3: digest,
        size: u64::try_from(data.len()).expect("small test blob"),
        mode: "file".to_owned(),
    };
    let next = request(repo.id, MAIN, Some(revision), "second", owner, vec![entry]);
    let second = next.revision_id;
    let previous = store
        .commit_revision(next)
        .await
        .expect("commit after migrating");
    assert_eq!(previous, Some(revision));
    assert_eq!(
        store.get_ref(repo.id, MAIN).await.expect("ref"),
        Some(second),
        "a new commit moves the reference after migrating"
    );
}

#[tokio::test]
async fn populated_database_migrates_and_takes_new_commits() {
    let dir = tempfile::tempdir().expect("tempdir");
    let earlier = dir.path().join("earlier");
    std::fs::create_dir(&earlier).expect("create migrations dir");
    write_earlier_migrations(&earlier);
    let store = SqliteStore::open(dir.path().join("kipu.db"))
        .await
        .expect("open file database");
    Migrator::new(earlier.as_path())
        .await
        .expect("load 0001 to 0003")
        .run(&store.pool)
        .await
        .expect("apply 0001 to 0003");
    let (owner, repo) = seed_owner_and_repo(&store).await;
    let data = b"weights from before 0005";
    let digest = Digest::blake3_of(data);
    let revision = seed_before_0005(&store, &repo, owner, data).await;

    store.migrate().await.expect("migrate to 0005");
    check_migrated(&store, &repo, owner, (digest, revision, data)).await;
}
