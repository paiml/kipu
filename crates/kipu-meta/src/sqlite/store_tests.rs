// SPDX-License-Identifier: Apache-2.0
//! Tests of the SQLite store: store.

use std::sync::Arc;

use kipu_core::{Digest, EntityId, IdKind, Visibility};

use super::sql::store::*;
use super::SqliteStore;
use crate::conformance::run_conformance;
use crate::*;

const OWNER_ID: &str = "acct_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11";
const REPO_ID: &str = "repo_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c12";

async fn migrated_memory() -> SqliteStore {
    let store = SqliteStore::open_memory().await.expect("open memory");
    store.migrate().await.expect("migrate");
    store
}

/// Run a raw statement and report whether the database accepted it.
async fn accepted(store: &SqliteStore, sql: &str) -> bool {
    sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(&store.pool)
        .await
        .is_ok()
}

/// Create an owner, a repository and one empty revision; returns the repo id.
async fn seeded_revision(store: &SqliteStore) -> EntityId {
    let owner = store
        .create_account(NewAccount {
            handle: "owner".to_owned(),
            display_name: "Owner".to_owned(),
            email: "owner@example.test".to_owned(),
            password_hash: "hash".to_owned(),
            instance_admin: false,
        })
        .await
        .expect("account");
    let repo = store
        .create_repo(NewRepo {
            namespace: "owner".to_owned(),
            name: "seed".to_owned(),
            visibility: Visibility::Public,
            storage_backend: "local".to_owned(),
        })
        .await
        .expect("repo");
    let manifest = b"{\"format\":1}".to_vec();
    store
        .commit_revision(CommitRequest {
            repo_id: repo.id,
            ref_name: "refs/heads/main".to_owned(),
            expected_head: None,
            revision_id: Digest::blake3_of(&manifest),
            manifest_bytes: manifest,
            author: owner.id,
            created_at: "2026-12-15T10:11:00Z".to_owned(),
            entries: vec![],
            signatures: Vec::new(),
        })
        .await
        .expect("commit");
    repo.id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conformance_passes_on_a_file_database() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = SqliteStore::open(dir.path().join("kipu-meta.db"))
        .await
        .expect("open file");
    run_conformance(Arc::new(store)).await.expect("conformance");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conformance_passes_on_memory() {
    let store = SqliteStore::open_memory().await.expect("open memory");
    run_conformance(Arc::new(store)).await.expect("conformance");
}

#[tokio::test]
async fn migrations_apply_twice() {
    let store = SqliteStore::open_memory().await.expect("open memory");
    store.migrate().await.expect("first run");
    store.migrate().await.expect("second run");
}

#[tokio::test]
async fn migrations_are_idempotent_across_reopening_a_file() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("kipu-meta.db");
    let first = SqliteStore::open(&path).await.expect("open");
    first.migrate().await.expect("first migrate");
    drop(first);
    let second = SqliteStore::open(&path).await.expect("reopen");
    second.migrate().await.expect("second migrate");
}

#[tokio::test]
async fn foreign_keys_are_enforced() {
    let store = migrated_memory().await;
    let on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
        .fetch_one(&store.pool)
        .await
        .expect("pragma");
    assert_eq!(on, 1);
    let orphan = format!(
        "INSERT INTO repos (id, namespace, name, visibility, storage_backend) \
         VALUES ('{REPO_ID}', 'nobody', 'x', 'public', 'local')"
    );
    assert!(!accepted(&store, &orphan).await);
}

#[tokio::test]
async fn file_database_runs_in_wal_mode() {
    let dir = tempfile::tempdir().expect("temp dir");
    let store = SqliteStore::open(dir.path().join("kipu-meta.db"))
        .await
        .expect("open file");
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(&store.pool)
        .await
        .expect("pragma");
    assert_eq!(mode, "wal");
}

#[tokio::test]
async fn schema_rejects_bad_states_handles_and_ids() {
    let store = migrated_memory().await;
    let mixed_case = format!(
        "INSERT INTO namespaces (handle, kind, owner_id) VALUES ('Mixed', 'account', '{OWNER_ID}')"
    );
    assert!(!accepted(&store, &mixed_case).await);
    let lower_handle = format!(
        "INSERT INTO namespaces (handle, kind, owner_id) VALUES ('bob', 'account', '{OWNER_ID}')"
    );
    assert!(accepted(&store, &lower_handle).await);
    let org_id_as_account = "INSERT INTO accounts (id, handle, display_name, email, \
         password_hash, created_at) \
         VALUES ('org_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11', 'bob', 'B', 'b', 'h', 'now')";
    assert!(!accepted(&store, org_id_as_account).await);
    let bad_visibility = format!(
        "INSERT INTO repos (id, namespace, name, visibility, storage_backend) \
         VALUES ('{REPO_ID}', 'bob', 'x', 'secret', 'local')"
    );
    assert!(!accepted(&store, &bad_visibility).await);
    let upper_hex = format!(
        "INSERT INTO blobs (blake3, size, backend) VALUES ('{}', 1, 'local')",
        "A".repeat(64)
    );
    assert!(!accepted(&store, &upper_hex).await);
}

#[tokio::test]
async fn audit_rows_cannot_be_changed_or_removed() {
    let store = migrated_memory().await;
    store
        .append_audit(AuditEvent {
            at: "2026-12-15T10:11:00Z".to_owned(),
            actor: "system".to_owned(),
            action: "setup.complete".to_owned(),
            target: String::new(),
            detail: String::new(),
            ip: None,
        })
        .await
        .expect("append");
    assert!(!accepted(&store, "UPDATE audit_events SET actor = 'mallory'").await);
    assert!(!accepted(&store, "DELETE FROM audit_events").await);
    assert_eq!(store.list_audit(10).await.expect("list").len(), 1);
}

#[tokio::test]
async fn revisions_are_immutable() {
    let store = migrated_memory().await;
    seeded_revision(&store).await;
    assert!(!accepted(&store, "UPDATE revisions SET author_id = author_id").await);
}

#[tokio::test]
async fn revision_entries_require_stored_blobs() {
    let store = migrated_memory().await;
    seeded_revision(&store).await;
    let dangling = format!(
        "INSERT INTO revision_entries (repo_id, revision_id, path, blake3, size, mode) \
         SELECT repo_id, id, 'x', '{}', 1, 'file' FROM revisions LIMIT 1",
        "b".repeat(64)
    );
    assert!(!accepted(&store, &dangling).await);
}

#[test]
fn to_i64_refuses_values_beyond_the_signed_range() {
    assert_eq!(to_i64(42).unwrap(), 42);
    assert!(to_i64(u64::MAX).is_err());
}

#[test]
fn stored_parsing_reports_corruption() {
    assert!(stored::<Visibility>("public", "visibility").is_ok());
    assert!(matches!(
        stored::<Visibility>("secret", "visibility"),
        Err(MetaError::Invalid(_))
    ));
    assert!(stored_id(IdKind::Repo, OWNER_ID).is_err());
}

/// The SHA-256 hex digest of a test secret.
fn hash_of(secret: &str) -> String {
    Digest::sha256_of(secret.as_bytes()).hex()
}

/// Create an account with the given handle and return it.
async fn account(store: &SqliteStore, handle: &str) -> crate::Account {
    store
        .create_account(NewAccount {
            handle: handle.to_owned(),
            display_name: "Test".to_owned(),
            email: "test@example.test".to_owned(),
            password_hash: "argon2id$test".to_owned(),
            instance_admin: false,
        })
        .await
        .expect("account")
}

#[tokio::test]
async fn migration_0002_adds_instance_admin_and_token_created_at() {
    let store = migrated_memory().await;
    let account_columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('accounts')")
            .fetch_all(&store.pool)
            .await
            .expect("accounts columns");
    assert!(account_columns.iter().any(|c| c == "instance_admin"));
    let token_columns: Vec<String> =
        sqlx::query_scalar("SELECT name FROM pragma_table_info('tokens')")
            .fetch_all(&store.pool)
            .await
            .expect("tokens columns");
    assert!(token_columns.iter().any(|c| c == "created_at"));
}

#[tokio::test]
async fn secret_columns_hold_only_what_was_given() {
    let store = migrated_memory().await;
    let owner = account(&store, "secret-owner").await;
    let stored_password: String =
        sqlx::query_scalar("SELECT password_hash FROM accounts WHERE id = ?")
            .bind(owner.id.to_string())
            .fetch_one(&store.pool)
            .await
            .expect("password hash");
    assert_eq!(stored_password, owner.password_hash);
    let plaintext = "kipu_pat_plaintext_example";
    let token_hash = hash_of(plaintext);
    let token = store
        .create_token(NewToken {
            owner_id: owner.id.to_string(),
            name: "ci".to_owned(),
            token_hash: token_hash.clone(),
            scopes: vec!["models:read".to_owned()],
            namespaces: vec![],
            expires_at: "2030-01-01T00:00:00Z".to_owned(),
        })
        .await
        .expect("token");
    let stored: String = sqlx::query_scalar("SELECT token_hash FROM tokens WHERE id = ?")
        .bind(token.id.to_string())
        .fetch_one(&store.pool)
        .await
        .expect("stored hash");
    assert_eq!(stored, token_hash);
    let tokens_dump: String = sqlx::query_scalar(
        "SELECT group_concat(owner_id || ' ' || name || ' ' || token_hash || ' ' || \
         scopes || ' ' || namespaces || ' ' || expires_at || ' ' || created_at, ' ') \
         FROM tokens",
    )
    .fetch_one(&store.pool)
    .await
    .expect("token dump");
    assert!(!tokens_dump.contains(plaintext));
    assert!(tokens_dump.contains(&token_hash));

    let cookie_hash = hash_of("session-cookie-value");
    store
        .create_session(NewSession {
            id_hash: cookie_hash.clone(),
            account_id: owner.id,
            ip: None,
            user_agent: None,
            expires_at: "2030-01-01T00:00:00Z".to_owned(),
        })
        .await
        .expect("session");
    let session_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM sessions")
        .fetch_all(&store.pool)
        .await
        .expect("session ids");
    assert_eq!(session_ids, vec![cookie_hash]);
}

#[test]
fn token_hashes_must_be_lowercase_hex_of_digest_length() {
    assert!(require_token_hash(&"a".repeat(HASH_HEX_LEN)).is_ok());
    assert!(require_token_hash(&hash_of("kipu")).is_ok());
    let bad = [
        String::new(),
        "abc".to_owned(),
        "A".repeat(HASH_HEX_LEN),
        "g".repeat(HASH_HEX_LEN),
        "a".repeat(HASH_HEX_LEN + 1),
    ];
    for hash in &bad {
        assert!(matches!(
            require_token_hash(hash),
            Err(MetaError::Invalid(_))
        ));
    }
}

#[test]
fn profile_fields_are_bounded() {
    assert!(check_profile(&"n".repeat(DISPLAY_NAME_MAX), "a@example.test").is_ok());
    assert!(check_profile(&"n".repeat(DISPLAY_NAME_MAX + 1), "a@example.test").is_err());
    assert!(check_profile("", "a@example.test").is_err());
    assert!(check_profile("Name", "no-at-sign.example").is_err());
    assert!(check_profile("Name", "").is_err());
    let at_limit = format!("{}@x.io", "a".repeat(EMAIL_MAX - 5));
    assert!(check_profile("Name", &at_limit).is_ok());
    let over = format!("{}@x.io", "a".repeat(EMAIL_MAX - 4));
    assert!(check_profile("Name", &over).is_err());
}

#[test]
fn stored_lists_round_trip_and_reject_corruption() {
    let items = vec!["models:read".to_owned(), "models:write".to_owned()];
    let text = encode_list(&items).expect("encode");
    assert_eq!(decode_list(&text, "scopes").expect("decode"), items);
    assert!(matches!(
        decode_list("not json", "scopes"),
        Err(MetaError::Invalid(_))
    ));
}

#[test]
fn require_changed_reports_a_missing_row() {
    assert!(require_changed(1).is_ok());
    assert!(matches!(require_changed(0), Err(MetaError::NotFound)));
}
