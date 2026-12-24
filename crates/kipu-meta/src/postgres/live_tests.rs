// SPDX-License-Identifier: Apache-2.0
//! Tests of the PostgreSQL store against a real server. `scripts/postgres-conformance.sh` starts
//! one in a throwaway container and runs them; each test works in a database of its own.

use std::collections::BTreeSet;
use std::sync::Arc;

use sqlx::{Connection, Executor, PgConnection};

use super::PgStore;
use crate::backup_tables::{ColumnType, LEFT_OUT, TABLES};
use crate::conformance::run_conformance;
use crate::sqlite::backup_tests::filled;
use crate::sqlite::SqliteStore;
use crate::{AuditEvent, BackupStore, MetadataStore};
use kipu_core::timestamp::now_rfc3339;

/// A store on a new, empty database of the server that `KIPU_TEST_POSTGRES_URL` names. The
/// variable holds an address without a database name.
async fn fresh(name: &str) -> PgStore {
    let base = std::env::var("KIPU_TEST_POSTGRES_URL").expect("KIPU_TEST_POSTGRES_URL is set");
    let mut admin = PgConnection::connect(&format!("{base}/postgres"))
        .await
        .expect("connect to the server");
    let database = format!("kipu_{name}_{}", uuid::Uuid::now_v7().simple());
    let create = format!("CREATE DATABASE {database}");
    admin
        .execute(sqlx::AssertSqlSafe(create))
        .await
        .expect("create the database");
    PgStore::open(&format!("{base}/{database}"), None)
        .await
        .expect("open the store")
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn passes_the_conformance_suite() {
    let store = fresh("conformance").await;
    run_conformance(Arc::new(store)).await.expect("conformance");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn one_server_at_a_time_holds_the_database() {
    let first = fresh("lock").await;
    let second = PgStore::connect(first.options.clone())
        .await
        .expect("open again");
    assert!(first.claim_server().await.expect("claim"));
    assert!(first.claim_server().await.expect("claim again"));
    assert!(!second.claim_server().await.expect("claim from another"));
    drop(first);
    let mut taken = false;
    for _ in 0..50 {
        taken = second
            .claim_server()
            .await
            .expect("claim after the first ended");
        if taken {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(taken, "the lock ends with the server that held it");
}

/// The whole backup, as one string per line after its header.
async fn body_of<S: BackupStore>(store: &S) -> Vec<String> {
    let mut out = Vec::new();
    store.write_backup(&mut out).await.expect("write a backup");
    String::from_utf8(out)
        .expect("a backup is UTF-8")
        .lines()
        .skip(1)
        .map(str::to_string)
        .collect()
}

/// Restores `bytes` into a migrated, empty store.
async fn restore_into<S: BackupStore + MetadataStore>(store: &S, bytes: &[u8]) {
    store.migrate().await.expect("migrate");
    let mut input = bytes;
    store
        .read_backup(&mut input)
        .await
        .expect("restore the backup");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn sqlite_to_postgres_and_back_gives_identical_lines() {
    let source = filled().await;
    let original = body_of(&source).await;
    let mut bytes = Vec::new();
    source
        .write_backup(&mut bytes)
        .await
        .expect("write a backup");

    let middle = fresh("move").await;
    restore_into(&middle, &bytes).await;
    assert_eq!(
        body_of(&middle).await,
        original,
        "PostgreSQL holds the same lines"
    );

    let back = SqliteStore::open_memory().await.expect("open SQLite");
    let mut again = Vec::new();
    middle
        .write_backup(&mut again)
        .await
        .expect("write a backup");
    restore_into(&back, &again).await;
    assert_eq!(
        body_of(&back).await,
        original,
        "SQLite holds the same lines again"
    );
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn audit_ids_continue_after_a_restore() {
    let source = filled().await;
    let mut bytes = Vec::new();
    source
        .write_backup(&mut bytes)
        .await
        .expect("write a backup");
    let target = fresh("audit_ids").await;
    restore_into(&target, &bytes).await;
    let restored: i64 = sqlx::query_scalar("SELECT MAX(id) FROM audit_events")
        .fetch_one(&target.pool)
        .await
        .expect("highest restored id");
    target
        .append_audit(AuditEvent {
            at: now_rfc3339(),
            actor: "system".into(),
            action: "backup.test".into(),
            target: String::new(),
            detail: String::new(),
            ip: None,
        })
        .await
        .expect("append an audit event after the restore");
    let next: i64 = sqlx::query_scalar("SELECT MAX(id) FROM audit_events")
        .fetch_one(&target.pool)
        .await
        .expect("highest id after the append");
    assert_eq!(next, restored + 1);
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn pending_migrations_on_a_new_database_change_nothing() {
    let store = fresh("pending").await;
    let pending: Vec<i64> = store
        .pending_migrations()
        .await
        .expect("pending migrations")
        .into_iter()
        .map(|(version, _)| version)
        .collect();
    assert_eq!(pending, vec![6, 7, 8, 9, 10]);
    let tables: i64 = sqlx::query_scalar(
        "SELECT CAST(COUNT(*) AS BIGINT) FROM information_schema.tables WHERE table_schema = current_schema()",
    )
    .fetch_one(&store.pool)
    .await
    .expect("count tables");
    assert_eq!(tables, 0, "nothing was created");
}

#[tokio::test]
#[ignore = "needs a PostgreSQL server"]
async fn postgres_schema_matches_both_lists() {
    let store = fresh("schema").await;
    store.migrate().await.expect("migrate");
    let columns: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT table_name, column_name, data_type FROM information_schema.columns \
         WHERE table_schema = current_schema() AND table_name <> '_sqlx_migrations'",
    )
    .fetch_all(&store.pool)
    .await
    .expect("read the columns");
    let mut names: BTreeSet<String> = columns.iter().map(|(table, _, _)| table.clone()).collect();
    names.retain(|name| name != "repo_search_words");
    let mut expected: BTreeSet<String> = TABLES.iter().map(|t| t.name.to_string()).collect();
    expected.extend(LEFT_OUT.iter().map(|(name, _)| name.to_string()));
    expected.remove("repo_search_words");
    assert_eq!(names, expected, "every table is listed once");
    for table in TABLES {
        let mut actual: Vec<&str> = columns
            .iter()
            .filter(|(name, _, _)| name == table.name)
            .map(|(_, column, _)| column.as_str())
            .collect();
        let mut listed: Vec<&str> = table.columns.iter().map(|column| column.name).collect();
        actual.sort_unstable();
        listed.sort_unstable();
        assert_eq!(listed, actual, "columns of {}", table.name);
        for column in table.columns {
            let kind = columns
                .iter()
                .find(|(name, found, _)| name == table.name && found == column.name)
                .map(|(_, _, kind)| kind.as_str());
            assert_eq!(
                kind,
                Some(pg_type(column.kind)),
                "type of {}.{}",
                table.name,
                column.name
            );
        }
    }
}

/// The PostgreSQL type that a backup column of this kind has.
fn pg_type(kind: ColumnType) -> &'static str {
    match kind {
        ColumnType::Text => "text",
        ColumnType::Integer => "bigint",
        ColumnType::Bytes => "bytea",
    }
}
