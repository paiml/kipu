// SPDX-License-Identifier: Apache-2.0
//! Backups and restores on SQLite: round trips, damaged and refused backups, and the schema
//! checks. The PostgreSQL side is in `postgres/live_tests.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use sqlx::Row;

use super::SqliteStore;
use crate::backup_tables::{ColumnType, LEFT_OUT, TABLES};
use crate::conformance::run_conformance;
use crate::conformance_backup::EXTRA_ROWS;
use crate::{BackupEnd, BackupError, BackupStore, MetadataStore};

/// Shadow tables that SQLite creates for the search word index.
const FTS_SHADOWS: &[&str] = &["_config", "_data", "_docsize", "_idx"];

/// A migrated, empty store.
async fn empty() -> SqliteStore {
    let store = SqliteStore::open_memory().await.expect("open");
    store.migrate().await.expect("migrate");
    store
}

/// A store filled through the trait by the conformance suite, and the extra rows.
pub(crate) async fn filled() -> SqliteStore {
    let store = SqliteStore::open_memory().await.expect("open");
    run_conformance(Arc::new(store.clone()))
        .await
        .expect("fill the store through the trait");
    for statement in EXTRA_ROWS {
        sqlx::query(*statement)
            .execute(&store.pool)
            .await
            .expect("insert the extra rows");
    }
    store
}

async fn backup_of(store: &SqliteStore) -> Vec<u8> {
    let mut out = Vec::new();
    store.write_backup(&mut out).await.expect("write a backup");
    out
}

async fn restore(store: &SqliteStore, bytes: &[u8]) -> Result<BackupEnd, BackupError> {
    let mut input = bytes;
    store.read_backup(&mut input).await
}

/// The backup as text, one string per line.
fn lines_of(bytes: &[u8]) -> Vec<String> {
    String::from_utf8(bytes.to_vec())
        .expect("a backup is UTF-8")
        .lines()
        .map(str::to_string)
        .collect()
}

/// The lines of a backup after its first line, which holds the time it was made.
fn body_of(bytes: &[u8]) -> Vec<String> {
    lines_of(bytes).into_iter().skip(1).collect()
}

/// Rows per table name, from the row lines of a backup.
fn rows_per_table(bytes: &[u8]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for line in body_of(bytes) {
        let value: serde_json::Value = serde_json::from_str(&line).expect("a JSON line");
        if let Some(table) = value.get("table").and_then(|table| table.as_str()) {
            *counts.entry(table.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

/// A backup of an empty store whose rows are `rows`, with an end line that counts them.
async fn crafted(rows: &[&str]) -> Vec<u8> {
    let template = lines_of(&backup_of(&empty().await).await);
    let mut text = format!("{}\n", template[0]);
    for row in rows {
        text.push_str(row);
        text.push('\n');
    }
    let end = format!("{{\"rows\":{}}}\n", rows.len());
    text += &end;
    text.into_bytes()
}

/// Checks that the store holds nothing, through its backup.
async fn holds_nothing(store: &SqliteStore) -> bool {
    rows_per_table(&backup_of(store).await).is_empty()
}

/// The backup of a filled store.
async fn filled_backup() -> Vec<u8> {
    backup_of(&filled().await).await
}

/// The first `index` lines of a backup, each ending in a newline.
fn prefix(lines: &[String], index: usize) -> String {
    lines[..index]
        .iter()
        .flat_map(|line| [line.as_str(), "\n"])
        .collect()
}

/// The largest index of at most `wanted` that is a character boundary of `line`.
fn boundary_at(line: &str, wanted: usize) -> usize {
    let mut index = wanted.min(line.len());
    while !line.is_char_boundary(index) {
        index -= 1;
    }
    index
}

#[tokio::test]
async fn a_filled_store_round_trips_line_by_line() {
    let source = filled().await;
    let bytes = backup_of(&source).await;
    let counts = rows_per_table(&bytes);
    let empty_tables: Vec<&str> = TABLES
        .iter()
        .map(|table| table.name)
        .filter(|name| counts.get(*name).copied().unwrap_or(0) == 0)
        .collect();
    assert_eq!(empty_tables, Vec::<&str>::new(), "tables without rows");
    let target = empty().await;
    let end = restore(&target, &bytes).await.expect("restore");
    assert_eq!(
        usize::try_from(end.rows).expect("a row count"),
        body_of(&bytes).len() - 1
    );
    assert_eq!(body_of(&backup_of(&target).await), body_of(&bytes));
}

#[tokio::test]
async fn damage_at_every_line_and_inside_a_line_is_refused_and_leaves_nothing() {
    let bytes = filled_backup().await;
    let lines = lines_of(&bytes);
    let mut cases = Vec::new();
    for index in 1..lines.len() {
        cases.push(prefix(&lines, index));
        let cut = boundary_at(&lines[index], lines[index].len() / 2);
        cases.push(format!("{}{}", prefix(&lines, index), &lines[index][..cut]));
    }
    for damaged in cases {
        let target = empty().await;
        let result = restore(&target, damaged.as_bytes()).await;
        assert!(
            matches!(result, Err(BackupError::Malformed(_))),
            "a truncated backup must be refused, got {result:?}"
        );
        assert!(holds_nothing(&target).await, "a failed restore left rows");
    }
}

#[tokio::test]
async fn a_failed_restore_leaves_the_database_usable() {
    let bytes = filled_backup().await;
    let target = empty().await;
    let mut damaged = bytes.clone();
    damaged.truncate(bytes.len() - 5);
    assert!(restore(&target, &damaged).await.is_err());
    restore(&target, &bytes)
        .await
        .expect("a good backup restores afterwards");
    assert_eq!(body_of(&backup_of(&target).await), body_of(&bytes));
}

/// Replaces the first `from` of every line that has it with `to`, and restores the result.
async fn restore_edited(bytes: &[u8], from: &str, to: &str) -> Result<BackupEnd, BackupError> {
    let edited: Vec<String> = lines_of(bytes)
        .iter()
        .map(|line| line.replacen(from, to, 1))
        .collect();
    let target = empty().await;
    let result = restore(&target, edited.join("\n").as_bytes()).await;
    assert!(holds_nothing(&target).await, "a refused restore left rows");
    result
}

#[tokio::test]
async fn a_flipped_value_type_is_refused() {
    let bytes = filled_backup().await;
    let result = restore_edited(&bytes, "\"instance_admin\":0", "\"instance_admin\":\"0\"").await;
    assert!(
        matches!(result, Err(BackupError::Malformed(_))),
        "{result:?}"
    );
    let result = restore_edited(&bytes, "\"instance_admin\":0", "\"instance_admin\":1.5").await;
    assert!(
        matches!(result, Err(BackupError::Malformed(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn an_unknown_table_or_column_and_a_missing_column_are_refused() {
    let bytes = filled_backup().await;
    let unknown_table =
        restore_edited(&bytes, "\"table\":\"accounts\"", "\"table\":\"sessions\"").await;
    assert!(
        matches!(unknown_table, Err(BackupError::Malformed(_))),
        "{unknown_table:?}"
    );
    let unknown_column = restore_edited(&bytes, "\"row\":{", "\"row\":{\"extra\":1,").await;
    assert!(
        matches!(unknown_column, Err(BackupError::Malformed(_))),
        "{unknown_column:?}"
    );
    let missing = restore_edited(&bytes, "\"instance_admin\":0,", "").await;
    assert!(
        matches!(missing, Err(BackupError::Malformed(_))),
        "{missing:?}"
    );
}

#[tokio::test]
async fn data_after_the_end_line_is_refused() {
    let bytes = filled_backup().await;
    for extra in ["\n", "x\n", "{\"rows\":0}\n"] {
        let mut damaged = bytes.clone();
        damaged.extend_from_slice(extra.as_bytes());
        let target = empty().await;
        let result = restore(&target, &damaged).await;
        assert!(
            matches!(result, Err(BackupError::Malformed(_))),
            "{extra:?}: {result:?}"
        );
        assert!(holds_nothing(&target).await);
    }
}

#[tokio::test]
async fn an_empty_input_is_refused() {
    let result = restore(&empty().await, b"").await;
    assert!(
        matches!(result, Err(BackupError::Malformed(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_restore_into_a_store_with_data_changes_nothing() {
    let bytes = filled_backup().await;
    let target = filled().await;
    let before = body_of(&backup_of(&target).await);
    let result = restore(&target, &bytes).await;
    assert!(matches!(result, Err(BackupError::NotEmpty)), "{result:?}");
    assert_eq!(body_of(&backup_of(&target).await), before);
}

#[tokio::test]
async fn wrong_schema_format_and_version_are_refused() {
    let bytes = filled_backup().await;
    let header = lines_of(&bytes)[0].clone();
    let wrong_schema = restore_edited(&bytes, "\"schema\":10", "\"schema\":7").await;
    assert!(
        matches!(
            wrong_schema,
            Err(BackupError::Schema {
                found: 7,
                expected: 10
            })
        ),
        "{wrong_schema:?}"
    );
    assert!(
        header.contains("\"schema\":10"),
        "the header names the schema"
    );
    let wrong_version = restore_edited(&bytes, "\"version\":1", "\"version\":2").await;
    assert!(
        matches!(wrong_version, Err(BackupError::Malformed(_))),
        "{wrong_version:?}"
    );
    let wrong_format = restore_edited(&bytes, "kipu-backup", "other-backup").await;
    assert!(
        matches!(wrong_format, Err(BackupError::Malformed(_))),
        "{wrong_format:?}"
    );
}

#[tokio::test]
async fn error_texts_never_show_a_value() {
    let marker = "SECRETMARK";
    let accounts_row = format!(
        "{{\"table\":\"accounts\",\"row\":{{\"id\":\"acct_{marker}\",\"handle\":\"{marker}\",\"display_name\":\"d\",\"email\":\"e\",\"password_hash\":\"p\",\"totp_secret\":null,\"state\":\"active\",\"created_at\":\"2026-12-15T10:11:00Z\",\"instance_admin\":0}}}}"
    );
    let settings_row =
        format!("{{\"table\":\"settings\",\"row\":{{\"key\":\"{marker}\",\"value\":5}}}}");
    let duplicate =
        format!("{{\"table\":\"settings\",\"row\":{{\"key\":\"{marker}\",\"value\":\"v\"}}}}");
    let cases = [
        vec![settings_row],
        vec![duplicate.clone(), duplicate],
        vec![accounts_row],
    ];
    for rows in cases {
        let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
        let result = restore(&empty().await, &crafted(&refs).await).await;
        let error = result.expect_err("the crafted backup is refused");
        assert!(!error.to_string().contains(marker), "{error}");
        assert!(!format!("{error:?}").contains(marker), "{error:?}");
    }
}

#[tokio::test]
async fn pending_migrations_work_without_a_migrations_table_and_change_nothing() {
    let store = SqliteStore::open_memory().await.expect("open");
    let pending = store.pending_migrations().await.expect("pending");
    assert_eq!(
        pending.len(),
        10,
        "every migration is pending on a new database"
    );
    let tables: i64 = sqlx::query("SELECT COUNT(*) FROM sqlite_master")
        .fetch_one(&store.pool)
        .await
        .expect("count")
        .get(0);
    assert_eq!(tables, 0, "nothing was created");
    store.migrate().await.expect("migrate");
    let after = store.pending_migrations().await.expect("pending");
    assert_eq!(after, Vec::new(), "nothing is pending after migrate");
}

/// The tables and columns of a migrated database, with their kinds and primary keys.
async fn schema_of(
    store: &SqliteStore,
) -> (
    BTreeSet<String>,
    BTreeMap<String, Vec<(String, String, bool)>>,
) {
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_sqlx%'",
    )
    .fetch_all(&store.pool)
    .await
    .expect("tables");
    let mut columns = BTreeMap::new();
    for name in &names {
        let rows = sqlx::query("SELECT name, type, pk FROM pragma_table_info($1)")
            .bind(name)
            .fetch_all(&store.pool)
            .await
            .expect("columns");
        let found = rows
            .iter()
            .map(|row| {
                let pk: i64 = row.get("pk");
                (
                    row.get::<String, _>("name"),
                    row.get::<String, _>("type"),
                    pk > 0,
                )
            })
            .collect();
        columns.insert(name.clone(), found);
    }
    (names.into_iter().collect(), columns)
}

#[tokio::test]
async fn both_lists_cover_the_real_schema() {
    let store = empty().await;
    let (names, columns) = schema_of(&store).await;
    let mut expected: BTreeSet<String> = TABLES.iter().map(|t| t.name.to_string()).collect();
    expected.extend(LEFT_OUT.iter().map(|(name, _)| name.to_string()));
    expected.extend(
        FTS_SHADOWS
            .iter()
            .map(|suffix| format!("repo_search_words{suffix}")),
    );
    assert_eq!(names, expected, "every table is listed once");
    for table in TABLES {
        let found = &columns[table.name];
        let mut listed: Vec<&str> = table.columns.iter().map(|c| c.name).collect();
        let mut actual: Vec<&str> = found.iter().map(|(name, _, _)| name.as_str()).collect();
        listed.sort_unstable();
        actual.sort_unstable();
        assert_eq!(listed, actual, "columns of {}", table.name);
        for column in table.columns {
            let declared = found.iter().find(|(name, _, _)| name == column.name);
            let kind = declared.map(|(_, kind, _)| kind.as_str());
            let expected_kind = match column.kind {
                ColumnType::Text => "TEXT",
                ColumnType::Integer => "INTEGER",
                ColumnType::Bytes => "BLOB",
            };
            assert_eq!(
                kind,
                Some(expected_kind),
                "type of {}.{}",
                table.name,
                column.name
            );
        }
        let key: BTreeSet<&str> = found
            .iter()
            .filter(|(_, _, pk)| *pk)
            .map(|(n, _, _)| n.as_str())
            .collect();
        let listed_key: BTreeSet<&str> = table.key.iter().copied().collect();
        assert_eq!(key, listed_key, "primary key of {}", table.name);
    }
}
