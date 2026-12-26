// SPDX-License-Identifier: Apache-2.0
//! Writing a backup of the database and restoring one.
//!
//! Statements are built from the table list in `backup_tables`, so a column is named once. Rows
//! are read a page at a time, each page after the key of the last row of the one before, inside
//! one snapshot transaction. A restore runs in one write transaction, which is rolled back when
//! any line is refused.

use async_trait::async_trait;
use kipu_core::timestamp::now_rfc3339;
use serde_json::{json, Map, Value};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Row, Transaction};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufWriter};

use super::{
    begin_snapshot, begin_write, Conn, Db, DbArguments, DbRow, Store, MIGRATIONS_TABLE_COUNT,
    MIGRATOR, RESTORE_FIXUPS,
};
use crate::backup_format::{encode_line, read_line, Cell};
use crate::backup_tables::{find, ColumnType, Table, TABLES};
use crate::{
    BackupEnd, BackupError, BackupHeader, BackupStore, Result, BACKUP_FORMAT, BACKUP_VERSION,
};

/// Rows that one query reads.
const PAGE: usize = 500;
/// Rows that one query reads from a table with a bytes column, whose rows can be megabytes each.
const BYTES_PAGE: usize = 16;

/// Rows that one query reads from `table`.
fn page_rows(table: &Table) -> usize {
    let has_bytes = table
        .columns
        .iter()
        .any(|column| column.kind == ColumnType::Bytes);
    if has_bytes {
        BYTES_PAGE
    } else {
        PAGE
    }
}

#[async_trait]
impl BackupStore for Store {
    async fn pending_migrations(&self) -> Result<Vec<(i64, String)>> {
        let mut conn = self.pool.acquire().await?;
        let applied = applied_versions(&mut conn).await?;
        Ok(MIGRATOR
            .iter()
            .filter(|migration| !applied.contains(&migration.version))
            .map(|migration| (migration.version, migration.description.to_string()))
            .collect())
    }

    async fn write_backup(
        &self,
        out: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> std::result::Result<BackupEnd, BackupError> {
        let mut tx = begin_snapshot(&self.pool).await?;
        let schema = applied_versions(&mut tx)
            .await?
            .into_iter()
            .max()
            .unwrap_or(0);
        let mut out = BufWriter::new(out);
        let header = BackupHeader {
            format: BACKUP_FORMAT.to_string(),
            version: BACKUP_VERSION,
            schema,
            created_at: now_rfc3339(),
        };
        out.write_all(&encode_line(&header)?).await?;
        let mut rows = 0;
        for table in TABLES {
            rows += write_table(&mut tx, table, &mut out).await?;
        }
        out.write_all(&encode_line(&BackupEnd { rows })?).await?;
        out.flush().await?;
        tx.commit().await?;
        Ok(BackupEnd { rows })
    }

    async fn read_backup(
        &self,
        input: &mut (dyn AsyncBufRead + Send + Unpin),
    ) -> std::result::Result<BackupEnd, BackupError> {
        let mut line = Vec::new();
        if !read_line(input, &mut line).await? {
            return Err(BackupError::Malformed("the backup is empty".into()));
        }
        let header = check_header(&line)?;
        let expected = latest_version();
        if header.schema != expected {
            return Err(BackupError::Schema {
                found: header.schema,
                expected,
            });
        }
        let mut tx = begin_write(&self.pool).await?;
        if has_rows(&mut tx).await? {
            return Err(BackupError::NotEmpty);
        }
        let end = restore_rows(&mut tx, input, &mut line).await?;
        for statement in RESTORE_FIXUPS {
            sqlx::query(*statement).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(end)
    }
}

/// The newest migration that this build has.
fn latest_version() -> i64 {
    MIGRATOR
        .iter()
        .map(|migration| migration.version)
        .max()
        .unwrap_or(0)
}

/// Versions of the migrations that the database has applied. Nothing has been applied while the
/// migrations table does not exist.
async fn applied_versions(conn: &mut Conn) -> Result<Vec<i64>> {
    let tables: i64 = sqlx::query_scalar(MIGRATIONS_TABLE_COUNT)
        .fetch_one(&mut *conn)
        .await?;
    if tables == 0 {
        return Ok(Vec::new());
    }
    let versions = sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
        .fetch_all(&mut *conn)
        .await?;
    Ok(versions)
}

/// Checks the first line of a backup and returns its header.
fn check_header(line: &[u8]) -> std::result::Result<BackupHeader, BackupError> {
    let header: BackupHeader = serde_json::from_slice(line)
        .map_err(|_| BackupError::Malformed("the first line is not a backup header".into()))?;
    if header.format != BACKUP_FORMAT {
        return Err(BackupError::Malformed(
            "the file is not a Kipu backup".into(),
        ));
    }
    if header.version != BACKUP_VERSION {
        return Err(BackupError::Malformed(format!(
            "backup format version {} is not supported by this build",
            header.version
        )));
    }
    Ok(header)
}

/// True when any table of the backup holds a row.
async fn has_rows(tx: &mut Transaction<'static, Db>) -> std::result::Result<bool, BackupError> {
    for table in TABLES {
        let sql = format!("SELECT CAST(COUNT(*) AS BIGINT) FROM {}", table.name);
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(sql))
            .fetch_one(&mut **tx)
            .await?;
        if count > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Writes the rows of one table and returns how many there were.
async fn write_table<W: AsyncWrite + Unpin>(
    tx: &mut Transaction<'static, Db>,
    table: &Table,
    out: &mut W,
) -> std::result::Result<u64, BackupError> {
    let mut written = 0;
    let mut after: Option<Vec<Cell>> = None;
    loop {
        let page = read_page(tx, table, after.as_deref()).await?;
        for cells in &page {
            out.write_all(&encode_line(&row_value(table, cells))?)
                .await?;
        }
        written += page.len() as u64;
        match page.last() {
            Some(last) if page.len() == page_rows(table) => after = Some(key_cells(table, last)),
            _ => return Ok(written),
        }
    }
}

/// The next page of rows of `table`, after the key `after` when there is one.
async fn read_page(
    tx: &mut Transaction<'static, Db>,
    table: &Table,
    after: Option<&[Cell]>,
) -> std::result::Result<Vec<Vec<Cell>>, BackupError> {
    let keys = after.map(<[Cell]>::to_vec).unwrap_or_default();
    let sql = page_statement(table, !keys.is_empty());
    let rows = bind_cells(sql, keys).fetch_all(&mut **tx).await?;
    rows.iter()
        .map(|row| read_row(row, table).map_err(BackupError::from))
        .collect()
}

/// The `SELECT` of one page. Keys are compared as a row value, which both databases compare the
/// way they sort.
fn page_statement(table: &Table, keyed: bool) -> String {
    let columns = column_names(table);
    let key = table.key.join(", ");
    let filter = if keyed {
        format!(" WHERE ({key}) > ({})", placeholders(table.key.len()))
    } else {
        String::new()
    };
    format!(
        "SELECT {columns} FROM {}{filter} ORDER BY {key} LIMIT {}",
        table.name,
        page_rows(table)
    )
}

/// The statement that inserts one row of `table`.
fn insert_statement(table: &Table) -> String {
    format!(
        "INSERT INTO {} ({}) VALUES ({})",
        table.name,
        column_names(table),
        placeholders(table.columns.len())
    )
}

fn column_names(table: &Table) -> String {
    table
        .columns
        .iter()
        .map(|column| column.name)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `$1, $2, ..., $count`.
fn placeholders(count: usize) -> String {
    (1..=count)
        .map(|number| format!("${number}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A statement with `cells` bound to its placeholders in order.
fn bind_cells(sql: String, cells: Vec<Cell>) -> Query<'static, Db, DbArguments> {
    cells
        .into_iter()
        .fold(sqlx::query(AssertSqlSafe(sql)), |query, cell| match cell {
            Cell::Text(value) => query.bind(value),
            Cell::Integer(value) => query.bind(value),
            Cell::Bytes(value) => query.bind(value),
        })
}

/// Every column of a row, in the order of the table.
fn read_row(row: &DbRow, table: &Table) -> std::result::Result<Vec<Cell>, sqlx::Error> {
    table
        .columns
        .iter()
        .enumerate()
        .map(|(index, column)| read_cell(row, index, column.kind))
        .collect()
}

fn read_cell(
    row: &DbRow,
    index: usize,
    kind: ColumnType,
) -> std::result::Result<Cell, sqlx::Error> {
    Ok(match kind {
        ColumnType::Text => Cell::Text(row.try_get(index)?),
        ColumnType::Integer => Cell::Integer(row.try_get(index)?),
        ColumnType::Bytes => Cell::Bytes(row.try_get(index)?),
    })
}

/// The values of the primary key of a row.
fn key_cells(table: &Table, cells: &[Cell]) -> Vec<Cell> {
    table
        .key
        .iter()
        .filter_map(|name| table.columns.iter().position(|column| column.name == *name))
        .map(|index| cells[index].clone())
        .collect()
}

/// The line of one row: its table and its columns by name.
fn row_value(table: &Table, cells: &[Cell]) -> Value {
    let row: Map<String, Value> = table
        .columns
        .iter()
        .zip(cells)
        .map(|(column, cell)| (column.name.to_string(), cell.to_json()))
        .collect();
    json!({ "table": table.name, "row": row })
}

/// One parsed line of a backup after the header.
enum Line {
    /// A row of a table.
    Row(&'static Table, Vec<Cell>),
    /// The end line.
    End(BackupEnd),
}

/// Reads the rows and the end line into `tx`. Anything after the end line is refused.
async fn restore_rows(
    tx: &mut Transaction<'static, Db>,
    input: &mut (dyn AsyncBufRead + Send + Unpin),
    line: &mut Vec<u8>,
) -> std::result::Result<BackupEnd, BackupError> {
    let mut rows = 0;
    let mut number = 1;
    loop {
        number += 1;
        if !read_line(input, line).await? {
            return Err(BackupError::Malformed("the backup has no end line".into()));
        }
        match parse_line(line, number)? {
            Line::Row(table, cells) => {
                insert_row(tx, table, cells, number).await?;
                rows += 1;
            }
            Line::End(end) => {
                check_end(end, rows)?;
                return nothing_follows(input, line).await.map(|()| end);
            }
        }
    }
}

/// The end line must be the last one.
async fn nothing_follows(
    input: &mut (dyn AsyncBufRead + Send + Unpin),
    line: &mut Vec<u8>,
) -> std::result::Result<(), BackupError> {
    if read_line(input, line).await? {
        return Err(BackupError::Malformed("data follows the end line".into()));
    }
    Ok(())
}

/// The end line must count the rows that came before it.
fn check_end(end: BackupEnd, rows: u64) -> std::result::Result<(), BackupError> {
    if end.rows == rows {
        return Ok(());
    }
    Err(BackupError::Malformed(format!(
        "the end line counts {} rows and the backup holds {rows}",
        end.rows
    )))
}

/// Parses one line after the header. Error texts name the line only, never a value.
fn parse_line(line: &[u8], number: u64) -> std::result::Result<Line, BackupError> {
    let value: Value =
        serde_json::from_slice(line).map_err(|_| malformed(number, "is not JSON"))?;
    let Value::Object(object) = value else {
        return Err(malformed(number, "is neither a row nor the end line"));
    };
    if object.len() == 1 && object.contains_key("rows") {
        return serde_json::from_value(Value::Object(object))
            .map(Line::End)
            .map_err(|_| malformed(number, "is not a valid end line"));
    }
    parse_row(object, number)
}

/// Checks a row line against the table it names.
fn parse_row(
    mut object: Map<String, Value>,
    number: u64,
) -> std::result::Result<Line, BackupError> {
    let (Some(Value::String(name)), Some(Value::Object(mut values))) =
        (object.remove("table"), object.remove("row"))
    else {
        return Err(malformed(number, "is neither a row nor the end line"));
    };
    let table =
        find(&name).ok_or_else(|| malformed(number, "names a table that is not in the backup"))?;
    if values.len() != table.columns.len() {
        return Err(malformed(number, "does not have the columns of its table"));
    }
    let mut cells = Vec::with_capacity(table.columns.len());
    for column in table.columns {
        let value = values
            .remove(column.name)
            .ok_or_else(|| malformed(number, "does not have the columns of its table"))?;
        let cell = Cell::from_json(column.kind, value)
            .ok_or_else(|| malformed(number, "has a value of the wrong type"))?;
        cells.push(cell);
    }
    Ok(Line::Row(table, cells))
}

/// Inserts one row. The database's own message is dropped, because it can quote the values.
async fn insert_row(
    tx: &mut Transaction<'static, Db>,
    table: &Table,
    cells: Vec<Cell>,
    number: u64,
) -> std::result::Result<(), BackupError> {
    bind_cells(insert_statement(table), cells)
        .execute(&mut **tx)
        .await
        .map(|_| ())
        .map_err(|_| malformed(number, "is refused by the database"))
}

fn malformed(number: u64, problem: &str) -> BackupError {
    BackupError::Malformed(format!("line {number} {problem}"))
}
