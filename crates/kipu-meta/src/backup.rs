// SPDX-License-Identifier: Apache-2.0
//! Backups: writing the whole database as one stream of lines, and reading it into an empty one.
//!
//! The format does not depend on the database, so a backup of a SQLite instance can be restored
//! into PostgreSQL and the other way around. The first line is a [`BackupHeader`], every further
//! line is one row, and the last line is a [`BackupEnd`], which a truncated file does not have.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncWrite};

/// Names the format in the first line.
pub const BACKUP_FORMAT: &str = "kipu-backup";
/// Version of the format that this build writes and reads.
pub const BACKUP_VERSION: u32 = 1;

/// First line of a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupHeader {
    /// Always [`BACKUP_FORMAT`].
    pub format: String,
    /// The version of the format.
    pub version: u32,
    /// Number of the newest schema migration of the database that was saved.
    pub schema: i64,
    /// When the backup began, RFC 3339 UTC.
    pub created_at: String,
}

/// Last line of a backup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEnd {
    /// Rows between the first line and this one.
    pub rows: u64,
}

/// Why a backup could not be written or restored.
#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    /// The database failed.
    #[error(transparent)]
    Store(#[from] crate::MetaError),
    /// Reading or writing the stream failed.
    #[error("cannot read or write the backup: {0}")]
    Io(#[from] std::io::Error),
    /// The stream is not a complete, undamaged backup.
    #[error("not a usable backup: {0}")]
    Malformed(String),
    /// The backup was made at another schema version than this build has.
    #[error("the backup has schema version {found} and this build has {expected}; restore it with the kipu version that wrote it, then upgrade")]
    Schema {
        /// Version in the backup.
        found: i64,
        /// Version of this build.
        expected: i64,
    },
    /// The target database already holds data.
    #[error("the database is not empty")]
    NotEmpty,
}

/// Saving and restoring the database.
#[async_trait]
pub trait BackupStore: Send + Sync {
    /// Numbers of the migrations that this build has and the database has not, oldest first. The
    /// database is not changed, also when it is empty.
    async fn pending_migrations(&self) -> crate::Result<Vec<(i64, String)>>;
    /// Write a consistent copy of the database, while a server may be using it. Left out are
    /// sessions, uploads in progress, runs of jobs, garbage collection marks and the search index.
    async fn write_backup(
        &self,
        out: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<BackupEnd, BackupError>;
    /// Fill an empty, migrated database from a backup, in one transaction: after an error nothing
    /// was changed.
    async fn read_backup(
        &self,
        input: &mut (dyn AsyncBufRead + Send + Unpin),
    ) -> Result<BackupEnd, BackupError>;
}

impl From<sqlx::Error> for BackupError {
    fn from(error: sqlx::Error) -> Self {
        Self::Store(error.into())
    }
}
