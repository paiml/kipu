// SPDX-License-Identifier: Apache-2.0
//! Error type for starting and running the server.

use std::io;
use std::path::PathBuf;

use kipu_meta::MetaError;
use kipu_storage::StorageError;

use crate::config::ConfigError;
use crate::s3_settings::CredentialError;
use crate::setup::SetupError;

/// Failures while opening the stores, running first-run startup, or serving.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The configuration is invalid or names a feature that is not built yet.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The metadata store could not be opened or migrated.
    #[error("metadata store: {0}")]
    Meta(#[from] MetaError),
    /// The database password named in the configuration could not be read.
    #[error("database.password: {0}")]
    DatabasePassword(#[from] CredentialError),
    /// Another running server holds the database, and it did not let go within the wait.
    #[error("Another Kipu server is using this database.")]
    DatabaseInUse,
    /// The blob storage could not be prepared.
    #[error("blob storage: {0}")]
    Storage(#[from] StorageError),
    /// The database lists files on a local backend whose folder holds none.
    #[error(
        "The database lists {files} files in storage \"{name}\", but {} holds none. Check that the \
         disk or network share is mounted there, or restore the files.",
        .root.display()
    )]
    StorageEmpty {
        /// Name of the backend.
        name: String,
        /// Its folder.
        root: PathBuf,
        /// Files that the database lists on it.
        files: u64,
    },
    /// First-run setup or the configured bootstrap failed.
    #[error("first-run setup: {0}")]
    Setup(#[from] SetupError),
    /// A file or the listener could not be used.
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
    /// A value of the `[oidc]` table could not be read at startup. The value is never shown.
    #[error("oidc.{key} cannot be used: {reason}")]
    Oidc {
        /// Key within `[oidc]`.
        key: &'static str,
        /// What went wrong, without the value.
        reason: String,
    },
}
