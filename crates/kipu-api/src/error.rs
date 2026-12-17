// SPDX-License-Identifier: Apache-2.0
//! Error type for starting and running the server.

use std::io;

use kipu_meta::MetaError;
use kipu_storage::StorageError;

use crate::config::ConfigError;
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
    /// The blob storage could not be prepared.
    #[error("blob storage: {0}")]
    Storage(#[from] StorageError),
    /// First-run setup or the configured bootstrap failed.
    #[error("first-run setup: {0}")]
    Setup(#[from] SetupError),
    /// A file or the listener could not be used.
    #[error("I/O: {0}")]
    Io(#[from] io::Error),
}
