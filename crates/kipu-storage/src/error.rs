// SPDX-License-Identifier: Apache-2.0
//! Errors raised by blob storage backends.

use kipu_core::Digest;
use thiserror::Error;

/// Result alias for storage operations.
pub type Result<T> = std::result::Result<T, StorageError>;

/// Failures raised by a `BlobStore` implementation.
#[derive(Debug, Error)]
pub enum StorageError {
    /// No blob is stored under this digest.
    #[error("blob not found: {0}")]
    NotFound(Digest),
    /// The bytes written do not hash to the digest the caller claimed.
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Digest the caller claimed for the bytes.
        expected: Digest,
        /// Digest the bytes actually hash to.
        actual: Digest,
    },
    /// An underlying I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The requested byte range lies outside the blob or is reversed.
    #[error("requested byte range is not satisfiable")]
    RangeNotSatisfiable,
    /// The digest algorithm or operation is not supported by this store.
    #[error("unsupported digest algorithm or operation")]
    Unsupported,
    /// The backend failed or refused a request. The message never holds a URL, key or secret.
    #[error("storage backend: {0}")]
    Backend(String),
}
