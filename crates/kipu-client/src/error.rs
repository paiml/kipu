// SPDX-License-Identifier: Apache-2.0
//! Errors returned by `kipu-client`.

use kipu_core::{CoreError, Digest};
use thiserror::Error;

/// Result alias for client calls.
pub(crate) type Result<T> = std::result::Result<T, ClientError>;

/// Everything that can go wrong in a client call.
#[derive(Debug, Error)]
pub enum ClientError {
    /// The configuration cannot be used, for example an endpoint without an http(s) scheme.
    #[error("configuration: {0}")]
    Config(String),
    /// A local file or directory could not be read or written.
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// The HTTP transport failed before a complete answer arrived.
    #[error("HTTP: {0}")]
    Http(#[from] reqwest::Error),
    /// The server answered with an error status. `slug` is the last segment of the problem type.
    #[error("server answered {status} {slug}: {detail}")]
    Problem {
        /// HTTP status code.
        status: u16,
        /// Problem slug such as `ref-moved`, empty when the body was not a problem document.
        slug: String,
        /// Human-readable detail from the server.
        detail: String,
        /// Request id from the server, empty when absent.
        request_id: String,
    },
    /// The server's answer does not follow the contract.
    #[error("protocol: {0}")]
    Protocol(String),
    /// A downloaded blob does not hash to the digest the tree names.
    #[error("digest mismatch for {path}: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Repository path of the file.
        path: String,
        /// Digest the tree names.
        expected: Digest,
        /// Digest of the bytes received.
        actual: Digest,
    },
    /// The branch moved after the client read it. `current` is the head named by the server.
    #[error("the reference moved on the server")]
    RefMoved {
        /// The current head, when the server's detail names a parseable one.
        current: Option<Digest>,
    },
    /// The directory holds no files, so there is nothing to commit.
    #[error("nothing to commit: the directory holds no files")]
    NothingToCommit,
    /// A local or repository path is not allowed.
    #[error("invalid path: {0}")]
    InvalidPath(String),
}

impl From<CoreError> for ClientError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::InvalidPath(reason) => Self::InvalidPath(reason),
            other => Self::Protocol(other.to_string()),
        }
    }
}
