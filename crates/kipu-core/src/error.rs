// SPDX-License-Identifier: Apache-2.0
//! Error type shared by every core module.

use thiserror::Error;

/// Result alias for core operations.
pub type Result<T> = std::result::Result<T, CoreError>;

/// Failures raised while parsing or validating core values.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    /// A digest string was not `<algorithm>:<64 lowercase hex>`.
    #[error("invalid digest: {0}")]
    InvalidDigest(String),
    /// An entity id was malformed or had the wrong prefix.
    #[error("invalid id: {0}")]
    InvalidId(String),
    /// A repository path failed validation.
    #[error("invalid path: {0}")]
    InvalidPath(String),
    /// A namespace, repository or reference name failed validation.
    #[error("invalid name: {0}")]
    InvalidName(String),
    /// A manifest was malformed or not in canonical form.
    #[error("manifest not canonical: {0}")]
    ManifestNotCanonical(String),
    /// A key was not in a form that is accepted.
    #[error("{0}")]
    InvalidKey(&'static str),
    /// The writer produced bytes that the reader refuses.
    #[error("manifest does not read back: {0}")]
    ManifestNotReadBack(String),
    /// An unknown enum value was supplied.
    #[error("unknown value: {0}")]
    UnknownValue(String),
}
