// SPDX-License-Identifier: Apache-2.0
//! Blob storage: the `BlobStore` contract, byte streams and shared helpers.
//!
//! Backends implement [`BlobStore`]. The local-path backend lives in [`local`],
//! and [`conformance`] holds checks that any backend can run against itself.

pub mod conformance;
pub mod error;
pub mod local;
pub mod s3;

mod s3_http;
mod s3_upload;

#[cfg(test)]
mod fake_s3;
#[cfg(test)]
mod s3_live;
#[cfg(test)]
mod s3_tests;

use std::io;
use std::ops::Range;
use std::pin::Pin;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{Stream, StreamExt};
use kipu_core::{Algorithm, Digest};

pub use error::{Result, StorageError};
pub use local::LocalStore;
pub use s3::{S3Config, S3Store};

/// A boxed, pinned stream of byte chunks.
pub type ByteStream = Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>;

/// What a backend can do, so callers adapt instead of matching on backend type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Clients can transfer directly with presigned URLs.
    pub presigned_urls: bool,
    /// Large objects can be uploaded in parts.
    pub multipart: bool,
    /// A finished write is committed by an atomic rename.
    pub atomic_rename: bool,
    /// Largest object the backend accepts, if it has a limit.
    pub max_object_size: Option<u64>,
}

/// Content-addressed blob storage behind one contract for every backend.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Stream `data` in as the blob named `expected`; the digest is checked before the blob is visible.
    async fn put(&self, expected: &Digest, data: ByteStream) -> Result<u64>;
    /// Stream a blob, or only the byte `range` of it.
    async fn get(&self, digest: &Digest, range: Option<Range<u64>>) -> Result<ByteStream>;
    /// Size of the blob, or `None` when it is absent.
    async fn head(&self, digest: &Digest) -> Result<Option<u64>>;
    /// Remove a blob; removing an absent blob succeeds.
    async fn delete(&self, digest: &Digest) -> Result<()>;
    /// Digests whose hex form starts with `prefix` (empty matches all).
    async fn list(&self, prefix: &str) -> Result<Vec<Digest>>;
    /// Optional features this backend supports.
    fn capabilities(&self) -> Capabilities;
    /// Whether the backend answers and lets this server read it.
    async fn probe(&self) -> Result<()> {
        Ok(())
    }
}

/// Reject any digest that is not a BLAKE3 blob key.
pub fn ensure_blake3(digest: &Digest) -> Result<()> {
    match digest.algorithm() {
        Algorithm::Blake3 => Ok(()),
        Algorithm::Sha256 => Err(StorageError::Unsupported),
    }
}

/// Resolve an optional byte range against a blob of `size` bytes.
pub fn resolve_range(range: Option<Range<u64>>, size: u64) -> Result<Range<u64>> {
    match range {
        None => Ok(0..size),
        Some(r) if r.start <= r.end && r.end <= size => Ok(r),
        Some(_) => Err(StorageError::RangeNotSatisfiable),
    }
}

/// A stream that yields `data` as a single chunk.
pub fn bytes_stream(data: Vec<u8>) -> ByteStream {
    let chunk: io::Result<Bytes> = Ok(Bytes::from(data));
    Box::pin(futures::stream::iter(vec![chunk]))
}

/// A stream that yields `data` in pieces of at most `chunk_size` bytes.
pub fn chunked_stream(data: &[u8], chunk_size: usize) -> ByteStream {
    let chunks: Vec<io::Result<Bytes>> = data
        .chunks(chunk_size.max(1))
        .map(|piece| Ok(Bytes::copy_from_slice(piece)))
        .collect();
    Box::pin(futures::stream::iter(chunks))
}

/// Read a stream to its end and return the concatenated bytes.
pub async fn collect(mut stream: ByteStream) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failing_stream() -> ByteStream {
        let items: Vec<io::Result<Bytes>> = vec![
            Ok(Bytes::from_static(b"abc")),
            Err(io::Error::other("connection reset")),
        ];
        Box::pin(futures::stream::iter(items))
    }

    #[tokio::test]
    async fn bytes_stream_round_trips_through_collect() {
        let out = collect(bytes_stream(b"hello".to_vec())).await.unwrap();
        assert_eq!(out, b"hello");
        let empty = collect(bytes_stream(Vec::new())).await.unwrap();
        assert_eq!(empty.len(), 0);
    }

    #[tokio::test]
    async fn chunked_stream_splits_and_reassembles() {
        let data: Vec<u8> = (0u8..=250).collect();
        let out = collect(chunked_stream(&data, 7)).await.unwrap();
        assert_eq!(out, data);
    }

    #[tokio::test]
    async fn chunked_stream_with_zero_size_still_yields_all_bytes() {
        let out = collect(chunked_stream(b"xyz", 0)).await.unwrap();
        assert_eq!(out, b"xyz");
    }

    #[tokio::test]
    async fn collect_propagates_stream_errors() {
        assert!(collect(failing_stream()).await.is_err());
    }

    #[test]
    fn ensure_blake3_rejects_sha256_only() {
        let blake = Digest::blake3_of(b"x");
        let sha = Digest::sha256_of(b"x");
        assert!(ensure_blake3(&blake).is_ok());
        assert!(matches!(
            ensure_blake3(&sha),
            Err(StorageError::Unsupported)
        ));
    }

    fn reversed() -> Range<u64> {
        let (lo, hi) = (5u64, 3u64);
        lo..hi
    }

    #[test]
    fn resolve_range_accepts_valid_and_rejects_invalid() {
        assert_eq!(resolve_range(None, 10).unwrap(), 0..10);
        assert_eq!(resolve_range(Some(2..5), 10).unwrap(), 2..5);
        assert_eq!(resolve_range(Some(10..10), 10).unwrap(), 10..10);
        assert!(matches!(
            resolve_range(Some(8..11), 10),
            Err(StorageError::RangeNotSatisfiable)
        ));
        assert!(matches!(
            resolve_range(Some(reversed()), 10),
            Err(StorageError::RangeNotSatisfiable)
        ));
    }

    #[test]
    fn blob_store_is_object_safe() {
        fn takes_dyn(_store: &dyn BlobStore) {}
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path()).unwrap();
        takes_dyn(&store);
    }
}
