// SPDX-License-Identifier: Apache-2.0
//! Streaming digests of local files and downloaded blobs. Files are read in 1 MiB chunks and
//! never whole.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use futures::{stream, StreamExt, TryStreamExt};
use kipu_core::manifest::Mode;
use kipu_core::{Algorithm, Digest};
use sha2::{Digest as _, Sha256};

use crate::error::{ClientError, Result};
use crate::scan::LocalFile;

/// Read size of every streamed hash, in bytes.
pub(crate) const CHUNK_BYTES: usize = 1024 * 1024;

/// A local file with its digests, ready to be declared in a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HashedFile {
    pub(crate) path: String,
    pub(crate) fs_path: PathBuf,
    pub(crate) mode: Mode,
    pub(crate) blake3: Digest,
    pub(crate) sha256: Digest,
    pub(crate) size: u64,
}

/// BLAKE3 and SHA-256 of one file, with its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileDigests {
    pub(crate) blake3: Digest,
    pub(crate) sha256: Digest,
    pub(crate) size: u64,
}

/// Hash each file, with up to `parallel` files in flight, keeping the input order.
pub(crate) async fn hash_all(files: Vec<LocalFile>, parallel: usize) -> Result<Vec<HashedFile>> {
    stream::iter(files)
        .map(hash_one)
        .buffered(parallel.max(1))
        .try_collect()
        .await
}

async fn hash_one(local: LocalFile) -> Result<HashedFile> {
    let fs_path = local.fs_path.clone();
    let digests = blocking(move || hash_file(&fs_path)).await?;
    Ok(HashedFile {
        path: local.path,
        fs_path: local.fs_path,
        mode: local.mode,
        blake3: digests.blake3,
        sha256: digests.sha256,
        size: digests.size,
    })
}

/// Run blocking file work on the blocking pool and map its failures to `ClientError`.
pub(crate) async fn blocking<T, F>(work: F) -> Result<T>
where
    F: FnOnce() -> io::Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|err| ClientError::Io(io::Error::other(err)))?
        .map_err(ClientError::from)
}

/// BLAKE3 and SHA-256 of a file, read once.
pub(crate) fn hash_file(path: &Path) -> io::Result<FileDigests> {
    let mut file = File::open(path)?;
    let mut blake3 = blake3::Hasher::new();
    let mut sha256 = Sha256::new();
    let size = for_each_chunk(&mut file, |chunk| {
        blake3.update(chunk);
        sha256.update(chunk);
    })?;
    Ok(FileDigests {
        blake3: digest_of(&blake3),
        sha256: Digest::new(Algorithm::Sha256, sha256.finalize().into()),
        size,
    })
}

/// BLAKE3 of the first `len` bytes of a file, as a hasher that can take more input.
pub(crate) fn blake3_prefix(path: &Path, len: u64) -> io::Result<blake3::Hasher> {
    let mut file = File::open(path)?.take(len);
    let mut hasher = blake3::Hasher::new();
    for_each_chunk(&mut file, |chunk| {
        hasher.update(chunk);
    })?;
    Ok(hasher)
}

/// The BLAKE3 digest a hasher has seen so far.
pub(crate) fn digest_of(hasher: &blake3::Hasher) -> Digest {
    Digest::new(Algorithm::Blake3, *hasher.finalize().as_bytes())
}

/// Feed every chunk of `reader` to `visit`, returning the number of bytes read.
pub(crate) fn for_each_chunk<R: Read>(
    reader: &mut R,
    mut visit: impl FnMut(&[u8]),
) -> io::Result<u64> {
    let mut buffer = vec![0u8; CHUNK_BYTES];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            return Ok(total);
        }
        visit(&buffer[..read]);
        total += read as u64;
    }
}
