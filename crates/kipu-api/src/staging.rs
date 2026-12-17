// SPDX-License-Identifier: Apache-2.0
//! Upload parts on local disk, under `{data_dir}/uploads/{session id}/`.
//!
//! A part is written to a temporary name and renamed into place, so a part file is always whole
//! and sending the same part again replaces it. Staged parts belong to the node that received
//! them; running several nodes needs shared staging or sticky routing.

use std::io;
use std::path::{Path, PathBuf};

use axum::body::Body;
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use kipu_core::EntityId;
use kipu_storage::ByteStream;
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

/// Directory of staged uploads, inside the data directory.
const UPLOADS_DIR: &str = "uploads";

/// Why a part could not be stored.
#[derive(Debug)]
pub(crate) enum PartError {
    /// The body is not exactly the size this part must have.
    WrongLength {
        /// Bytes the part must have.
        expected: u64,
    },
    /// The body could not be read or the file could not be written.
    Io(io::Error),
}

impl From<io::Error> for PartError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Directory that holds the parts of one session.
pub(crate) fn session_dir(data_dir: &Path, id: EntityId) -> PathBuf {
    data_dir.join(UPLOADS_DIR).join(id.to_string())
}

fn part_path(dir: &Path, number: u32) -> PathBuf {
    dir.join(format!("{number}.part"))
}

/// Number of parts a blob of `size` bytes has: at least one, so an empty blob is one empty part.
pub(crate) fn part_count(size: u64, part_size: u64) -> u32 {
    let parts = size.div_ceil(part_size).max(1);
    u32::try_from(parts).unwrap_or(u32::MAX)
}

/// Bytes part `number` (from 1) must have in a blob of `size` bytes.
pub(crate) fn expected_part_len(size: u64, part_size: u64, number: u32) -> u64 {
    let before = u64::from(number - 1) * part_size;
    size.saturating_sub(before).min(part_size)
}

/// Parts stored with the right length, in ascending order.
pub(crate) async fn received_parts(dir: &Path, size: u64, part_size: u64) -> Vec<u32> {
    let mut received = Vec::new();
    for number in 1..=part_count(size, part_size) {
        let want = expected_part_len(size, part_size, number);
        match fs::metadata(part_path(dir, number)).await {
            Ok(meta) if meta.len() == want => received.push(number),
            _ => {}
        }
    }
    received
}

/// Stream `body` into part `number`, check its length and return its BLAKE3 as hex.
pub(crate) async fn write_part(
    dir: &Path,
    number: u32,
    expected: u64,
    body: Body,
) -> Result<String, PartError> {
    fs::create_dir_all(dir).await?;
    let temp = dir.join(format!("{number}.{:016x}.tmp", rand::random::<u64>()));
    let outcome = stream_to_file(&temp, expected, body).await;
    match outcome {
        Ok(hex) => {
            fs::rename(&temp, part_path(dir, number)).await?;
            Ok(hex)
        }
        Err(err) => {
            let _ = fs::remove_file(&temp).await;
            Err(err)
        }
    }
}

async fn stream_to_file(path: &Path, expected: u64, body: Body) -> Result<String, PartError> {
    let mut file = fs::File::create(path).await?;
    let mut hasher = blake3::Hasher::new();
    let mut received = 0u64;
    let mut chunks = body.into_data_stream();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        received += chunk.len() as u64;
        if received > expected {
            return Err(PartError::WrongLength { expected });
        }
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
    }
    if received != expected {
        return Err(PartError::WrongLength { expected });
    }
    file.flush().await?;
    Ok(hasher.finalize().to_hex().to_string())
}

/// The staged parts `1..=parts`, in order, as one byte stream.
pub(crate) fn assembled(dir: &Path, parts: u32) -> ByteStream {
    let paths: Vec<PathBuf> = (1..=parts).map(|n| part_path(dir, n)).collect();
    let chunks = stream::iter(paths)
        .then(|path| async move {
            match fs::File::open(&path).await {
                Ok(file) => ReaderStream::with_capacity(file, 256 * 1024).boxed(),
                Err(err) => stream::once(async move { Err::<Bytes, io::Error>(err) }).boxed(),
            }
        })
        .flatten();
    Box::pin(chunks)
}

/// Delete a session's staged parts. A missing directory is not an error.
pub(crate) async fn remove_session(dir: &Path) {
    if let Err(err) = fs::remove_dir_all(dir).await {
        if err.kind() != io::ErrorKind::NotFound {
            tracing::warn!(error = %err, "removing staged upload parts failed");
        }
    }
}
