// SPDX-License-Identifier: Apache-2.0
//! Blob transfer for a push: preupload negotiation, part upload with retry and completion.

use std::collections::{HashMap, HashSet};
use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;

use futures::{stream, StreamExt, TryStreamExt};
use kipu_core::wire::{
    CompleteRequest, FileDecl, MissingBlob, PreuploadRequest, PreuploadResponse,
};
use kipu_core::Digest;
use reqwest::header::{CONTENT_TYPE, ETAG};
use reqwest::Response;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::api::{self, Repo};
use crate::error::{ClientError, Result};
use crate::hashing::HashedFile;
use crate::http::Http;

/// Retries after the first attempt of a part, for 5xx answers and connection errors.
const MAX_RETRIES: u32 = 3;
/// Wait before the first retry; each further retry waits one step longer.
const BACKOFF_STEP: Duration = Duration::from_millis(100);

/// What a push sent: the blobs it completed and the bytes of the parts it sent.
#[derive(Debug, Default)]
pub(crate) struct UploadStats {
    pub(crate) uploaded: HashSet<Digest>,
    pub(crate) bytes: u64,
}

/// Negotiate the missing blobs and upload them, with up to `parallel` blobs in flight.
pub(crate) async fn upload_missing(
    http: &Http,
    repo: Repo<'_>,
    files: &[HashedFile],
    parallel: usize,
) -> Result<UploadStats> {
    let response = preupload(http, repo, files).await?;
    let sources: HashMap<Digest, &HashedFile> =
        files.iter().map(|file| (file.blake3, file)).collect();
    let jobs = pair_with_sources(&response.missing, &sources)?;
    let done: Vec<(Digest, u64)> = stream::iter(jobs)
        .map(|(blob, source)| upload_blob(http, blob, source))
        .buffer_unordered(parallel.max(1))
        .try_collect()
        .await?;
    Ok(UploadStats {
        uploaded: done.iter().map(|(digest, _)| *digest).collect(),
        bytes: done.iter().map(|(_, sent)| sent).sum(),
    })
}

async fn preupload(http: &Http, repo: Repo<'_>, files: &[HashedFile]) -> Result<PreuploadResponse> {
    let request = PreuploadRequest {
        files: files.iter().map(file_decl).collect(),
    };
    api::preupload(http, repo, &request).await
}

fn file_decl(file: &HashedFile) -> FileDecl {
    FileDecl {
        path: file.path.clone(),
        size: file.size,
        blake3: file.blake3,
        sha256: file.sha256,
    }
}

/// Match each missing blob to a local file with the same digest. The server must not ask for
/// bytes the client did not declare.
fn pair_with_sources<'a>(
    missing: &'a [MissingBlob],
    sources: &HashMap<Digest, &'a HashedFile>,
) -> Result<Vec<(&'a MissingBlob, &'a HashedFile)>> {
    missing
        .iter()
        .map(|blob| {
            sources
                .get(&blob.blake3)
                .map(|source| (blob, *source))
                .ok_or_else(|| {
                    ClientError::Protocol(format!(
                        "server asked for undeclared blob {}",
                        blob.blake3
                    ))
                })
        })
        .collect()
}

/// Upload the parts a blob still needs, then complete it. Returns the digest and the bytes sent.
async fn upload_blob(
    http: &Http,
    blob: &MissingBlob,
    source: &HashedFile,
) -> Result<(Digest, u64)> {
    let plan = PartPlan::new(blob)?;
    let mut sent = 0;
    for number in 1..=plan.parts {
        if !blob.received.contains(&number) {
            sent += put_part_with_retry(http, blob, &plan, source, number).await?;
        }
    }
    complete(http, blob, source).await?;
    Ok((blob.blake3, sent))
}

/// How a blob is cut into parts. Part `n` starts at `(n - 1) * part_size`; every part but the last
/// has `part_size` bytes, and an empty blob is one empty part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PartPlan {
    size: u64,
    part_size: u64,
    parts: u32,
}

impl PartPlan {
    /// Check the part count and size a server declared against the blob size.
    pub(crate) fn new(blob: &MissingBlob) -> Result<Self> {
        if blob.part_size == 0 {
            return Err(ClientError::Protocol(format!(
                "part size of {} is zero",
                blob.blake3
            )));
        }
        let expected = if blob.size == 0 {
            1
        } else {
            blob.size.div_ceil(blob.part_size)
        };
        if u64::from(blob.parts) != expected {
            return Err(ClientError::Protocol(format!(
                "{} has {} parts, {expected} expected",
                blob.blake3, blob.parts
            )));
        }
        Ok(Self {
            size: blob.size,
            part_size: blob.part_size,
            parts: blob.parts,
        })
    }

    /// Offset and length of part `number`, which must be between 1 and `parts`.
    pub(crate) fn range(&self, number: u32) -> (u64, u64) {
        let offset = (u64::from(number) - 1) * self.part_size;
        (offset, self.part_size.min(self.size - offset))
    }
}

async fn put_part_with_retry(
    http: &Http,
    blob: &MissingBlob,
    plan: &PartPlan,
    source: &HashedFile,
    number: u32,
) -> Result<u64> {
    let mut retries = 0;
    loop {
        match put_part(http, blob, plan, source, number).await {
            Ok(sent) => return Ok(sent),
            Err(err) if is_transient(&err) && retries < MAX_RETRIES => {
                retries += 1;
                tokio::time::sleep(BACKOFF_STEP * retries).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Only server errors and connection failures are worth another attempt.
fn is_transient(err: &ClientError) -> bool {
    match err {
        ClientError::Problem { status, .. } => *status >= 500,
        ClientError::Http(inner) => {
            inner.is_connect() || inner.is_timeout() || inner.is_request() || inner.is_body()
        }
        _ => false,
    }
}

async fn put_part(
    http: &Http,
    blob: &MissingBlob,
    plan: &PartPlan,
    source: &HashedFile,
    number: u32,
) -> Result<u64> {
    let (offset, len) = plan.range(number);
    let bytes = read_range(&source.fs_path, offset, len).await?;
    let expected = Digest::blake3_of(&bytes).hex();
    let path = blob.part_url.replace("{n}", &number.to_string());
    let request = http
        .put(&path)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(bytes);
    let response = http.send(request).await?;
    verify_etag(&response, &expected)?;
    Ok(len)
}

/// The part's answer carries its BLAKE3 digest as a quoted, bare hex `ETag` header.
fn verify_etag(response: &Response, expected: &str) -> Result<()> {
    let etag = response
        .headers()
        .get(ETAG)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.trim_matches('"'));
    match etag {
        Some(found) if found == expected => Ok(()),
        Some(found) => Err(ClientError::Protocol(format!(
            "part ETag {found} is not the part's BLAKE3 {expected}"
        ))),
        None => Err(ClientError::Protocol("part answer has no ETag".to_owned())),
    }
}

/// Read exactly `len` bytes at `offset`. This is the only place a file's bytes are held in memory.
async fn read_range(path: &Path, offset: u64, len: u64) -> Result<Vec<u8>> {
    let mut file = tokio::fs::File::open(path).await?;
    file.seek(SeekFrom::Start(offset)).await?;
    let size = usize::try_from(len)
        .map_err(|_| ClientError::Protocol("a part is too large for this platform".to_owned()))?;
    let mut buffer = vec![0u8; size];
    file.read_exact(&mut buffer).await?;
    Ok(buffer)
}

async fn complete(http: &Http, blob: &MissingBlob, source: &HashedFile) -> Result<()> {
    let request = CompleteRequest {
        blake3: blob.blake3,
        sha256: source.sha256,
    };
    let answer = api::complete(http, &blob.complete_url, &request).await?;
    if answer.blake3 != blob.blake3 || answer.size != blob.size {
        return Err(ClientError::Protocol(format!(
            "completed blob {} does not match its declaration",
            blob.blake3
        )));
    }
    Ok(())
}
