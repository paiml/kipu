// SPDX-License-Identifier: Apache-2.0
//! Fetch one blob into the cache, resuming a staged partial download and verifying its digest.

use std::collections::HashSet;
use std::io::{ErrorKind, SeekFrom};
use std::path::Path;

use futures::{stream, StreamExt, TryStreamExt};
use kipu_core::Digest;
use reqwest::header::RANGE;
use reqwest::{Response, StatusCode};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};

use crate::api::Repo;
use crate::cache::BlobCache;
use crate::error::{ClientError, Result};
use crate::hashing::{blake3_prefix, blocking, digest_of};
use crate::http::Http;
use crate::place::{Placement, Target};

/// Blobs the pull had to download, and their total size.
#[derive(Debug, Default)]
pub(crate) struct FetchStats {
    pub(crate) digests: HashSet<Digest>,
    pub(crate) bytes: u64,
}

/// Everything a download needs besides the target itself.
pub(crate) struct Fetcher<'a> {
    pub(crate) http: &'a Http,
    pub(crate) cache: &'a BlobCache,
    pub(crate) repo: Repo<'a>,
    pub(crate) revision: &'a str,
}

/// Download every blob that a placed target needs and the cache does not hold. Each digest is
/// fetched once, with up to `parallel` in flight.
pub(crate) async fn fetch_missing(
    fetcher: &Fetcher<'_>,
    targets: &[Target],
    placements: &[Placement],
    parallel: usize,
) -> Result<FetchStats> {
    let mut needed = Vec::new();
    for target in wanted_targets(targets, placements) {
        if !fetcher.cache.contains(&target.digest).await {
            needed.push(target);
        }
    }
    let sizes: Vec<u64> = stream::iter(needed.iter().copied())
        .map(|target| fetch_blob(fetcher, target))
        .buffer_unordered(parallel.max(1))
        .try_collect()
        .await?;
    Ok(FetchStats {
        digests: needed.iter().map(|target| target.digest).collect(),
        bytes: sizes.iter().sum(),
    })
}

/// The targets that need their bytes, one per distinct digest.
fn wanted_targets<'a>(targets: &'a [Target], placements: &[Placement]) -> Vec<&'a Target> {
    let mut seen = HashSet::new();
    targets
        .iter()
        .zip(placements)
        .filter(|(_, placement)| !matches!(placement, Placement::InPlace))
        .map(|(target, _)| target)
        .filter(|target| seen.insert(target.digest))
        .collect()
}

/// Download one blob to its staging file, verify it and install it in the cache.
/// Returns the number of bytes received over the network.
async fn fetch_blob(fetcher: &Fetcher<'_>, target: &Target) -> Result<u64> {
    let cache = fetcher.cache;
    cache.ensure_staging_dir().await?;
    let partial = cache.partial_path(&target.digest);
    let have = leftover_len(&partial, target.size).await?;
    let response = request_blob(fetcher, target, have).await?;
    let (offset, mut hasher) = resume_point(response.status(), have, &partial).await?;
    let received = write_body(response, &partial, offset, &mut hasher).await?;
    let actual = digest_of(&hasher);
    if actual != target.digest {
        tokio::fs::remove_file(&partial).await.ok();
        return Err(ClientError::DigestMismatch {
            path: target.path.clone(),
            expected: target.digest,
            actual,
        });
    }
    cache.install(&partial, &target.digest).await?;
    Ok(received)
}

/// Length of a usable staged prefix. A staged file that is not shorter than the blob is discarded.
async fn leftover_len(partial: &Path, size: u64) -> Result<u64> {
    match tokio::fs::metadata(partial).await {
        Ok(metadata) if metadata.is_file() && metadata.len() < size => Ok(metadata.len()),
        Ok(_) => {
            tokio::fs::remove_file(partial).await?;
            Ok(0)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(0),
        Err(err) => Err(err.into()),
    }
}

async fn request_blob(fetcher: &Fetcher<'_>, target: &Target, have: u64) -> Result<Response> {
    let path = fetcher.repo.resolve(fetcher.revision, &target.path);
    let request = fetcher.http.get(&path);
    let request = if have > 0 {
        request.header(RANGE, format!("bytes={have}-"))
    } else {
        request
    };
    fetcher.http.send(request).await
}

/// Where the body starts and the hasher that already covers the bytes before it. A server that
/// ignores `Range` answers 200 with the whole blob, so the download restarts from zero.
async fn resume_point(
    status: StatusCode,
    have: u64,
    partial: &Path,
) -> Result<(u64, blake3::Hasher)> {
    if have > 0 && status == StatusCode::PARTIAL_CONTENT {
        let path = partial.to_path_buf();
        let hasher = blocking(move || blake3_prefix(&path, have)).await?;
        Ok((have, hasher))
    } else {
        Ok((0, blake3::Hasher::new()))
    }
}

/// Stream the body into the staging file from `offset`, feeding every chunk to the hasher.
async fn write_body(
    mut response: Response,
    partial: &Path,
    offset: u64,
    hasher: &mut blake3::Hasher,
) -> Result<u64> {
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(offset == 0)
        .open(partial)
        .await?;
    file.seek(SeekFrom::Start(offset)).await?;
    let mut received = 0u64;
    while let Some(chunk) = response.chunk().await? {
        hasher.update(&chunk);
        file.write_all(&chunk).await?;
        received += chunk.len() as u64;
    }
    file.flush().await?;
    Ok(received)
}
