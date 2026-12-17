// SPDX-License-Identifier: Apache-2.0
//! Pull: materialize a revision under a destination directory, using the local cache first.

use std::path::Path;

use kipu_core::Digest;

use crate::api::{self, Repo};
use crate::cache::BlobCache;
use crate::download::{fetch_missing, Fetcher};
use crate::error::Result;
use crate::http::Http;
use crate::place::{classify, materialize, plan_targets, Placement};

/// Files fetched at once when the caller does not say.
const DEFAULT_PARALLEL: usize = 4;

/// Options for a pull.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullOptions {
    /// Blobs downloaded at once. A value of 0 is treated as 1.
    pub parallel: usize,
    /// Replace existing files at the destination whose content differs.
    pub force: bool,
}

impl Default for PullOptions {
    fn default() -> Self {
        Self {
            parallel: DEFAULT_PARALLEL,
            force: false,
        }
    }
}

/// What a pull did. `downloaded_files` and `from_cache_files` add up to `files`: an entry counts as
/// downloaded when its blob came over the network in this pull, and as from cache otherwise,
/// including when the file was already in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullReport {
    /// The revision that was resolved and materialized.
    pub revision: Digest,
    /// Files in the revision.
    pub files: usize,
    /// Files whose blob was downloaded in this pull.
    pub downloaded_files: usize,
    /// Bytes received over the network in this pull.
    pub downloaded_bytes: u64,
    /// Files that were not downloaded in this pull.
    pub from_cache_files: usize,
}

pub(crate) async fn pull(
    http: &Http,
    cache: &BlobCache,
    repo: Repo<'_>,
    revision: &str,
    dest: &Path,
    options: &PullOptions,
) -> Result<PullReport> {
    let tree = api::tree(http, repo, revision).await?;
    let targets = plan_targets(&tree.entries, dest)?;
    let placements = classify(&targets, options.force).await?;
    let resolved = tree.revision.to_string();
    let context = Fetcher {
        http,
        cache,
        repo,
        revision: &resolved,
    };
    let fetched = fetch_missing(&context, &targets, &placements, options.parallel).await?;
    tokio::fs::create_dir_all(dest).await?;
    materialize(cache, &targets, &placements).await?;
    let downloaded = targets
        .iter()
        .zip(&placements)
        .filter(|(target, placement)| {
            !matches!(placement, Placement::InPlace) && fetched.digests.contains(&target.digest)
        })
        .count();
    Ok(PullReport {
        revision: tree.revision,
        files: targets.len(),
        downloaded_files: downloaded,
        downloaded_bytes: fetched.bytes,
        from_cache_files: targets.len() - downloaded,
    })
}
