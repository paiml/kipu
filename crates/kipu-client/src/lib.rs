// SPDX-License-Identifier: Apache-2.0
//! Client SDK and transfer engine for a Kipu server: push and pull of model revisions, with a
//! content-addressed local cache and resumable transfers.
//!
//! Only `kipu-core` types cross this API, so the wire contract is shared with the server and
//! nothing else.

mod api;
mod cache;
mod config;
mod download;
mod error;
mod hashing;
mod http;
mod jobs;
mod keys;
mod lifecycle;
mod orgs;
mod place;
mod pull;
mod push;
mod range;
mod scan;
mod upload;

#[cfg(test)]
mod api_tests;
#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod config_tests;
#[cfg(test)]
mod hashing_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod jobs_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod mock_fixtures;
#[cfg(test)]
mod mock_jobs;
#[cfg(test)]
mod mock_keys;
#[cfg(test)]
mod mock_lifecycle;
#[cfg(test)]
mod mock_orgs;
#[cfg(test)]
mod mock_routes;
#[cfg(test)]
mod mock_server;
#[cfg(test)]
mod mock_teams;
#[cfg(test)]
mod mock_transfer;
#[cfg(test)]
mod orgs_tests;
#[cfg(test)]
mod pull_tests;
#[cfg(test)]
mod push_tests;
#[cfg(test)]
mod range_tests;
#[cfg(test)]
mod scan_tests;
#[cfg(test)]
mod upload_tests;

use std::path::{Path, PathBuf};

use kipu_core::wire::{
    CommitsResponse, ModelList, ModelSummary, RefsResponse, TreeResponse, WhoAmI,
};

pub use api::ModelSearch;
pub use config::{default_cache_dir, ClientConfig};
pub use error::ClientError;
pub use kipu_core::Digest;
pub use lifecycle::{PurgeTarget, RefKind};
pub use orgs::AccessKind;
pub use pull::{PullOptions, PullReport};
pub use push::{PushOptions, PushReport};

use api::Repo;
use cache::BlobCache;
use http::Http;

/// A connection to one Kipu server.
pub struct Client {
    http: Http,
    cache_dir: PathBuf,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("http", &self.http)
            .field("cache_dir", &self.cache_dir)
            .finish()
    }
}

impl Client {
    /// Build a client. The endpoint must be an http or https address; a trailing `/` is removed.
    pub fn new(config: ClientConfig) -> Result<Self, ClientError> {
        let http = Http::new(&config.endpoint, config.token.as_deref())?;
        Ok(Self {
            http,
            cache_dir: config.cache_dir,
        })
    }

    /// The account behind the token.
    pub async fn whoami(&self) -> Result<WhoAmI, ClientError> {
        api::whoami(&self.http).await
    }

    /// Create a repository. `visibility` is `public`, `internal` or `private`; the server default
    /// applies when it is `None`.
    pub async fn create_model(
        &self,
        namespace: &str,
        name: &str,
        visibility: Option<&str>,
    ) -> Result<ModelSummary, ClientError> {
        self.create_model_with_storage(namespace, name, visibility, None)
            .await
    }

    /// Create a repository on a named storage backend. `storage` is a backend name from the
    /// server configuration; the server default applies when it is `None`.
    pub async fn create_model_with_storage(
        &self,
        namespace: &str,
        name: &str,
        visibility: Option<&str>,
        storage: Option<&str>,
    ) -> Result<ModelSummary, ClientError> {
        api::create_model(&self.http, namespace, name, visibility, storage).await
    }

    /// One page of repositories, starting after `cursor` when given.
    pub async fn list_models(
        &self,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ModelList, ClientError> {
        api::list_models(&self.http, cursor, limit).await
    }

    /// One page of repositories matching `search`, starting after `cursor` when given. `limit`
    /// is the most rows the page asks for; the server may send fewer.
    pub async fn search_models(
        &self,
        search: &ModelSearch,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<ModelList, ClientError> {
        api::search_models(&self.http, search, cursor, limit).await
    }

    /// One repository.
    pub async fn get_model(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<ModelSummary, ClientError> {
        api::get_model(&self.http, repo(namespace, name)).await
    }

    /// The branches and tags of a repository.
    pub async fn refs(&self, namespace: &str, name: &str) -> Result<RefsResponse, ClientError> {
        api::refs(&self.http, repo(namespace, name)).await
    }

    /// Every file of a revision. `revision` is a branch, a tag or a prefixed revision id.
    pub async fn tree(
        &self,
        namespace: &str,
        name: &str,
        revision: &str,
    ) -> Result<TreeResponse, ClientError> {
        api::tree(&self.http, repo(namespace, name), revision).await
    }

    /// One page of the history of a reference, newest first.
    pub async fn commits(
        &self,
        namespace: &str,
        name: &str,
        reference: &str,
        cursor: Option<&str>,
        limit: u32,
    ) -> Result<CommitsResponse, ClientError> {
        api::commits(&self.http, repo(namespace, name), reference, cursor, limit).await
    }

    /// Commit the files under `dir` as the next revision of a branch. Nothing is uploaded when the
    /// tree already matches the branch head.
    pub async fn push(
        &self,
        namespace: &str,
        name: &str,
        dir: &Path,
        options: &PushOptions,
    ) -> Result<PushReport, ClientError> {
        push::push(&self.http, repo(namespace, name), dir, options).await
    }

    /// Materialize a revision under `dest`, using the local cache for blobs it already holds.
    pub async fn pull(
        &self,
        namespace: &str,
        name: &str,
        revision: &str,
        dest: &Path,
        options: &PullOptions,
    ) -> Result<PullReport, ClientError> {
        let cache = BlobCache::new(self.cache_dir.clone());
        pull::pull(
            &self.http,
            &cache,
            repo(namespace, name),
            revision,
            dest,
            options,
        )
        .await
    }
}

fn repo<'a>(namespace: &'a str, name: &'a str) -> Repo<'a> {
    Repo { namespace, name }
}
