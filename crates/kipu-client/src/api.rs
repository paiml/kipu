// SPDX-License-Identifier: Apache-2.0
//! Typed calls to the v1 JSON API, with the path of each endpoint in one place.

use kipu_core::urls;
use kipu_core::wire::{
    CommitBody, CommitResult, CommitsResponse, CompleteRequest, CompleteResponse,
    CreateModelRequest, ModelList, ModelSummary, PreuploadRequest, PreuploadResponse, RefsResponse,
    TreeResponse, WhoAmI,
};

use crate::error::Result;
use crate::http::{encode, encode_path, query, Http};

/// A repository, addressed by namespace and name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Repo<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) name: &'a str,
}

impl Repo<'_> {
    /// The API path of the repository, `/api/v1/models/{ns}/{name}`.
    pub(crate) fn api(&self) -> String {
        format!(
            "/api/v1/models/{}/{}",
            encode(self.namespace),
            encode(self.name)
        )
    }

    /// The download path of one file at a revision, `/models/{ns}/{name}/resolve/{revision}/{path}`.
    pub(crate) fn resolve(&self, revision: &str, path: &str) -> String {
        urls::resolve_path(
            &encode(self.namespace),
            &encode(self.name),
            &encode(revision),
            &encode_path(path),
        )
    }
}

pub(crate) async fn whoami(http: &Http) -> Result<WhoAmI> {
    http.json(http.get("/api/v1/whoami")).await
}

pub(crate) async fn create_model(
    http: &Http,
    namespace: &str,
    name: &str,
    visibility: Option<&str>,
    storage: Option<&str>,
) -> Result<ModelSummary> {
    let body = CreateModelRequest {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        visibility: visibility.map(str::to_owned),
        storage: storage.map(str::to_owned),
    };
    http.json(http.post("/api/v1/models").json(&body)).await
}

/// Filters and order of a listing of repositories. A field left `None` is not sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelSearch {
    /// Text to find in `namespace/name`, tags and cards.
    pub text: Option<String>,
    /// Task or tag that the model carries.
    pub category: Option<String>,
    /// Library that the model is written for.
    pub library: Option<String>,
    /// License identifier of the model.
    pub license: Option<String>,
    /// Namespace (owner) of the model.
    pub namespace: Option<String>,
    /// Order: `name` (the server default), `updated` or `size`.
    pub sort: Option<String>,
}

pub(crate) async fn list_models(
    http: &Http,
    cursor: Option<&str>,
    limit: u32,
) -> Result<ModelList> {
    search_models(http, &ModelSearch::default(), cursor, limit).await
}

pub(crate) async fn search_models(
    http: &Http,
    search: &ModelSearch,
    cursor: Option<&str>,
    limit: u32,
) -> Result<ModelList> {
    let path = format!(
        "/api/v1/models{}",
        query(&[
            ("q", search.text.clone()),
            ("category", search.category.clone()),
            ("library", search.library.clone()),
            ("license", search.license.clone()),
            ("namespace", search.namespace.clone()),
            ("sort", search.sort.clone()),
            ("limit", Some(limit.to_string())),
            ("cursor", cursor.map(str::to_owned)),
        ])
    );
    http.json(http.get(&path)).await
}

pub(crate) async fn get_model(http: &Http, repo: Repo<'_>) -> Result<ModelSummary> {
    http.json(http.get(&repo.api())).await
}

pub(crate) async fn refs(http: &Http, repo: Repo<'_>) -> Result<RefsResponse> {
    http.json(http.get(&format!("{}/refs", repo.api()))).await
}

pub(crate) async fn tree(http: &Http, repo: Repo<'_>, revision: &str) -> Result<TreeResponse> {
    let path = format!(
        "{}/tree/{}{}",
        repo.api(),
        encode(revision),
        query(&[("recursive", Some("true".to_owned()))])
    );
    http.json(http.get(&path)).await
}

pub(crate) async fn commits(
    http: &Http,
    repo: Repo<'_>,
    reference: &str,
    cursor: Option<&str>,
    limit: u32,
) -> Result<CommitsResponse> {
    let path = format!(
        "{}/commits{}",
        repo.api(),
        query(&[
            ("ref", Some(reference.to_owned())),
            ("cursor", cursor.map(str::to_owned)),
            ("limit", Some(limit.to_string())),
        ])
    );
    http.json(http.get(&path)).await
}

pub(crate) async fn preupload(
    http: &Http,
    repo: Repo<'_>,
    request: &PreuploadRequest,
) -> Result<PreuploadResponse> {
    let path = format!("{}/preupload", repo.api());
    http.json(http.post(&path).json(request)).await
}

pub(crate) async fn complete(
    http: &Http,
    complete_url: &str,
    request: &CompleteRequest,
) -> Result<CompleteResponse> {
    http.json(http.post(complete_url).json(request)).await
}

pub(crate) async fn commit(http: &Http, repo: Repo<'_>, body: &CommitBody) -> Result<CommitResult> {
    let path = format!("{}/commit", repo.api());
    http.json(http.post(&path).json(body)).await
}
