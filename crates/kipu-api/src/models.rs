// SPDX-License-Identifier: Apache-2.0
//! Model repositories over JSON: creating, getting and listing them, their references, and
//! `whoami`. Creation is shared with the browser form in `new_model`.

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::org_access::{role_allows, OrgAction};
use kipu_core::wire::{CreateModelRequest, ModelList, ModelSummary, RefInfo, RefsResponse, WhoAmI};
use kipu_core::{names, Digest, RepoRole, Visibility};
use kipu_meta::{MetaError, NewRepo, Repo, Subject};
use serde::Deserialize;

use crate::api_json::ApiJson;
use crate::auth::{Auth, Principal};
use crate::config::DEFAULT_STORAGE;
use crate::problem::{Problem, ProblemKind};
use crate::repo_auth::{
    actor_of, api_problem, authorize, grant_of, owns_namespace, token_permits, Refusal,
};
use crate::settings::audit;
use crate::state::AppState;

/// Default and largest page sizes of a listing.
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
/// Visibilities a repository can be created with.
const CREATABLE: [Visibility; 4] = [
    Visibility::Public,
    Visibility::ViewOnly,
    Visibility::Internal,
    Visibility::Private,
];

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/v1/whoami", get(whoami))
        .route("/api/v1/models", get(list_models).post(create_model))
        .route("/api/v1/models/{ns}/{name}", get(get_model))
        .route("/api/v1/models/{ns}/{name}/refs", get(refs))
}

/// Why a repository could not be created.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CreateFailure {
    /// A field is not acceptable; the text says which and why.
    Invalid {
        /// The form field at fault, `name`, `visibility` or `storage`.
        field: &'static str,
        /// What to change.
        message: String,
    },
    /// The caller may not create in that namespace.
    Forbidden(Refusal),
    /// The name is already used in the namespace.
    Taken,
    /// The store failed.
    Internal,
}

/// Parse a visibility keyword; `gated` cannot be chosen yet.
pub(crate) fn parse_visibility(text: Option<&str>) -> Result<Visibility, CreateFailure> {
    let Some(text) = text else {
        return Ok(Visibility::Private);
    };
    text.parse::<Visibility>()
        .ok()
        .filter(|v| CREATABLE.contains(v))
        .ok_or_else(|| CreateFailure::Invalid {
            field: "visibility",
            message: "Choose public, view_only, internal or private.".to_owned(),
        })
}

/// Create a repository for `principal` and record it in the audit log.
pub(crate) async fn create_repo_for(
    state: &AppState,
    principal: &Principal,
    namespace: &str,
    name: &str,
    visibility: Option<&str>,
    storage: Option<&str>,
) -> Result<Repo, CreateFailure> {
    let namespace =
        names::normalize_namespace(namespace).map_err(|err| CreateFailure::Invalid {
            field: "name",
            message: err.to_string(),
        })?;
    check_may_create(state, principal, &namespace).await?;
    names::validate_repo_name(name).map_err(|err| CreateFailure::Invalid {
        field: "name",
        message: err.to_string(),
    })?;
    let visibility = parse_visibility(visibility)?;
    let storage = storage_choice(state, storage)?;
    let repo = insert_repo(state, &namespace, name, visibility, storage).await?;
    grant_to_creator(state, principal, &repo).await?;
    record_creation(state, principal, &repo).await;
    Ok(repo)
}

/// The backend a new repository keeps its files on: the default when none is named. A name that
/// the configuration does not define is refused, without listing the names that exist.
pub(crate) fn storage_choice(
    state: &AppState,
    requested: Option<&str>,
) -> Result<String, CreateFailure> {
    let Some(name) = requested else {
        return Ok(DEFAULT_STORAGE.to_owned());
    };
    if state.blobs.get(name).is_some() {
        return Ok(name.to_owned());
    }
    Err(CreateFailure::Invalid {
        field: "storage",
        message: "The storage field names a backend that this server does not have.".to_owned(),
    })
}

/// People create in their own namespace and in organizations whose policy lets their role create;
/// instance administrators anywhere that exists. An API token also needs the write scope and its
/// namespace restriction.
async fn check_may_create(
    state: &AppState,
    principal: &Principal,
    namespace: &str,
) -> Result<(), CreateFailure> {
    token_permits(principal, namespace, Action::Push).map_err(CreateFailure::Forbidden)?;
    if principal.account.handle == namespace
        || principal.account.instance_admin
        || org_lets_create(state, principal, namespace).await?
    {
        return Ok(());
    }
    Err(CreateFailure::Forbidden(Refusal {
        kind: ProblemKind::Forbidden,
        detail:
            "You can only create models in your own namespace, or in an organization that lets \
                 you.",
    }))
}

/// Whether `namespace` is an organization in which the caller's role may create repositories.
async fn org_lets_create(
    state: &AppState,
    principal: &Principal,
    namespace: &str,
) -> Result<bool, CreateFailure> {
    let Some(role) = principal.grants.orgs.get(namespace) else {
        return Ok(false);
    };
    let org = state.meta.get_org(namespace).await.map_err(|err| {
        tracing::error!(error = %err, "organization lookup failed");
        CreateFailure::Internal
    })?;
    Ok(org.is_some_and(|org| {
        role_allows(
            *role,
            OrgAction::CreateRepo,
            org.profile.allow_member_repo_create,
        )
    }))
}

/// Give whoever created a repository in an organization the `admin` role on it, unless they own
/// the organization and administer it anyway.
async fn grant_to_creator(
    state: &AppState,
    principal: &Principal,
    repo: &Repo,
) -> Result<(), CreateFailure> {
    if owns_namespace(principal, &repo.namespace)
        || !principal.grants.orgs.contains_key(&repo.namespace)
    {
        return Ok(());
    }
    let subject = Subject::Account(principal.account.id);
    match state
        .meta
        .set_grant(repo.id, subject, RepoRole::Admin)
        .await
    {
        Ok(_) => Ok(()),
        Err(err) => {
            tracing::error!(error = %err, "granting a new repository to its creator failed");
            Err(CreateFailure::Internal)
        }
    }
}

async fn insert_repo(
    state: &AppState,
    namespace: &str,
    name: &str,
    visibility: Visibility,
    storage: String,
) -> Result<Repo, CreateFailure> {
    let new = NewRepo {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        visibility,
        storage_backend: storage,
    };
    state.meta.create_repo(new).await.map_err(|err| match err {
        MetaError::NameTaken => CreateFailure::Taken,
        MetaError::NotFound => CreateFailure::Invalid {
            field: "name",
            message: "No such namespace.".to_owned(),
        },
        other => {
            tracing::error!(error = %other, "creating a repository failed");
            CreateFailure::Internal
        }
    })
}

async fn record_creation(state: &AppState, principal: &Principal, repo: &Repo) {
    let target = format!("{}/{}", repo.namespace, repo.name);
    let detail = format!("{{\"visibility\":\"{}\"}}", repo.visibility.as_str());
    if let Err(err) = audit(
        state,
        &principal.account.id.to_string(),
        "model.create",
        target,
        detail,
    )
    .await
    {
        tracing::error!(error = %err, "writing the model.create audit event failed");
    }
}

impl CreateFailure {
    /// The JSON problem for this failure.
    pub(crate) fn into_api(self, state: &AppState) -> Response {
        match self {
            Self::Invalid { message, .. } => {
                api_problem(state, ProblemKind::InvalidRequest, message)
            }
            Self::Forbidden(refusal) => refusal.into_api(state),
            Self::Taken => api_problem(
                state,
                ProblemKind::NameTaken,
                "A model with that name already exists in the namespace.",
            ),
            Self::Internal => Refusal::internal().into_api(state),
        }
    }
}

/// The signed-in caller of an API route, or the 401 that refuses it.
pub(crate) fn api_principal(state: &AppState, auth: &Auth) -> Result<Principal, Response> {
    auth.0.clone().ok_or_else(|| {
        let problem = Problem::new(
            &state.config.server.base_url,
            ProblemKind::Unauthenticated,
            "Send a valid API token with the request.",
        );
        let mut response = problem.into_response();
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            header::HeaderValue::from_static("Bearer"),
        );
        response
    })
}

/// `GET /api/v1/whoami`.
async fn whoami(State(state): State<AppState>, Extension(auth): Extension<Auth>) -> Response {
    match api_principal(&state, &auth) {
        Ok(principal) => Json(WhoAmI {
            id: principal.account.id.to_string(),
            handle: principal.account.handle,
            instance_admin: principal.account.instance_admin,
        })
        .into_response(),
        Err(response) => response,
    }
}

/// `POST /api/v1/models`.
async fn create_model(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    ApiJson(request): ApiJson<CreateModelRequest>,
) -> Response {
    let principal = match api_principal(&state, &auth) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let created = create_repo_for(
        &state,
        &principal,
        &request.namespace,
        &request.name,
        request.visibility.as_deref(),
        request.storage.as_deref(),
    )
    .await;
    match created {
        Ok(repo) => (StatusCode::CREATED, Json(summary_of(&state, &repo).await)).into_response(),
        Err(failure) => failure.into_api(&state),
    }
}

/// A repository as the API shows it, with the head of its default branch.
pub(crate) async fn summary_of(state: &AppState, repo: &Repo) -> ModelSummary {
    ModelSummary {
        namespace: repo.namespace.clone(),
        name: repo.name.clone(),
        visibility: repo.visibility.as_str().to_owned(),
        default_branch: repo.default_branch.clone(),
        head: default_head(state, repo).await,
    }
}

/// The revision at the head of the repository's default branch.
pub(crate) async fn default_head(state: &AppState, repo: &Repo) -> Option<Digest> {
    let name = format!("refs/heads/{}", repo.default_branch);
    state.meta.get_ref(repo.id, &name).await.ok().flatten()
}

/// `GET /api/v1/models/{ns}/{name}`.
async fn get_model(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    match authorize(&state, &auth, &namespace, &name, Action::ViewCard).await {
        Ok(repo) => Json(summary_of(&state, &repo).await).into_response(),
        Err(refusal) => refusal.into_api(&state),
    }
}

/// `GET /api/v1/models/{ns}/{name}/refs`.
async fn refs(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path((namespace, name)): Path<(String, String)>,
) -> Response {
    let repo = match authorize(&state, &auth, &namespace, &name, Action::ViewHistory).await {
        Ok(repo) => repo,
        Err(refusal) => return refusal.into_api(&state),
    };
    match state.meta.list_refs(repo.id).await {
        Ok(records) => Json(RefsResponse {
            refs: records
                .into_iter()
                .map(|r| RefInfo {
                    name: r.name,
                    revision: r.revision,
                    updated_at: r.updated_at,
                })
                .collect(),
        })
        .into_response(),
        Err(err) => {
            tracing::error!(error = %err, "listing references failed");
            Refusal::internal().into_api(&state)
        }
    }
}

/// Query of `GET /api/v1/models`.
#[derive(Debug, Deserialize)]
struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
}

/// `GET /api/v1/models`: the repositories the caller may see, a page at a time.
async fn list_models(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(query): Query<ListQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
    let cursor = query.cursor.as_deref().and_then(|c| c.split_once('/'));
    match visible_repos(&state, &auth, cursor, limit as usize + 1).await {
        Ok(repos) => Json(list_of(&state, repos, limit as usize).await).into_response(),
        Err(refusal) => refusal.into_api(&state),
    }
}

async fn list_of(state: &AppState, mut repos: Vec<Repo>, limit: usize) -> ModelList {
    let next_cursor = (repos.len() > limit).then(|| {
        repos.truncate(limit);
        repos
            .last()
            .map(|r| format!("{}/{}", r.namespace, r.name))
            .unwrap_or_default()
    });
    let mut models = Vec::with_capacity(repos.len());
    for repo in &repos {
        models.push(summary_of(state, repo).await);
    }
    ModelList {
        models,
        next_cursor,
    }
}

/// Up to `want` active repositories after `cursor` that the caller may see the card of.
pub(crate) async fn visible_repos(
    state: &AppState,
    auth: &Auth,
    cursor: Option<(&str, &str)>,
    want: usize,
) -> Result<Vec<Repo>, Refusal> {
    visible_repos_matching(state, auth, cursor, want, "").await
}

/// Like [`visible_repos`], keeping only repositories whose `namespace/name` contains `needle`,
/// compared without regard to case. An empty `needle` keeps every repository.
pub(crate) async fn visible_repos_matching(
    state: &AppState,
    auth: &Auth,
    cursor: Option<(&str, &str)>,
    want: usize,
    needle: &str,
) -> Result<Vec<Repo>, Refusal> {
    let needle = needle.to_lowercase();
    let mut found: Vec<Repo> = Vec::new();
    let mut after = cursor.map(|(a, b)| (a.to_owned(), b.to_owned()));
    loop {
        let batch = state
            .meta
            .list_repos(after.as_ref().map(|(a, b)| (a.as_str(), b.as_str())), 200)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "listing repositories failed");
                Refusal::internal()
            })?;
        let Some(last) = batch.last() else {
            return Ok(found);
        };
        after = Some((last.namespace.clone(), last.name.clone()));
        let exhausted = batch.len() < 200;
        found.extend(
            batch
                .into_iter()
                .filter(|repo| can_see(auth, repo) && matches_name(repo, &needle)),
        );
        if found.len() >= want || exhausted {
            found.truncate(want);
            return Ok(found);
        }
    }
}

/// Whether `needle`, already lower-cased, occurs in the repository's `namespace/name`.
fn matches_name(repo: &Repo, needle: &str) -> bool {
    needle.is_empty()
        || format!("{}/{}", repo.namespace, repo.name)
            .to_lowercase()
            .contains(needle)
}

/// Whether the caller may see the listing entry of `repo`.
pub(crate) fn can_see(auth: &Auth, repo: &Repo) -> bool {
    use kipu_core::access::{decide, Decision};
    let allowed = decide(
        &actor_of(auth),
        repo.visibility,
        grant_of(auth, repo),
        Action::ViewCard,
    ) == Decision::Allow;
    allowed
        && auth
            .0
            .as_ref()
            .is_none_or(|p| token_permits(p, &repo.namespace, Action::ViewCard).is_ok())
}
