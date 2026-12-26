// SPDX-License-Identifier: Apache-2.0
//! Model repositories over JSON: creating, getting and listing them, their references, and
//! `whoami`. Creation is shared with the browser form in `new_model_pages`.

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use kipu_core::access::Action;
use kipu_core::org_access::{role_allows, OrgAction};
use kipu_core::wire::{CreateModelRequest, ModelList, ModelSummary, RefInfo, RefsResponse, WhoAmI};
use kipu_core::{names, Digest, RepoRole, Visibility};
use kipu_meta::{
    FoundModel, MetaError, ModelFilter, ModelSort, ModelStart, NewRepo, Repo, Subject,
};
use serde::Deserialize;

use crate::api_json::ApiJson;
use crate::audience::audience_of;
use crate::auth::{Auth, Principal};
use crate::catalog::Filters;
use crate::config::DEFAULT_STORAGE;
use crate::instance_access::default_visibility;
use crate::problem::{Problem, ProblemKind};
use crate::repo_auth::{
    actor_of, api_problem, authorize, grant_of, owns_namespace, store_failed, token_permits,
    Refusal,
};
use crate::settings::audit;
use crate::state::AppState;

/// Default and largest page sizes of a listing.
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
/// Visibilities a repository can be created with.
pub(crate) const CREATABLE: [Visibility; 4] = [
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
pub(crate) fn parse_visibility(text: &str) -> Result<Visibility, CreateFailure> {
    text.parse::<Visibility>()
        .ok()
        .filter(|v| CREATABLE.contains(v))
        .ok_or_else(|| CreateFailure::Invalid {
            field: "visibility",
            message: "Choose public, view_only, internal or private.".to_owned(),
        })
}

/// The visibility named in a request, or the default of the instance.
async fn visibility_choice(
    state: &AppState,
    requested: Option<&str>,
) -> Result<Visibility, CreateFailure> {
    match requested {
        Some(text) => parse_visibility(text),
        None => default_visibility(state.meta.as_ref())
            .await
            .map_err(|err| {
                tracing::error!(error = %err, "reading the default visibility failed");
                CreateFailure::Internal
            }),
    }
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
    let visibility = visibility_choice(state, visibility).await?;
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
        bytes: None,
        updated_at: None,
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

/// Query of `GET /api/v1/models`. The aliases are the names the sidebar and the CLI use.
#[derive(Debug, Deserialize)]
pub(crate) struct ListQuery {
    /// Search text.
    pub(crate) q: Option<String>,
    /// A task or tag.
    #[serde(alias = "task", alias = "tag")]
    pub(crate) category: Option<String>,
    /// A library name.
    pub(crate) library: Option<String>,
    /// A license.
    pub(crate) license: Option<String>,
    /// The namespace of the models.
    #[serde(alias = "owner")]
    pub(crate) namespace: Option<String>,
    /// `name`, `updated` or `size`.
    pub(crate) sort: Option<String>,
    /// Models per page.
    pub(crate) limit: Option<u32>,
    /// The cursor that the previous page gave.
    pub(crate) cursor: Option<String>,
    /// Values that must all be on the model; not a parameter of this listing.
    #[serde(skip)]
    pub(crate) tags: Vec<String>,
}

/// What a listing request asks for, checked before the store is asked anything.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ListPlan {
    filter: ModelFilter,
    sort: ModelSort,
    start: ModelStart,
    limit: u32,
}

/// Largest offset that a cursor may carry; no list is that long.
const MAX_OFFSET: u64 = 1 << 40;
const SORT_DETAIL: &str = "Choose sort name, updated or size.";
const CURSOR_DETAIL: &str = "The cursor does not belong to this list. Start again without it.";

/// A parameter that is sent but empty counts as absent.
fn present(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.is_empty())
}

fn parse_sort(text: Option<&str>) -> Option<ModelSort> {
    match text {
        None | Some("name") => Some(ModelSort::Name),
        Some("updated") => Some(ModelSort::Updated),
        Some("size") => Some(ModelSort::Size),
        Some(_) => None,
    }
}

/// The keyword that names `sort` in the parameter and in the cursor.
fn sort_keyword(sort: ModelSort) -> &'static str {
    match sort {
        ModelSort::Name => "name",
        ModelSort::Updated => "updated",
        ModelSort::Size => "size",
    }
}

/// Where a listing starts. A `name` cursor is `namespace/name`; the other orders use
/// `updated:N` or `size:N`, where `N` is the offset. Anything else is refused.
fn start_of(sort: ModelSort, cursor: Option<&str>) -> Option<ModelStart> {
    let Some(cursor) = cursor else {
        return Some(ModelStart::Skip(0));
    };
    if sort == ModelSort::Name {
        let (namespace, name) = cursor.split_once('/')?;
        if namespace.is_empty() || name.is_empty() {
            return None;
        }
        return Some(ModelStart::After(namespace.to_owned(), name.to_owned()));
    }
    let (keyword, offset) = cursor.split_once(':')?;
    if keyword != sort_keyword(sort) {
        return None;
    }
    let offset: u64 = offset.parse().ok()?;
    (offset <= MAX_OFFSET).then_some(ModelStart::Skip(offset))
}

/// The filters of a listing, cleaned the same way as the Models view.
fn model_filter(query: &ListQuery) -> ModelFilter {
    let cleaned = Filters {
        q: query.q.clone(),
        category: query.category.clone(),
        library: query.library.clone(),
        license: query.license.clone(),
        owner: query.namespace.clone(),
    }
    .cleaned();
    ModelFilter {
        text: cleaned.query().to_owned(),
        category: cleaned.category,
        library: cleaned.library,
        license: cleaned.license,
        owner: cleaned.owner,
        tags: query.tags.clone(),
    }
}

/// Check the parameters of a listing request. The error is the sentence shown to the caller.
pub(crate) fn plan_of(query: &ListQuery) -> Result<ListPlan, &'static str> {
    let sort = parse_sort(present(query.sort.as_deref())).ok_or(SORT_DETAIL)?;
    let start = start_of(sort, present(query.cursor.as_deref())).ok_or(CURSOR_DETAIL)?;
    Ok(ListPlan {
        filter: model_filter(query),
        sort,
        start,
        limit: query.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT),
    })
}

/// `GET /api/v1/models`: the repositories the caller may see, filtered, sorted and a page at a time.
async fn list_models(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Query(query): Query<ListQuery>,
) -> Response {
    let plan = match plan_of(&query) {
        Ok(plan) => plan,
        Err(detail) => return api_problem(&state, ProblemKind::InvalidRequest, detail),
    };
    match list_page(&state, &auth, &plan).await {
        Ok(list) => Json(list).into_response(),
        Err(err) => store_failed(&state, "listing models", &err),
    }
}

/// One page of the models that `auth` may see, as `plan` asks.
pub(crate) async fn list_page(
    state: &AppState,
    auth: &Auth,
    plan: &ListPlan,
) -> Result<ModelList, MetaError> {
    let Some(audience) = audience_of(auth) else {
        return Ok(ModelList {
            models: Vec::new(),
            next_cursor: None,
            total: Some(0),
        });
    };
    let page = state
        .meta
        .find_models(
            &audience,
            &plan.filter,
            plan.sort,
            plan.start.clone(),
            plan.limit + 1,
        )
        .await?;
    let limit = plan.limit as usize;
    let more = page.models.len() > limit;
    let mut found = page.models;
    found.truncate(limit);
    let next_cursor = if more {
        next_cursor_of(plan, &found)
    } else {
        None
    };
    let models = summaries_seen_by(state, auth, found).await;
    Ok(ModelList {
        models,
        next_cursor,
        total: Some(page.total),
    })
}

/// The cursor that continues after `shown`, the page that `plan` asked for.
fn next_cursor_of(plan: &ListPlan, shown: &[FoundModel]) -> Option<String> {
    match (plan.sort, &plan.start) {
        (ModelSort::Updated | ModelSort::Size, ModelStart::Skip(offset)) => Some(format!(
            "{}:{}",
            sort_keyword(plan.sort),
            offset + u64::from(plan.limit)
        )),
        _ => shown
            .last()
            .map(|model| format!("{}/{}", model.repo.namespace, model.repo.name)),
    }
}

/// The summaries of the found models, each checked again against the card rule. The store applies
/// the same rule, so a model that fails the check is a defect and is logged and left out.
async fn summaries_seen_by(
    state: &AppState,
    auth: &Auth,
    found: Vec<FoundModel>,
) -> Vec<ModelSummary> {
    let mut models = Vec::with_capacity(found.len());
    for model in found {
        if !can_see(auth, &model.repo) {
            tracing::error!(
                namespace = %model.repo.namespace,
                name = %model.repo.name,
                "a listed model was hidden from the caller by the rule of the card"
            );
            continue;
        }
        let mut summary = summary_of(state, &model.repo).await;
        if let Some(head) = model.head {
            summary.updated_at = Some(head.updated_at);
            summary.bytes = Some(head.bytes);
        }
        models.push(summary);
    }
    models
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
