// SPDX-License-Identifier: Apache-2.0
//! The browser pages of a model: the new-model form, its files, its history and one revision,
//! and the list of a namespace's models. Each page checks access the way the API does, and a
//! caller who may not see a model gets the same not-found page as for a model that is missing.

use std::collections::HashMap;

use axum::extract::{FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::Response;
use axum::routing::get;
use axum::{Extension, Router};
use kipu_core::access::{decide, Action, Decision};
use kipu_core::provenance::Provenance;
use kipu_core::signing::SignatureState;
use kipu_core::wire_keys::SignatureInfo;
use kipu_core::wire_orgs::OrgInfo;
use kipu_core::{urls, Digest, EntityId, IdKind};
use kipu_meta::{MetaError, Repo};
use kipu_web::layout::Viewer;
use kipu_web::models::{self, new_model_page, CommitRow, FileRow, ModelHeader, NewModelForm};
use kipu_web::orgs::OrgProfileView;
use kipu_web::trust::{ProvenanceView, RevisionTrust, SignatureRow};

use crate::auth::{percent_encode, require_signed_in, Auth};
use crate::browse::history_page;
use crate::card_data;
use crate::card_pages::base_rows;
use crate::config::DEFAULT_STORAGE;
use crate::csrf;
use crate::history::{self, HistoryError};
use crate::http::{html_response, html_with_optional_cookie, respond_problem};
use crate::instance_access::default_visibility;
use crate::models::{create_repo_for, default_head, CreateFailure};
use crate::problem::ProblemKind;
use crate::repo_auth::{actor_of, authorize, check_repo, grant_of, Refusal};
use crate::settings::{browser_principal, store_failure, BrowserPost};
use crate::signatures;
use crate::state::AppState;

/// Commits shown on a history page.
const COMMITS_PER_PAGE: usize = 30;

/// The routes of this module.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/models/new", get(new_form).post(new_submit))
        .route("/models/{ns}", get(namespace_page))
        .route("/models/{ns}/{name}", get(crate::card_pages::card_page))
        .route("/models/{ns}/{name}/files", get(files_page))
        .route("/models/{ns}/{name}/commits", get(commits_page))
        .route(
            "/models/{ns}/{name}/revisions/{revision}",
            get(revision_page),
        )
}

/// Render a page for an anonymous or signed-in caller, setting the CSRF cookie when needed.
pub(crate) fn render(
    auth: &Auth,
    headers: &HeaderMap,
    status: StatusCode,
    page: impl FnOnce(Option<&Viewer<'_>>) -> String,
) -> Response {
    match &auth.0 {
        None => html_response(status, page(None)),
        Some(principal) => {
            let (csrf, set_cookie) = csrf::csrf_for_page(headers);
            let viewer = principal.viewer(&csrf);
            let html = page(Some(&viewer));
            html_with_optional_cookie(status, html, set_cookie)
        }
    }
}

/// A request for a page of one model, after the model was found and the caller may see it. The
/// extractor refuses the request with the not-found or sign-in page otherwise. `params` are the
/// path parameters in order: namespace, name, and for a revision page the revision.
pub(crate) struct RepoPage {
    pub(crate) state: AppState,
    pub(crate) auth: Auth,
    pub(crate) uri: Uri,
    pub(crate) headers: HeaderMap,
    pub(crate) repo: Repo,
    pub(crate) params: Vec<String>,
}

impl RepoPage {
    /// Let only a signed-in person who may push continue. Others get the sign-in redirect or the
    /// refusal page.
    pub(crate) fn require_writer(&self) -> Result<(), Response> {
        let path = self.uri.path();
        let target = self.uri.path_and_query().map_or(path, |pq| pq.as_str());
        require_signed_in(&self.auth, target, &self.headers, &self.state)?;
        check_repo(&self.auth, &self.repo, Action::Push).map_err(|refusal| {
            respond_problem(
                &self.state,
                path,
                &self.headers,
                refusal.kind,
                refusal.detail,
            )
        })
    }
}

impl FromRequestParts<AppState> for RepoPage {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let auth = parts
            .extensions
            .get::<Auth>()
            .cloned()
            .unwrap_or(Auth(None));
        let (uri, headers) = (parts.uri.clone(), parts.headers.clone());
        let missing = || {
            respond_problem(
                state,
                uri.path(),
                &headers,
                ProblemKind::NotFound,
                "The page you asked for does not exist, or you cannot see it.",
            )
        };
        let Path(params) = Path::<Vec<String>>::from_request_parts(parts, state)
            .await
            .map_err(|_| missing())?;
        let (Some(namespace), Some(name)) = (params.first(), params.get(1)) else {
            return Err(missing());
        };
        let repo = page_repo(state, &auth, (namespace, name), &uri, &headers).await?;
        Ok(Self {
            state: state.clone(),
            auth,
            uri,
            headers,
            repo,
            params,
        })
    }
}

/// `GET /models/new`.
async fn new_form(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let principal = match browser_principal(&state, &auth, &uri, &headers) {
        Ok(principal) => principal,
        Err(response) => return response,
    };
    let visibility = match default_visibility(state.meta.as_ref()).await {
        Ok(visibility) => visibility,
        Err(err) => return store_failure(&state, &uri, &headers, &err),
    };
    let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
    let viewer = principal.viewer(&csrf);
    let owners = owner_choices(&state, &principal).await;
    let owner_names: Vec<&str> = owners.iter().map(String::as_str).collect();
    let storages: Vec<&str> = state.blobs.names().collect();
    let form = NewModelForm {
        namespace: &principal.account.handle,
        owners: &owner_names,
        owner: &principal.account.handle,
        name: "",
        visibility: visibility.as_str(),
        storages: &storages,
        storage: DEFAULT_STORAGE,
        csrf: &csrf,
        name_error: None,
        form_error: None,
    };
    let html = new_model_page(&viewer, &form).into_string();
    html_with_optional_cookie(StatusCode::OK, html, set_cookie)
}

/// `POST /models/new`: create the model and open its page, or show the form again with the reason.
async fn new_submit(post: BrowserPost) -> Response {
    let BrowserPost {
        state,
        principal,
        fields,
        headers,
        ..
    } = post;
    let name = fields.get("name").unwrap_or_default().trim().to_owned();
    let visibility = fields.get("visibility").unwrap_or("private").to_owned();
    let owner = match fields.get("owner").unwrap_or_default().trim() {
        "" => principal.account.handle.clone(),
        chosen => chosen.to_owned(),
    };
    let storage = fields.get("storage").map(str::to_owned);
    let created = create_repo_for(
        &state,
        &principal,
        &owner,
        &name,
        Some(&visibility),
        storage.as_deref(),
    )
    .await;
    match created {
        Ok(repo) => {
            let location = urls::model_path(&repo.namespace, &repo.name);
            crate::http::see_other_with_cookies(&location, &[])
        }
        Err(failure) => {
            let (csrf, set_cookie) = csrf::csrf_for_page(&headers);
            let message = failure_message(&failure);
            let owners = owner_choices(&state, &principal).await;
            let owner_names: Vec<&str> = owners.iter().map(String::as_str).collect();
            let storages: Vec<&str> = state.blobs.names().collect();
            let form = NewModelForm {
                namespace: &principal.account.handle,
                owners: &owner_names,
                owner: &owner,
                name: &name,
                visibility: &visibility,
                storages: &storages,
                storage: storage.as_deref().unwrap_or(DEFAULT_STORAGE),
                csrf: &csrf,
                name_error: message.0,
                form_error: message.1,
            };
            let viewer = principal.viewer(&csrf);
            let html = new_model_page(&viewer, &form).into_string();
            html_with_optional_cookie(failure_status(&failure), html, set_cookie)
        }
    }
}

/// `(name field message, form message)` for a failed creation.
fn failure_message(failure: &CreateFailure) -> (Option<&str>, Option<&str>) {
    match failure {
        CreateFailure::Invalid {
            field: "storage",
            message,
        } => (None, Some(message)),
        CreateFailure::Invalid { message, .. } => (Some(message), None),
        CreateFailure::Taken => (Some("That owner already has a model with that name."), None),
        CreateFailure::Forbidden(refusal) => (None, Some(refusal.detail)),
        CreateFailure::Internal => (None, Some("The model could not be created. Try again.")),
    }
}

/// The status of a form that shows a failed creation again: a refused owner is a 403, and a
/// value that cannot be used is a 422.
fn failure_status(failure: &CreateFailure) -> StatusCode {
    match failure {
        CreateFailure::Forbidden(_) => StatusCode::FORBIDDEN,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    }
}

/// The namespaces the caller may create a model in, their own handle first and then each
/// organization whose role allows creating a repository under the organization's policy.
/// `create_repo_for` checks the chosen owner again, so this list only shapes the form.
pub(crate) async fn owner_choices(
    state: &AppState,
    principal: &crate::auth::Principal,
) -> Vec<String> {
    let mut owners = vec![principal.account.handle.clone()];
    for (handle, role) in &principal.grants.orgs {
        let allowed = match state.meta.get_org(handle).await {
            Ok(Some(org)) => kipu_core::org_access::role_allows(
                *role,
                kipu_core::org_access::OrgAction::CreateRepo,
                org.profile.allow_member_repo_create,
            ),
            _ => false,
        };
        if allowed {
            owners.push(handle.clone());
        }
    }
    owners
}

/// The repository for a page, or the page that refuses it. A caller who is not signed in and
/// is merely not allowed yet is sent to sign in.
async fn page_repo(
    state: &AppState,
    auth: &Auth,
    (namespace, name): (&str, &str),
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Repo, Response> {
    match authorize(state, auth, namespace, name, Action::ViewCard).await {
        Ok(repo) => Ok(repo),
        Err(refusal) => Err(refused_page(state, auth, refusal, uri, headers)),
    }
}

fn refused_page(
    state: &AppState,
    auth: &Auth,
    refusal: Refusal,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response {
    if refusal.kind == ProblemKind::Unauthenticated {
        let target = uri.path_and_query().map_or(uri.path(), |pq| pq.as_str());
        if let Err(redirect) = require_signed_in(auth, target, headers, state) {
            return redirect;
        }
    }
    respond_problem(state, uri.path(), headers, refusal.kind, refusal.detail)
}

/// A history failure as a page.
pub(crate) fn history_refused(
    state: &AppState,
    err: &HistoryError,
    uri: &Uri,
    headers: &HeaderMap,
) -> Response {
    let (kind, detail) = match err {
        HistoryError::NotFound => (ProblemKind::NotFound, "No such branch, tag or revision."),
        HistoryError::Internal => (ProblemKind::Internal, "The page could not be read."),
    };
    respond_problem(state, uri.path(), headers, kind, detail)
}

/// Whether the caller may do `action` on `repo` (used for what the page offers, not to refuse).
pub(crate) fn may(auth: &Auth, repo: &Repo, action: Action) -> bool {
    decide(
        &actor_of(auth),
        repo.visibility,
        grant_of(auth, repo),
        action,
    ) == Decision::Allow
}

/// One file as the page needs it, with owned text.
struct FileData {
    path: String,
    size: u64,
    executable: bool,
    blake3: String,
    message: String,
    updated: String,
    href: Option<String>,
    purged: bool,
}

impl FileData {
    fn row(&self) -> FileRow<'_> {
        FileRow {
            path: &self.path,
            size: self.size,
            executable: self.executable,
            blake3: &self.blake3,
            last_message: &self.message,
            updated: &self.updated,
            download_href: self.href.as_deref(),
            purged: self.purged,
        }
    }
}

/// The download link of `path` at `revision`.
fn download_href(repo: &Repo, revision: &str, path: &str) -> String {
    let encoded: Vec<String> = path.split('/').map(percent_encode).collect();
    urls::resolve_path(
        &repo.namespace,
        &repo.name,
        &percent_encode(revision),
        &encoded.join("/"),
    )
}

/// `GET /models/{ns}/{name}/files`: the files of a revision.
async fn files_page(page: RepoPage) -> Response {
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        ..
    } = page;
    let at = crate::card_pages::shown(&uri, &repo);
    let found = match crate::card_pages::shown_head(&state, &repo, &at).await {
        Ok(Some(head)) => files_of(&state, &auth, &repo, head, &at.spec)
            .await
            .map(|files| (Some(head), files)),
        Ok(None) => Ok((None, Vec::new())),
        Err(err) => Err(err),
    };
    match found {
        Ok((head, files)) => {
            let rows: Vec<FileRow<'_>> = files.iter().map(FileData::row).collect();
            with_header(
                &state,
                &auth,
                &repo,
                (&at.spec, at.pinned),
                head,
                |header| {
                    render(&auth, &headers, StatusCode::OK, |viewer| {
                        models::model_files_page(viewer, header, &rows).into_string()
                    })
                },
            )
            .await
        }
        Err(err) => history_refused(&state, &err, &uri, &headers),
    }
}

pub(crate) fn header_of<'a>(
    state: &'a AppState,
    auth: &Auth,
    repo: &'a Repo,
    (branch, pinned): (&'a str, bool),
    (head, extra): (Option<&'a str>, &'a crate::chrome::Chrome),
    links: &'a [kipu_web::models::RefLink<'a>],
) -> ModelHeader<'a> {
    ModelHeader {
        namespace: &repo.namespace,
        name: &repo.name,
        visibility: repo.visibility,
        branch,
        head,
        base_url: &state.config.server.base_url,
        can_push: may(auth, repo, Action::Push),
        can_admin: may(auth, repo, Action::ManageSettings),
        pinned,
        refs: links,
        file_count: extra.file_count,
        revision_count: extra.revision_count,
    }
}

/// Build the page head for `repo` at `head`, with its menu and counters, and give it to `page`.
pub(crate) async fn with_header<T>(
    state: &AppState,
    auth: &Auth,
    repo: &Repo,
    shown: (&str, bool),
    head: Option<Digest>,
    page: impl FnOnce(&ModelHeader<'_>) -> T,
) -> T {
    let chrome = crate::chrome::load(state, repo, head).await;
    let links = chrome.links();
    let head_text = head.map(|d| d.to_string());
    let header = header_of(
        state,
        auth,
        repo,
        shown,
        (head_text.as_deref(), &chrome),
        &links,
    );
    page(&header)
}

/// The files of `revision` with their last commits and, when the caller may download, links.
async fn files_of(
    state: &AppState,
    auth: &Auth,
    repo: &Repo,
    revision: Digest,
    shown_as: &str,
) -> Result<Vec<FileData>, HistoryError> {
    let meta = state.meta.as_ref();
    let rows = meta.list_entries(repo.id, revision).await?;
    let mut last = history::last_commits(meta, repo.id, revision).await?;
    let can_download = may(auth, repo, Action::DownloadFile);
    let purged = meta.purged_digests(repo.id, revision).await?;
    Ok(rows
        .into_iter()
        .map(|row| {
            let commit = last.remove(&row.path);
            FileData {
                href: can_download.then(|| download_href(repo, shown_as, &row.path)),
                purged: purged.contains(&row.blake3),
                executable: row.mode == "exec",
                blake3: row.blake3.hex(),
                message: commit
                    .as_ref()
                    .map(|c| c.message.clone())
                    .unwrap_or_default(),
                updated: commit.map(|c| c.at).unwrap_or_default(),
                path: row.path,
                size: row.size,
            }
        })
        .collect())
}

/// One commit as the history and revision pages need it.
struct CommitData {
    revision: String,
    message: String,
    author: String,
    at: String,
    href: String,
    signature: Option<SignatureState>,
}

impl CommitData {
    fn row(&self) -> CommitRow<'_> {
        CommitRow {
            revision: &self.revision,
            message: &self.message,
            author: &self.author,
            at: &self.at,
            href: &self.href,
            signature: self.signature,
        }
    }
}

/// The account id that a commit names as its author, when the text is one.
fn author_id(text: &str) -> Option<EntityId> {
    EntityId::parse_as(IdKind::Account, text).ok()
}

/// The signature state of each commit of a page. The signatures of the whole page are read in
/// one call; a commit without signatures has no entry.
async fn commit_states(
    state: &AppState,
    repo: &Repo,
    commits: &[kipu_core::wire::CommitInfo],
) -> Result<HashMap<Digest, SignatureState>, MetaError> {
    let pairs: Vec<(Digest, EntityId)> = commits
        .iter()
        .filter_map(|info| Some((info.revision, author_id(&info.author)?)))
        .collect();
    let found = signatures::read(state, repo, &pairs).await?;
    Ok(found
        .iter()
        .filter_map(|(revision, infos)| Some((*revision, signatures::summary(infos)?)))
        .collect())
}

/// The handle of an author, or the id when the account is gone.
async fn author_name(state: &AppState, id: &str) -> String {
    let Some(parsed) = author_id(id) else {
        return id.to_owned();
    };
    match state.meta.get_account(parsed).await {
        Ok(Some(account)) => account.handle,
        _ => id.to_owned(),
    }
}

async fn commit_data(
    state: &AppState,
    repo: &Repo,
    info: kipu_core::wire::CommitInfo,
    signature: Option<SignatureState>,
) -> CommitData {
    CommitData {
        signature,
        href: format!(
            "{}/revisions/{}",
            urls::model_path(&repo.namespace, &repo.name),
            percent_encode(&info.revision.to_string())
        ),
        revision: info.revision.to_string(),
        message: info.message,
        author: author_name(state, &info.author).await,
        at: info.at,
    }
}

/// `GET /models/{ns}/{name}/commits`.
async fn commits_page(page: RepoPage) -> Response {
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        ..
    } = page;
    let start = query_value(&uri, "cursor").unwrap_or_else(|| repo.default_branch.clone());
    let page = match default_head(&state, &repo).await {
        None => Ok(kipu_core::wire::CommitsResponse {
            commits: Vec::new(),
            next_cursor: None,
        }),
        Some(_) => history_page(&state, &repo, &start, COMMITS_PER_PAGE).await,
    };
    match page {
        Ok(page) => render_commits(&state, &auth, &repo, &uri, &headers, page).await,
        Err(err) => history_refused(&state, &err, &uri, &headers),
    }
}

async fn render_commits(
    state: &AppState,
    auth: &Auth,
    repo: &Repo,
    uri: &Uri,
    headers: &HeaderMap,
    page: kipu_core::wire::CommitsResponse,
) -> Response {
    let states = match commit_states(state, repo, &page.commits).await {
        Ok(states) => states,
        Err(err) => return store_failure(state, uri, headers, &err),
    };
    let mut data = Vec::with_capacity(page.commits.len());
    for info in page.commits {
        let signature = states.get(&info.revision).copied();
        data.push(commit_data(state, repo, info, signature).await);
    }
    let head = default_head(state, repo).await;
    let next = page.next_cursor.map(|c| {
        format!(
            "{}/commits?cursor={}",
            urls::model_path(&repo.namespace, &repo.name),
            percent_encode(&c)
        )
    });
    let rows: Vec<CommitRow<'_>> = data.iter().map(CommitData::row).collect();
    with_header(
        state,
        auth,
        repo,
        (&repo.default_branch, false),
        head,
        |header| {
            render(auth, headers, StatusCode::OK, |viewer| {
                models::model_commits_page(viewer, header, &rows, next.as_deref()).into_string()
            })
        },
    )
    .await
}

/// The first value of query parameter `key`, percent-decoded.
pub(crate) fn query_value(uri: &Uri, key: &str) -> Option<String> {
    let query = uri.query()?;
    let (_, value) = query
        .split(['&', ';'])
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)?;
    Some(
        percent_encoding::percent_decode_str(value)
            .decode_utf8_lossy()
            .into_owned(),
    )
}

/// `GET /models/{ns}/{name}/revisions/{revision}`.
async fn revision_page(page: RepoPage) -> Response {
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        params,
    } = page;
    let spec = params.get(2).cloned().unwrap_or_default();
    match revision_data(&state, &auth, &repo, &spec).await {
        Ok(data) => revision_response(&state, &auth, &repo, &headers, &data).await,
        Err(err) => history_refused(&state, &err, &uri, &headers),
    }
}

/// What the revision page reads: its commit, its files, and its signatures and provenance.
struct RevisionData {
    commit: CommitData,
    files: Vec<FileData>,
    trust: TrustData,
}

/// The signatures and provenance of a revision, owned so that the page can borrow them.
struct TrustData {
    signatures: Vec<SignatureLine>,
    provenance: Provenance,
    bases: Vec<(String, Option<String>)>,
}

/// One signature of a revision as the page lists it.
struct SignatureLine {
    state: SignatureState,
    key_name: String,
    fingerprint: String,
}

impl SignatureLine {
    fn row(&self) -> SignatureRow<'_> {
        SignatureRow {
            state: self.state,
            key_name: &self.key_name,
            fingerprint: &self.fingerprint,
        }
    }
}

/// The revision page for the loaded `data`.
async fn revision_response(
    state: &AppState,
    auth: &Auth,
    repo: &Repo,
    headers: &HeaderMap,
    data: &RevisionData,
) -> Response {
    let rows: Vec<FileRow<'_>> = data.files.iter().map(FileData::row).collect();
    let row = data.commit.row();
    let lines: Vec<SignatureRow<'_>> = data
        .trust
        .signatures
        .iter()
        .map(SignatureLine::row)
        .collect();
    let bases = base_rows(&data.trust.bases);
    let view = ProvenanceView {
        builder: data.trust.provenance.builder.as_deref(),
        base_models: &bases,
        datasets: &data.trust.provenance.datasets,
        training_config: data.trust.provenance.training_config.as_deref(),
        other: &data.trust.provenance.other,
    };
    let trust = RevisionTrust {
        signatures: &lines,
        provenance: Some(&view).filter(|view| !view.is_empty()),
    };
    let revision = data.commit.revision.parse::<Digest>().ok();
    with_header(
        state,
        auth,
        repo,
        (&data.commit.revision, false),
        revision,
        |header| {
            render(auth, headers, StatusCode::OK, |viewer| {
                models::revision_page(viewer, header, &row, &rows, &trust).into_string()
            })
        },
    )
    .await
}

/// The signatures of a revision as the page lists them. A state this build does not know is
/// left out.
fn signature_lines(infos: &[SignatureInfo]) -> Vec<SignatureLine> {
    infos
        .iter()
        .filter_map(|info| {
            Some(SignatureLine {
                state: SignatureState::parse(&info.state)?,
                key_name: info.key_name.clone().unwrap_or_default(),
                fingerprint: info.fingerprint.clone().unwrap_or_default(),
            })
        })
        .collect()
}

async fn revision_data(
    state: &AppState,
    auth: &Auth,
    repo: &Repo,
    spec: &str,
) -> Result<RevisionData, HistoryError> {
    let meta = state.meta.as_ref();
    let revision = history::resolve_revision(meta, repo, spec).await?;
    let manifest = history::load_manifest(meta, repo.id, revision).await?;
    let found = signatures::read(state, repo, &[(revision, manifest.author)]).await?;
    let infos: &[SignatureInfo] = found.get(&revision).map_or(&[][..], Vec::as_slice);
    let signature = signatures::summary(infos);
    let lines = signature_lines(infos);
    let provenance = manifest
        .provenance
        .as_ref()
        .map_or_else(Provenance::default, Provenance::from_value);
    let bases = card_data::base_model_links(state, auth, &provenance.base_models).await;
    let info = kipu_core::wire::CommitInfo {
        revision,
        message: manifest.message,
        author: manifest.author.to_string(),
        at: manifest.created_at,
        parents: manifest.parents,
    };
    let files = files_of(state, auth, repo, revision, &revision.to_string()).await?;
    Ok(RevisionData {
        commit: commit_data(state, repo, info, signature).await,
        files,
        trust: TrustData {
            signatures: lines,
            provenance,
            bases,
        },
    })
}

/// `GET /models/{ns}`: the models of one namespace that the caller may see.
async fn namespace_page(
    State(state): State<AppState>,
    Extension(auth): Extension<Auth>,
    Path(namespace): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let models = match crate::catalog::namespace_models(&state, &auth, &namespace).await {
        Ok(models) => models,
        Err(err) => return crate::repo_auth::store_failed(&state, "listing a namespace", &err),
    };
    if models.is_empty() && !namespace_exists(&state, &namespace).await {
        return respond_problem(
            &state,
            uri.path(),
            &headers,
            ProblemKind::NotFound,
            "No such namespace.",
        );
    }
    let org = crate::orgs::get_org(&state, &auth, &namespace).await.ok();
    let profile = org.as_ref().map(profile_of);
    crate::explore::namespace_response(
        &state,
        &auth,
        &headers,
        &namespace,
        models,
        profile.as_ref(),
    )
    .await
}

/// The profile of an organization as the namespace page shows it.
fn profile_of(info: &OrgInfo) -> OrgProfileView<'_> {
    OrgProfileView {
        handle: &info.handle,
        display_name: info.display_name.as_deref(),
        description: info.description.as_deref(),
        website: info.website.as_deref(),
        role: info.role.as_deref(),
    }
}

/// Whether a namespace is an account or an organization, whether or not it holds models.
async fn namespace_exists(state: &AppState, namespace: &str) -> bool {
    if matches!(
        state.meta.get_account_by_handle(namespace).await,
        Ok(Some(_))
    ) {
        return true;
    }
    matches!(
        state.meta.get_org(&namespace.to_ascii_lowercase()).await,
        Ok(Some(_))
    )
}
