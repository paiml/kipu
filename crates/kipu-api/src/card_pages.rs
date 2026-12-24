// SPDX-License-Identifier: Apache-2.0
//! The model page: the card of a revision beside the metadata rail, and the choice of which
//! revision a model page shows (`?revision=` names a branch, tag or revision id; without it the
//! default branch).

use axum::http::{StatusCode, Uri};
use axum::response::Response;
use kipu_core::{urls, Digest};
use kipu_meta::Repo;
use kipu_web::card_page::{
    model_card_page, BaseModel, CardState, CardView, FormatRow, MetaPanel, ResultRow,
};
use kipu_web::trust::{AprView, ProvenanceView};

use crate::apr_files::AprFile;
use crate::auth::percent_encode;
use crate::card_data::{self, CardData, CardOutcome};
use crate::history::{self, HistoryError};
use crate::model_pages::{history_refused, query_value, render, with_header, RepoPage};
use crate::models::default_head;
use crate::state::AppState;

/// The revision a page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    /// Branch, tag or revision id to show.
    pub(crate) spec: String,
    /// Whether the caller asked for it, which tab links then carry along.
    pub(crate) pinned: bool,
}

/// The revision named by the `revision` query parameter, else the default branch.
pub(crate) fn shown(uri: &Uri, repo: &Repo) -> Shown {
    match query_value(uri, "revision").filter(|spec| !spec.is_empty()) {
        Some(spec) => Shown { spec, pinned: true },
        None => Shown {
            spec: repo.default_branch.clone(),
            pinned: false,
        },
    }
}

/// The revision id to show. `None` is an empty repository; a revision the caller named that
/// does not exist is an error.
pub(crate) async fn shown_head(
    state: &AppState,
    repo: &Repo,
    shown: &Shown,
) -> Result<Option<Digest>, HistoryError> {
    if shown.pinned {
        let id = history::resolve_revision(state.meta.as_ref(), repo, &shown.spec).await?;
        return Ok(Some(id));
    }
    Ok(default_head(state, repo).await)
}

/// `GET /models/{ns}/{name}`: the model card and its metadata.
pub(crate) async fn card_page(page: RepoPage) -> Response {
    let RepoPage {
        state,
        auth,
        uri,
        headers,
        repo,
        ..
    } = page;
    let at = shown(&uri, &repo);
    let loaded = match shown_head(&state, &repo, &at).await {
        Ok(Some(head)) => load(&state, &auth, &repo, head, &at)
            .await
            .map(|d| Some((head, d))),
        Ok(None) => Ok(None),
        Err(err) => Err(err),
    };
    match loaded {
        Ok(found) => {
            let head = found.as_ref().map(|(head, _)| *head);
            with_header(
                &state,
                &auth,
                &repo,
                (&at.spec, at.pinned),
                head,
                |header| {
                    render(&auth, &headers, StatusCode::OK, |viewer| {
                        render_page(viewer, header, found.as_ref().map(|(_, data)| data))
                    })
                },
            )
            .await
        }
        Err(err) => history_refused(&state, &err, &uri, &headers),
    }
}

async fn load(
    state: &AppState,
    auth: &crate::auth::Auth,
    repo: &Repo,
    head: Digest,
    at: &Shown,
) -> Result<CardData, HistoryError> {
    let base_path = urls::resolve_path(&repo.namespace, &repo.name, &percent_encode(&at.spec), "");
    card_data::load(state, auth, repo, head, &base_path).await
}

/// The rows of the rail that come from the loaded data. They are owned here so that the
/// metadata panel can borrow them.
struct RailRows<'a> {
    bases: Vec<BaseModel<'a>>,
    results: Vec<ResultRow<'a>>,
    formats: Vec<FormatRow<'a>>,
    provenance_bases: Vec<BaseModel<'a>>,
}

impl<'a> RailRows<'a> {
    fn new(data: &'a CardData) -> Self {
        let results = data
            .meta
            .results
            .iter()
            .map(|r| ResultRow {
                task: &r.task,
                dataset: &r.dataset,
                metric: &r.metric,
                value: &r.value,
            })
            .collect();
        let formats = data
            .formats
            .iter()
            .map(|(format, files)| FormatRow {
                label: format.label(),
                files: *files,
                unsafe_on_load: format.executes_code_on_load(),
            })
            .collect();
        Self {
            bases: base_rows(&data.base_models),
            results,
            formats,
            provenance_bases: base_rows(&data.provenance_bases),
        }
    }
}

/// Base model rows for links: the text, and the page it links to when there is one.
pub(crate) fn base_rows(links: &[(String, Option<String>)]) -> Vec<BaseModel<'_>> {
    links
        .iter()
        .map(|(text, href)| BaseModel {
            text,
            href: href.as_deref(),
        })
        .collect()
}

/// The page for a loaded revision, or for an empty repository when there is no data.
fn render_page(
    viewer: Option<&kipu_web::layout::Viewer<'_>>,
    header: &kipu_web::models::ModelHeader<'_>,
    data: Option<&CardData>,
) -> String {
    let Some(data) = data else {
        let card = CardView {
            html: "",
            warnings: &[],
            state: CardState::Missing,
        };
        let meta = empty_panel();
        return model_card_page(viewer, header, &card, &meta).into_string();
    };
    let rows = RailRows::new(data);
    let apr: Vec<AprView<'_>> = data.apr.iter().map(apr_view).collect();
    let provenance = provenance_view(data, &rows.provenance_bases);
    let card = CardView {
        html: &data.html,
        warnings: &data.warnings,
        state: card_state(data.outcome),
    };
    let meta = meta_panel(data, &rows, &apr, &provenance);
    model_card_page(viewer, header, &card, &meta).into_string()
}

fn card_state(outcome: CardOutcome) -> CardState {
    match outcome {
        CardOutcome::Rendered => CardState::Rendered,
        CardOutcome::Missing => CardState::Missing,
        CardOutcome::TooLarge => CardState::TooLarge,
    }
}

/// The panel view of one `.apr` file. Metadata that could not be read shows as absent.
fn apr_view(file: &AprFile) -> AprView<'_> {
    let summary = &file.summary;
    let meta = summary.metadata.as_ref();
    AprView {
        file: &file.path,
        version: summary.header.version,
        flags: &summary.header.flags,
        tensors: summary.header.tensors,
        name: meta.and_then(|m| m.name.as_deref()),
        model_type: meta.and_then(|m| m.model_type.as_deref()),
        architecture: meta.and_then(|m| m.architecture.as_deref()),
        quantization: meta.and_then(|m| m.quantization.as_deref()),
        license: meta.and_then(|m| m.license.as_deref()),
        parameters: meta.and_then(|m| m.parameters),
        layers: meta.and_then(|m| m.layers),
        hidden_size: meta.and_then(|m| m.hidden_size),
        context_length: meta.and_then(|m| m.context_length),
        vocab_size: meta.and_then(|m| m.vocab_size),
    }
}

/// The provenance view of the revision, with the rows of its base models.
fn provenance_view<'a>(data: &'a CardData, bases: &'a [BaseModel<'a>]) -> ProvenanceView<'a> {
    ProvenanceView {
        builder: data.provenance.builder.as_deref(),
        base_models: bases,
        datasets: &data.provenance.datasets,
        training_config: data.provenance.training_config.as_deref(),
        other: &data.provenance.other,
    }
}

fn meta_panel<'a>(
    data: &'a CardData,
    rows: &'a RailRows<'a>,
    apr: &'a [AprView<'a>],
    provenance: &'a ProvenanceView<'a>,
) -> MetaPanel<'a> {
    let meta = &data.meta;
    MetaPanel {
        license: meta.license.as_deref(),
        license_name: meta.license_name.as_deref(),
        license_link: meta.license_link.as_deref(),
        pipeline_tag: meta.pipeline_tag.as_deref(),
        library_name: meta.library_name.as_deref(),
        language: &meta.language,
        tags: &meta.tags,
        datasets: &meta.datasets,
        metrics: &meta.metrics,
        base_models: &rows.bases,
        results: &rows.results,
        total_size: data.total_size,
        file_count: data.file_count,
        revision_count: data.revision_count,
        last_update: &data.last_update,
        formats: &rows.formats,
        parameters: data.tensors.as_ref().map(|t| t.parameters),
        dtypes: data.tensors.as_ref().map_or(&[], |t| t.dtypes.as_slice()),
        signature: data.signature,
        provenance: Some(provenance),
        apr,
    }
}

/// The rail of a repository with no revision yet.
fn empty_panel() -> MetaPanel<'static> {
    MetaPanel {
        license: None,
        license_name: None,
        license_link: None,
        pipeline_tag: None,
        library_name: None,
        language: &[],
        tags: &[],
        datasets: &[],
        metrics: &[],
        base_models: &[],
        results: &[],
        total_size: 0,
        file_count: 0,
        revision_count: 0,
        last_update: "",
        formats: &[],
        parameters: None,
        dtypes: &[],
        signature: None,
        provenance: None,
        apr: &[],
    }
}
