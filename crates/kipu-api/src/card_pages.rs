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
    let bases: Vec<BaseModel<'_>> = data
        .base_models
        .iter()
        .map(|(text, href)| BaseModel {
            text,
            href: href.as_deref(),
        })
        .collect();
    let results: Vec<ResultRow<'_>> = data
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
    let formats: Vec<FormatRow<'_>> = data
        .formats
        .iter()
        .map(|(format, files)| FormatRow {
            label: format.label(),
            files: *files,
            unsafe_on_load: format.executes_code_on_load(),
        })
        .collect();
    let card = CardView {
        html: &data.html,
        warnings: &data.warnings,
        state: card_state(data.outcome),
    };
    let meta = meta_panel(data, &bases, &results, &formats);
    model_card_page(viewer, header, &card, &meta).into_string()
}

fn card_state(outcome: CardOutcome) -> CardState {
    match outcome {
        CardOutcome::Rendered => CardState::Rendered,
        CardOutcome::Missing => CardState::Missing,
        CardOutcome::TooLarge => CardState::TooLarge,
    }
}

fn meta_panel<'a>(
    data: &'a CardData,
    bases: &'a [BaseModel<'a>],
    results: &'a [ResultRow<'a>],
    formats: &'a [FormatRow<'a>],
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
        base_models: bases,
        results,
        total_size: data.total_size,
        file_count: data.file_count,
        revision_count: data.revision_count,
        last_update: &data.last_update,
        formats,
        parameters: data.tensors.as_ref().map(|t| t.parameters),
        dtypes: data.tensors.as_ref().map_or(&[], |t| t.dtypes.as_slice()),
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
    }
}
