// SPDX-License-Identifier: Apache-2.0
//! The model card page: the card body and its states, metadata warnings, the evaluation results
//! and the metadata rail. Every metadata string is escaped. Only `CardView::html`, which the
//! Markdown renderer has already sanitized, is inserted unescaped.

use kipu_core::signing::SignatureState;
use maud::{html, Markup, PreEscaped};

use crate::components::{banner, blank_slate, box_panel, command_snippet, BannerKind};
use crate::dates::time_text;
use crate::icons;
use crate::layout::{page_for, Viewer};
use crate::model_chrome::{model_header, Section};
use crate::models::{empty_model, full_name, human_size, model_path, ModelHeader};
use crate::trust::{apr_panel, provenance_panel, signature_badge, AprView, ProvenanceView};

/// Units of `human_count`, base 1000, with their suffixes.
const COUNT_UNITS: [(u128, &str); 6] = [
    (1_000, "K"),
    (1_000_000, "M"),
    (1_000_000_000, "B"),
    (1_000_000_000_000, "T"),
    (1_000_000_000_000_000, "P"),
    (1_000_000_000_000_000_000, "E"),
];

/// Relationship set on links that leave the site.
const LINK_REL: &str = "noopener noreferrer nofollow";

/// The card to show: its sanitized HTML, the metadata problems and the state of the card.
#[derive(Debug, Clone, Copy)]
pub struct CardView<'a> {
    /// Already sanitized by `markdown::render_card_html`.
    pub html: &'a str,
    /// Metadata problems to list above the card.
    pub warnings: &'a [String],
    /// Whether the card is shown, missing or too large to show.
    pub state: CardState,
}

/// State of the card of a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardState {
    /// The card is shown.
    Rendered,
    /// The repository has no `README.md`.
    Missing,
    /// The card is larger than the page will render.
    TooLarge,
}

/// A model this one was derived from, with the address of its page when it has one.
#[derive(Debug, Clone, Copy)]
pub struct BaseModel<'a> {
    /// Name shown in the list.
    pub text: &'a str,
    /// Page of the base model; `None` shows the name as plain text.
    pub href: Option<&'a str>,
}

/// One evaluation result: a metric of a task on a dataset.
#[derive(Debug, Clone, Copy)]
pub struct ResultRow<'a> {
    /// Task name.
    pub task: &'a str,
    /// Dataset name.
    pub dataset: &'a str,
    /// Metric name.
    pub metric: &'a str,
    /// Metric value, as written in the card.
    pub value: &'a str,
}

/// One weight format present in the revision and how many files use it.
#[derive(Debug, Clone, Copy)]
pub struct FormatRow<'a> {
    /// Format label, such as `safetensors`.
    pub label: &'a str,
    /// Number of files of this format.
    pub files: usize,
    /// Whether loading such a file runs code, which is shown as a warning.
    pub unsafe_on_load: bool,
}

/// Everything the metadata rail and the card header show about a model.
#[derive(Debug, Clone, Copy)]
pub struct MetaPanel<'a> {
    /// License identifier, such as `apache-2.0` or `other`.
    pub license: Option<&'a str>,
    /// Human name of the license, used with `other`.
    pub license_name: Option<&'a str>,
    /// Link to the license text.
    pub license_link: Option<&'a str>,
    /// Pipeline tag, shown as the task.
    pub pipeline_tag: Option<&'a str>,
    /// Library name.
    pub library_name: Option<&'a str>,
    /// Languages of the model.
    pub language: &'a [String],
    /// Tags of the model.
    pub tags: &'a [String],
    /// Datasets the model was trained on.
    pub datasets: &'a [String],
    /// Metric names the model reports.
    pub metrics: &'a [String],
    /// Models this one was derived from.
    pub base_models: &'a [BaseModel<'a>],
    /// Evaluation results, shown in their own box.
    pub results: &'a [ResultRow<'a>],
    /// Total size of the files in bytes.
    pub total_size: u64,
    /// Number of files in the revision.
    pub file_count: usize,
    /// Number of revisions in the repository.
    pub revision_count: u64,
    /// RFC 3339 time of the last update; empty when unknown.
    pub last_update: &'a str,
    /// Weight formats of the revision.
    pub formats: &'a [FormatRow<'a>],
    /// Parameter count, when the weights could be read.
    pub parameters: Option<u64>,
    /// Tensor data types of the weights.
    pub dtypes: &'a [String],
    /// What the signatures of the latest revision are worth; `None` when it is unsigned.
    pub signature: Option<SignatureState>,
    /// Provenance of the latest revision; an empty view shows no panel.
    pub provenance: Option<&'a ProvenanceView<'a>>,
    /// The `.apr` files of the latest revision that could be read.
    pub apr: &'a [AprView<'a>],
}

/// Model card page: the model header and tabs, then the card with its states and the metadata
/// rail. A repository with no revision shows the empty-model blank slate instead of the card.
#[must_use]
pub fn model_card_page(
    viewer: Option<&Viewer<'_>>,
    header: &ModelHeader<'_>,
    card: &CardView<'_>,
    meta: &MetaPanel<'_>,
) -> Markup {
    page_for(
        viewer,
        &full_name(header),
        html! {
            (model_header(header, header.name, Section::Card))
            div class="model-layout" {
                div class="model-main" { (main_column(header, card, meta)) }
                (rail(meta))
            }
        },
    )
}

/// Count with one decimal above 999, in base 1000: `999`, `1.2K`, `7.2B`. The decimal is
/// truncated, so a value never rounds up into the next unit.
#[must_use]
pub fn human_count(n: u64) -> String {
    let value = u128::from(n);
    match COUNT_UNITS.iter().rev().find(|(unit, _)| value >= *unit) {
        None => n.to_string(),
        Some((unit, suffix)) => {
            let tenths = value * 10 / unit;
            format!("{}.{}{suffix}", tenths / 10, tenths % 10)
        }
    }
}

/// The main column: the empty-model slate, or the card with its warnings and results.
fn main_column(header: &ModelHeader<'_>, card: &CardView<'_>, meta: &MetaPanel<'_>) -> Markup {
    html! {
        @if header.head.is_none() {
            (empty_model(header))
        } @else {
            @if card.state != CardState::Missing {
                (edit_link(header))
            }
            (warnings_banner(card.warnings))
            (card_state(header, card))
            (results_box(meta.results))
        }
    }
}

/// Banner listing the metadata problems, or nothing when there are none.
fn warnings_banner(warnings: &[String]) -> Markup {
    html! {
        @if !warnings.is_empty() {
            div class="banner banner-warning" role="alert" {
                (icons::warning())
                div {
                    p { "Some card metadata could not be read" }
                    ul {
                        @for warning in warnings {
                            li { (warning) }
                        }
                    }
                }
            }
        }
    }
}

/// The card body for a rendered card, or the blank slate or banner for the other states.
fn card_state(header: &ModelHeader<'_>, card: &CardView<'_>) -> Markup {
    match card.state {
        CardState::Rendered => html! {
            div class="card-body" { (PreEscaped(card.html)) }
        },
        CardState::Missing => missing_card(header),
        CardState::TooLarge => html! {
            (banner(
                BannerKind::Warning,
                "The model card is too large to show here. Download README.md from the Files tab.",
            ))
        },
    }
}

/// Whether the viewer may edit the card on this page: they may push, and the page shows the
/// default branch, which is the only one the editor changes.
fn may_edit(header: &ModelHeader<'_>) -> bool {
    header.can_push && !header.pinned
}

/// Address of the card editor of the model.
fn edit_path(header: &ModelHeader<'_>) -> String {
    format!("{}/edit", model_path(header))
}

/// The Edit card button, for the viewers that may edit the card.
fn edit_link(header: &ModelHeader<'_>) -> Markup {
    html! {
        @if may_edit(header) {
            div class="card-actions" {
                a class="btn btn-default" href=(edit_path(header)) { "Edit card" }
            }
        }
    }
}

/// Blank slate for a repository without a card. Writers get the push command and the button
/// that opens the card editor.
fn missing_card(header: &ModelHeader<'_>) -> Markup {
    let action = html! {
        @if header.can_push {
            (command_snippet(&format!("kipu push ./my-model --to {}", full_name(header))))
        }
        @if may_edit(header) {
            a class="btn btn-primary" href=(edit_path(header)) { "Create a model card" }
        }
    };
    blank_slate(
        &icons::info(),
        "No model card yet",
        "Add a README.md at the top of the repository.",
        &action,
    )
}

/// The evaluation results box, or nothing when there are no results.
fn results_box(results: &[ResultRow<'_>]) -> Markup {
    html! {
        @if !results.is_empty() {
            (box_panel("Evaluation results", &results_table(results)))
        }
    }
}

/// Table of evaluation results: task, dataset, metric and value.
fn results_table(results: &[ResultRow<'_>]) -> Markup {
    html! {
        div class="table-wrap" {
            table class="file-table" aria-label="Evaluation results" {
                thead {
                    tr {
                        th scope="col" { "Task" }
                        th scope="col" { "Dataset" }
                        th scope="col" { "Metric" }
                        th scope="col" class="num" { "Value" }
                    }
                }
                tbody {
                    @for row in results {
                        tr {
                            td { (row.task) }
                            td { (row.dataset) }
                            td { (row.metric) }
                            td class="num" { (row.value) }
                        }
                    }
                }
            }
        }
    }
}

/// The metadata rail: About, then tags, lineage, datasets, metrics and formats when any. Each
/// part is a small heading over its content, separated by rules, so the rail stays light.
fn rail(meta: &MetaPanel<'_>) -> Markup {
    html! {
        aside class="model-rail" aria-label="Model details" {
            (rail_section("About", &about_list(meta)))
            @if !meta.tags.is_empty() {
                (rail_section("Tags", &tag_pills(meta.tags)))
            }
            @if !meta.base_models.is_empty() {
                (rail_section("Lineage", &lineage_list(meta.base_models)))
            }
            @if !meta.datasets.is_empty() {
                (rail_section("Datasets", &string_list(meta.datasets)))
            }
            @if !meta.metrics.is_empty() {
                (rail_section("Metrics", &string_list(meta.metrics)))
            }
            @if has_formats(meta) {
                (rail_section("Formats", &formats_list(meta)))
            }
            (rail_section("Signature", &signature_badge(meta.signature)))
            @if let Some(view) = meta.provenance {
                (provenance_panel(view))
            }
            (apr_panel(meta.apr))
        }
    }
}

/// One rail part: a heading and its body.
fn rail_section(heading: &str, body: &Markup) -> Markup {
    html! {
        section class="rail-section" {
            h2 class="rail-title" { (heading) }
            (body)
        }
    }
}

/// Definition list of the About rows that have a value.
fn about_list(meta: &MetaPanel<'_>) -> Markup {
    html! {
        dl class="rail-facts" {
            @for (term, value) in about_rows(meta) {
                dt { (term) }
                dd { (value) }
            }
        }
    }
}

/// The About rows, in display order, leaving out the ones without a value.
fn about_rows(meta: &MetaPanel<'_>) -> Vec<(&'static str, Markup)> {
    [
        ("License", license_value(meta)),
        ("Task", optional_text(meta.pipeline_tag)),
        ("Library", optional_text(meta.library_name)),
        ("Languages", joined_text(meta.language)),
        ("Size", Some(text(&human_size(meta.total_size)))),
        ("Files", Some(text(&meta.file_count.to_string()))),
        ("Revisions", Some(text(&meta.revision_count.to_string()))),
        (
            "Last updated",
            (!meta.last_update.is_empty()).then(|| time_text(meta.last_update)),
        ),
    ]
    .into_iter()
    .filter_map(|(term, value)| value.map(|value| (term, value)))
    .collect()
}

/// Escaped text as markup.
fn text(value: &str) -> Markup {
    html! { (value) }
}

/// The text as markup, or nothing when it is absent or empty.
fn optional_text(value: Option<&str>) -> Option<Markup> {
    value.filter(|value| !value.is_empty()).map(text)
}

/// The values joined with commas, or nothing when the list is empty.
fn joined_text(values: &[String]) -> Option<Markup> {
    (!values.is_empty()).then(|| text(&values.join(", ")))
}

/// The license row value. `other` shows the license name, linked when a link is set.
fn license_value(meta: &MetaPanel<'_>) -> Option<Markup> {
    match meta.license {
        Some("other") => Some(other_license(meta)),
        Some(identifier) => Some(text(identifier)),
        None => optional_text(meta.license_name),
    }
}

/// A license named `other`: its name, as a link when the card gives a usable link.
fn other_license(meta: &MetaPanel<'_>) -> Markup {
    let name = optional_text(meta.license_name).unwrap_or_else(|| text("other"));
    match meta.license_link.filter(|link| is_link(link)) {
        Some(link) => html! { a href=(link) rel=(LINK_REL) { (name) } },
        None => name,
    }
}

/// Whether an address may be a link: a site path, or an `http` or `https` URL.
fn is_link(href: &str) -> bool {
    (href.starts_with('/') && !href.starts_with("//"))
        || href.starts_with("https://")
        || href.starts_with("http://")
}

/// Small pills, one per tag.
fn tag_pills(tags: &[String]) -> Markup {
    html! {
        div class="rail-pills" {
            @for tag in tags {
                span class="pill" { (tag) }
            }
        }
    }
}

/// Lineage list: each base model is a link when it has a usable address.
pub(crate) fn lineage_list(models: &[BaseModel<'_>]) -> Markup {
    html! {
        ul class="rail-list" {
            @for model in models {
                li {
                    @if let Some(href) = model.href.filter(|href| is_link(href)) {
                        a href=(href) { (model.text) }
                    } @else {
                        (model.text)
                    }
                }
            }
        }
    }
}

/// Plain list of names.
pub(crate) fn string_list(items: &[String]) -> Markup {
    html! {
        ul class="rail-list" {
            @for item in items {
                li { (item) }
            }
        }
    }
}

/// Whether the Formats box has anything to show.
fn has_formats(meta: &MetaPanel<'_>) -> bool {
    !meta.formats.is_empty() || meta.parameters.is_some()
}

/// Formats box: one row per format, then parameters and tensor types when they are known.
fn formats_list(meta: &MetaPanel<'_>) -> Markup {
    html! {
        @if !meta.formats.is_empty() {
            ul class="rail-list" {
                @for row in meta.formats {
                    (format_row(row))
                }
            }
        }
        @if let Some(parameters) = meta.parameters {
            ul class="rail-list" {
                li { "Parameters " (human_count(parameters)) }
                @if !meta.dtypes.is_empty() {
                    li { "Types " (meta.dtypes.join(", ")) }
                }
            }
        }
    }
}

/// One format: its label, its file count, and a warning when loading it runs code.
fn format_row(row: &FormatRow<'_>) -> Markup {
    let files = if row.files == 1 { "file" } else { "files" };
    html! {
        li class="format-row" {
            span { (row.label) }
            span class="muted" { (row.files) " " (files) }
            @if row.unsafe_on_load {
                span class="badge badge-gated" {
                    (icons::warning())
                    span { "Runs code when loaded" }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "card_page_tests.rs"]
mod card_page_tests;
