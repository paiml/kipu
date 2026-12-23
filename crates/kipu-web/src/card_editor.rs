// SPDX-License-Identifier: Apache-2.0
//! The card editor page: a form over the front matter fields and the Markdown body, or the whole
//! file as text. The server fills in the preview, the warnings and the problems, so saving and
//! previewing work without a script. `card-editor.js` only refreshes the preview while typing.
//!
//! Ids and data attributes the script reads: the root `#card-editor` carries `data-api` (where
//! the draft is posted) and `data-csrf`; the form is `#card-form`; the Preview button is
//! `#card-preview-button`; the preview pane is `#card-preview` and the warnings list is
//! `#card-warnings`. Every field has the id of its name, a hint `{id}-hint` and an error line
//! `{id}-error` that is hidden until a problem is set.

use kipu_core::wire_card::{CardDraft, CardPreview, CardProblem, DraftMode};
use maud::{html, Markup, PreEscaped};

use crate::components::{banner, hidden_input, page_title, BannerKind};
use crate::layout::{page_for, Viewer};
use crate::model_chrome::{model_header, Section};
use crate::models::{full_name, model_path, ModelHeader};

/// Pipeline tags offered as suggestions in the task field.
const PIPELINE_TAGS: [&str; 16] = [
    "text-generation",
    "text-classification",
    "token-classification",
    "question-answering",
    "summarization",
    "translation",
    "fill-mask",
    "feature-extraction",
    "sentence-similarity",
    "zero-shot-classification",
    "image-classification",
    "object-detection",
    "image-segmentation",
    "text-to-image",
    "automatic-speech-recognition",
    "text-to-speech",
];

/// Library names offered as suggestions in the library field.
const LIBRARY_NAMES: [&str; 10] = [
    "transformers",
    "diffusers",
    "peft",
    "timm",
    "sentence-transformers",
    "gguf",
    "onnx",
    "mlx",
    "keras",
    "vllm",
];

/// Fields the form mode shows, in page order. Problems for other names go above the form.
const FORM_FIELDS: [&str; 12] = [
    "license",
    "license_name",
    "license_link",
    "pipeline_tag",
    "library_name",
    "language",
    "tags",
    "base_model",
    "datasets",
    "metrics",
    "body",
    "message",
];

/// Fields the text mode shows.
const SOURCE_FIELDS: [&str; 2] = ["text", "message"];

/// What the editor page shows: the draft as typed or loaded, the state of the save and the
/// problems to mark at their fields.
#[derive(Debug, Clone, Copy)]
pub struct CardEditorView<'a> {
    /// The draft: its mode, revision and values.
    pub draft: &'a CardDraft,
    /// Whether the model has no README.md yet, which changes the heading.
    pub is_new: bool,
    /// Commit message to show in the message field.
    pub message: &'a str,
    /// CSRF value for the form and for the script.
    pub csrf: &'a str,
    /// A notice above the form, such as a moved branch or front matter that needs text mode.
    pub notice: Option<&'a str>,
    /// Problems of a refused save.
    pub problems: &'a [CardProblem],
    /// The preview of a Preview press or of a script request.
    pub preview: Option<&'a CardPreview>,
    /// Address the script posts the draft to.
    pub api: &'a str,
}

/// The card editor page of a model. `viewer` must be signed in: its CSRF value is in the view.
#[must_use]
pub fn card_editor_page(
    viewer: &Viewer<'_>,
    header: &ModelHeader<'_>,
    view: &CardEditorView<'_>,
) -> Markup {
    let heading = if view.is_new {
        "Create README.md"
    } else {
        "Edit README.md"
    };
    page_for(
        Some(viewer),
        &format!("{heading} · {}", full_name(header)),
        html! {
            (model_header(header, header.name, Section::Card))
            (page_title(heading))
            (editor(header, view))
            script src="/static/card-editor.js" defer {}
        },
    )
}

/// The editor: notice, problems above the form, then the form with its preview beside it.
fn editor(header: &ModelHeader<'_>, view: &CardEditorView<'_>) -> Markup {
    let shown = shown_fields(view.draft.mode);
    html! {
        div id="card-editor" class="card-editor" data-api=(view.api) data-csrf=(view.csrf) {
            (mode_switch(header, view.draft.mode))
            @if let Some(notice) = view.notice {
                (banner(BannerKind::Warning, notice))
            }
            @for problem in unshown_problems(view, shown) {
                (banner(BannerKind::Critical, &problem.message))
            }
            form method="post" id="card-form" class="card-form"
                action=(edit_path(header)) novalidate {
                (hidden_input("csrf", view.csrf))
                (hidden_input("mode", mode_name(view.draft.mode)))
                (hidden_input("expected_head", view.draft.expected_head.as_deref().unwrap_or_default()))
                div class="card-editor-grid" {
                    div class="card-editor-fields" {
                        @if view.draft.mode == DraftMode::Source {
                            (source_field(view))
                        } @else {
                            (form_fields(view))
                        }
                    }
                    (preview_pane(view))
                }
                div class="card-editor-save" {
                    (row("message", "Commit message", "Shown in the history of the model.",
                        view.message, None, view))
                    div class="form-actions" {
                        button type="submit" name="action" value="preview" id="card-preview-button"
                            class="btn btn-default" { "Preview" }
                        button type="submit" name="action" value="save" id="card-save"
                            class="btn btn-primary" { "Save card" }
                        a class="btn btn-default" href=(model_path(header)) { "Cancel" }
                    }
                }
            }
            (suggestions())
        }
    }
}

/// The fields a mode shows; problems for other names are listed above the form.
fn shown_fields(mode: DraftMode) -> &'static [&'static str] {
    match mode {
        DraftMode::Form => &FORM_FIELDS[..],
        DraftMode::Source => &SOURCE_FIELDS[..],
    }
}

/// Every problem, the ones of a refused save first, then the preview's, in one list.
fn all_problems<'a>(view: &CardEditorView<'a>) -> impl Iterator<Item = &'a CardProblem> {
    let preview = view
        .preview
        .map(|p| p.errors.as_slice())
        .unwrap_or_default();
    view.problems.iter().chain(preview.iter())
}

/// The message of the first problem at `field`, if any.
fn problem_at<'a>(view: &CardEditorView<'a>, field: &str) -> Option<&'a str> {
    all_problems(view)
        .find(|problem| problem.field == field)
        .map(|problem| problem.message.as_str())
}

/// Problems at a field this mode does not show, which therefore go above the form.
fn unshown_problems<'a>(view: &CardEditorView<'a>, shown: &[&str]) -> Vec<&'a CardProblem> {
    all_problems(view)
        .filter(|problem| !shown.contains(&problem.field.as_str()))
        .collect()
}

/// Path of the editor, `/models/{namespace}/{name}/edit`.
fn edit_path(header: &ModelHeader<'_>) -> String {
    format!("{}/edit", model_path(header))
}

/// Name of a mode as the form sends it.
fn mode_name(mode: DraftMode) -> &'static str {
    match mode {
        DraftMode::Form => "form",
        DraftMode::Source => "source",
    }
}

/// The link to the other mode. Its sentence says what switching costs.
fn mode_switch(header: &ModelHeader<'_>, mode: DraftMode) -> Markup {
    let (href, label) = match mode {
        DraftMode::Form => (format!("{}?mode=source", edit_path(header)), "Edit as text"),
        DraftMode::Source => (edit_path(header), "Edit with the form"),
    };
    html! {
        p class="card-mode-switch" {
            a href=(href) { (label) }
            " "
            span class="muted" { "Switching modes loses unsaved changes." }
        }
    }
}

/// The whole file as one text area. The leading newline is written twice on purpose: a text area
/// drops the first one it receives.
fn source_field(view: &CardEditorView<'_>) -> Markup {
    let error = problem_at(view, "text");
    html! {
        (text_area("text", "File text", "The whole README.md, front matter included.",
            &format!("\n{}", view.draft.text), 28, error))
    }
}

/// Every form-mode field in page order, then the Markdown body.
fn form_fields(view: &CardEditorView<'_>) -> Markup {
    let fields = &view.draft.fields;
    html! {
        (row("license", "License", "An SPDX identifier such as apache-2.0 or mit. Use other for a custom license.",
            &fields.license, None, view))
        (row("license_name", "License name", "The name of the license, when it is other.",
            &fields.license_name, None, view))
        (row("license_link", "License link", "A web address of the license text.",
            &fields.license_link, None, view))
        (row("pipeline_tag", "Task", "What the model does. Pick a common task or type another.",
            &fields.pipeline_tag, Some("pipeline-tags"), view))
        (row("library_name", "Library", "The library that loads the model, such as transformers.",
            &fields.library_name, Some("library-names"), view))
        (list_row("language", "Languages", "One language code per line, such as en.", &fields.language, view))
        (list_row("tags", "Tags", "One tag per line.", &fields.tags, view))
        (list_row("base_model", "Base models", "One model per line, as owner/name.", &fields.base_model, view))
        (list_row("datasets", "Datasets", "One dataset per line.", &fields.datasets, view))
        (list_row("metrics", "Metrics", "One metric per line, such as accuracy.", &fields.metrics, view))
        (text_area("body", "Model card", "The Markdown after the front matter.",
            &format!("\n{}", view.draft.body), 18, problem_at(view, "body")))
    }
}

/// The preview pane: the warnings as a list, then the card as the model page shows it.
fn preview_pane(view: &CardEditorView<'_>) -> Markup {
    let warnings = view
        .preview
        .map(|p| p.warnings.as_slice())
        .unwrap_or_default();
    html! {
        div class="card-editor-preview" {
            h2 class="card-preview-title" { "Preview" }
            ul id="card-warnings" class="card-warnings" {
                @for warning in warnings {
                    li { (warning) }
                }
            }
            div id="card-preview" class="card-body card-preview" aria-live="polite" {
                @if let Some(preview) = view.preview {
                    (PreEscaped(preview.html.as_str()))
                } @else {
                    p id="card-preview-empty" class="muted" { "The preview appears here." }
                }
            }
        }
    }
}

/// The hint and error ids that describe a field.
fn described_by(id: &str, error: Option<&str>) -> String {
    if error.is_some() {
        format!("{id}-hint {id}-error")
    } else {
        format!("{id}-hint")
    }
}

/// The error line of a field. It is hidden without a problem, so the script can fill it in.
fn error_line(id: &str, error: Option<&str>) -> Markup {
    html! {
        p class="field-error" id=(format!("{id}-error")) hidden[error.is_none()] {
            (error.unwrap_or_default())
        }
    }
}

/// A labelled single-line input, with an optional suggestion list.
fn row(
    id: &str,
    label: &str,
    hint: &str,
    value: &str,
    list: Option<&str>,
    view: &CardEditorView<'_>,
) -> Markup {
    let error = problem_at(view, id);
    html! {
        div class="field" {
            label for=(id) { (label) }
            input class="input" id=(id) name=(id) type="text" value=(value)
                list=[list] autocomplete="off" spellcheck="false"
                aria-invalid=[error.map(|_| "true")]
                aria-describedby=(described_by(id, error));
            p class="field-hint" id=(format!("{id}-hint")) { (hint) }
            (error_line(id, error))
        }
    }
}

/// A labelled text area holding a list with one entry per line.
fn list_row(
    id: &str,
    label: &str,
    hint: &str,
    values: &[String],
    view: &CardEditorView<'_>,
) -> Markup {
    let text = format!("\n{}", values.join("\n"));
    text_area(id, label, hint, &text, 3, problem_at(view, id))
}

/// A labelled text area. The text is escaped; it is written as it is given.
fn text_area(
    id: &str,
    label: &str,
    hint: &str,
    text: &str,
    rows: u32,
    error: Option<&str>,
) -> Markup {
    html! {
        div class="field" {
            label for=(id) { (label) }
            textarea id=(id) name=(id) rows=(rows) spellcheck="true"
                aria-invalid=[error.map(|_| "true")]
                aria-describedby=(described_by(id, error)) {
                (text)
            }
            p class="field-hint" id=(format!("{id}-hint")) { (hint) }
            (error_line(id, error))
        }
    }
}

/// The suggestion lists of the task and library fields.
fn suggestions() -> Markup {
    html! {
        datalist id="pipeline-tags" {
            @for tag in PIPELINE_TAGS {
                option value=(tag);
            }
        }
        datalist id="library-names" {
            @for name in LIBRARY_NAMES {
                option value=(name);
            }
        }
    }
}

#[cfg(test)]
#[path = "card_editor_tests.rs"]
mod card_editor_tests;
