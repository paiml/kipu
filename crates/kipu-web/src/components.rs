// SPDX-License-Identifier: Apache-2.0
//! Reusable interface components: badges, buttons, tabs, boxes, tables, banners and forms.

use kipu_core::Visibility;
use maud::{html, Markup, PreEscaped};

use crate::icons;

/// Every visibility level, in the order the design gallery shows them.
pub const VISIBILITIES: [Visibility; 5] = [
    Visibility::Public,
    Visibility::ViewOnly,
    Visibility::Internal,
    Visibility::Gated,
    Visibility::Private,
];

/// Visibility levels a model can be given in a form, as `(keyword, label)` pairs.
pub const VISIBILITY_CHOICES: [(&str, &str); 4] = [
    ("public", "Public"),
    ("view_only", "View-only"),
    ("internal", "Internal"),
    ("private", "Private"),
];

/// Class, label and icon of a visibility level.
fn visibility_parts(visibility: Visibility) -> (&'static str, &'static str, Markup) {
    match visibility {
        Visibility::Public => ("badge-public", "Public", icons::globe()),
        Visibility::ViewOnly => ("badge-view-only", "View-only", icons::eye()),
        Visibility::Internal => ("badge-internal", "Internal", icons::building()),
        Visibility::Gated => ("badge-gated", "Gated", icons::shield()),
        Visibility::Private => ("badge-private", "Private", icons::lock()),
    }
}

/// Visibility badge: an icon and a text label, so colour is never the only signal.
#[must_use]
pub fn visibility_badge(visibility: Visibility) -> Markup {
    let (class, label, icon) = visibility_parts(visibility);
    html! {
        span class=(format!("badge {class}")) {
            (icon)
            span { (label) }
        }
    }
}

/// Visual weight of a button. One primary button per view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    /// Filled accent action, for example New model or Save.
    Primary,
    /// Neutral bordered action.
    Default,
    /// Destructive action shown in the danger colour.
    Danger,
}

impl ButtonVariant {
    /// CSS class for this variant.
    fn class(self) -> &'static str {
        match self {
            Self::Primary => "btn btn-primary",
            Self::Default => "btn btn-default",
            Self::Danger => "btn btn-danger",
        }
    }
}

/// Button that does not submit a form (`type="button"`).
#[must_use]
pub fn button(variant: ButtonVariant, label: &str) -> Markup {
    button_of_kind(variant, "button", label)
}

/// Button that submits the enclosing form.
#[must_use]
pub fn submit_button(variant: ButtonVariant, label: &str) -> Markup {
    button_of_kind(variant, "submit", label)
}

/// Shared markup for both button kinds.
fn button_of_kind(variant: ButtonVariant, kind: &str, label: &str) -> Markup {
    html! {
        button type=(kind) class=(variant.class()) { (label) }
    }
}

/// One entry in an underline tab row.
#[derive(Debug, Clone, Copy)]
pub struct Tab<'a> {
    /// Visible text.
    pub label: &'a str,
    /// Target URL.
    pub href: &'a str,
    /// Optional counter shown as a neutral pill.
    pub count: Option<u32>,
}

/// Underline tabs inside a labelled navigation landmark. The tab at `active` gets `aria-current`.
#[must_use]
pub fn tabs(label: &str, items: &[Tab<'_>], active: usize) -> Markup {
    html! {
        nav aria-label=(label) {
            ul class="tabs" {
                @for (index, tab) in items.iter().enumerate() {
                    li class="tab" {
                        a href=(tab.href) aria-current=[(index == active).then_some("page")] {
                            (tab.label)
                            @if let Some(count) = tab.count {
                                span class="counter" { (count) }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Bordered box with a canvas-inset header strip and padded body.
#[must_use]
pub fn box_panel(heading: &str, body: &Markup) -> Markup {
    html! {
        section class="box" {
            header class="box-header" {
                h2 class="box-title" { (heading) }
            }
            div class="box-body" { (body) }
        }
    }
}

/// One model in a list of cards.
#[derive(Debug, Clone, Copy)]
pub struct ModelRow<'a> {
    /// Model name, shown as the link text.
    pub name: &'a str,
    /// Model page URL.
    pub href: &'a str,
    /// Visibility of the model.
    pub visibility: Visibility,
    /// One-line summary.
    pub summary: &'a str,
    /// Main category of the model, such as its pipeline task, when its card names one.
    pub topic: Option<&'a str>,
}

/// Whether a model's badge is shown. Public is what a visitor expects, so only the models that
/// are restricted say so.
#[must_use]
pub fn shows_badge(visibility: Visibility) -> bool {
    visibility != Visibility::Public
}

/// Compact model cards in a grid of two columns on wide screens.
#[must_use]
pub fn model_list(rows: &[ModelRow<'_>]) -> Markup {
    html! {
        ul class="model-grid" {
            @for row in rows {
                li class="model-card" {
                    div class="model-card-head" {
                        a class="model-name" href=(row.href) { (row.name) }
                        @if shows_badge(row.visibility) {
                            (visibility_badge(row.visibility))
                        }
                    }
                    p class="model-summary" { (row.summary) }
                    @if let Some(topic) = row.topic {
                        span class="topic" { (topic) }
                    }
                }
            }
        }
    }
}

/// One file in a file table.
#[derive(Debug, Clone, Copy)]
pub struct FileEntry<'a> {
    /// File name.
    pub name: &'a str,
    /// Digest, shown in monospace under the name.
    pub digest: &'a str,
    /// Message of the last commit that touched the file.
    pub message: &'a str,
    /// Human-readable size.
    pub size: &'a str,
    /// Human-readable last update.
    pub updated: &'a str,
}

/// Dense file table. The message and update columns hide below 768px.
#[must_use]
pub fn file_table(files: &[FileEntry<'_>]) -> Markup {
    html! {
        div class="table-wrap" {
            table class="file-table" {
                thead {
                    tr {
                        th scope="col" { "Name" }
                        th scope="col" class="col-secondary" { "Last message" }
                        th scope="col" class="num" { "Size" }
                        th scope="col" class="col-secondary" { "Updated" }
                    }
                }
                tbody {
                    @for file in files {
                        (file_row(file))
                    }
                }
            }
        }
    }
}

/// One table row for a file.
fn file_row(file: &FileEntry<'_>) -> Markup {
    html! {
        tr {
            th scope="row" {
                span class="file-name" { (file.name) }
                code class="digest" { (file.digest) }
            }
            td class="col-secondary" { (file.message) }
            td class="mono num" { (file.size) }
            td class="col-secondary num" { (file.updated) }
        }
    }
}

/// Monospace command with a copy button. The text is carried in `data-copy` for theme.js.
#[must_use]
pub fn command_snippet(command: &str) -> Markup {
    html! {
        div class="command" {
            pre { code { (command) } }
            button type="button" class="copy-button" data-copy=(command) {
                span class="icon-copy" { (icons::copy()) }
                span class="icon-check" { (icons::check()) }
                span class="copy-text" { "Copy" }
                span class="copy-done" { "Copied" }
            }
        }
    }
}

/// Kind of banner, which sets its colours, icon and assistive-technology role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerKind {
    /// Neutral information.
    Info,
    /// A completed action or passing check.
    Success,
    /// Something that needs attention.
    Warning,
    /// A destructive or blocking problem.
    Critical,
}

impl BannerKind {
    /// Every banner kind, in the order the design gallery shows them.
    pub const ALL: [Self; 4] = [Self::Info, Self::Success, Self::Warning, Self::Critical];

    /// Modifier class for this kind.
    fn class(self) -> &'static str {
        match self {
            Self::Info => "banner-info",
            Self::Success => "banner-success",
            Self::Warning => "banner-warning",
            Self::Critical => "banner-critical",
        }
    }

    /// ARIA role: problems are announced as alerts, the rest as status.
    fn role(self) -> &'static str {
        match self {
            Self::Info | Self::Success => "status",
            Self::Warning | Self::Critical => "alert",
        }
    }

    /// Leading icon.
    fn icon(self) -> Markup {
        match self {
            Self::Info => icons::info(),
            Self::Success => icons::check(),
            Self::Warning => icons::warning(),
            Self::Critical => icons::x(),
        }
    }
}

/// Banner with a leading icon and a message.
#[must_use]
pub fn banner(kind: BannerKind, message: &str) -> Markup {
    html! {
        div class=(format!("banner {}", kind.class())) role=(kind.role()) {
            (kind.icon())
            p { (message) }
        }
    }
}

/// Empty-state block: icon, serif heading, muted text and an optional action.
#[must_use]
pub fn blank_slate(icon: &Markup, heading: &str, description: &str, action: &Markup) -> Markup {
    html! {
        div class="blank-slate" {
            div class="blank-slate-icon" { (icon) }
            h2 class="blank-slate-heading" { (heading) }
            p class="blank-slate-text" { (description) }
            (action)
        }
    }
}

/// Page title in the serif display face.
#[must_use]
pub fn page_title(title: &str) -> Markup {
    html! {
        h1 class="page-title" { (title) }
    }
}

/// Breadcrumb trail. Each item is `(label, Some(href))` for a link or `(label, None)` for the current page.
#[must_use]
pub fn breadcrumb(crumbs: &[(&str, Option<&str>)]) -> Markup {
    html! {
        nav class="breadcrumb" aria-label="Breadcrumb" {
            ol {
                @for &(label, href) in crumbs {
                    li {
                        @if let Some(href) = href {
                            a href=(href) { (label) }
                        } @else {
                            span aria-current="page" { (label) }
                        }
                    }
                }
            }
        }
    }
}

/// A labelled text input with an optional hint and error message.
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    /// Element id; the label, hint and error refer to it.
    pub id: &'a str,
    /// Visible label.
    pub label: &'a str,
    /// Form field name.
    pub name: &'a str,
    /// Input type, such as `text` or `password`.
    pub input_type: &'a str,
    /// `autocomplete` value.
    pub autocomplete: &'a str,
    /// Optional help text under the input.
    pub hint: Option<&'a str>,
    /// Optional error message; marks the input invalid.
    pub error: Option<&'a str>,
    /// Value to put back in the input, such as after a failed submit. Never set for passwords.
    pub value: Option<&'a str>,
}

impl<'a> Field<'a> {
    /// A field whose id is its name, with no hint, error or value yet. Callers set what they need.
    #[must_use]
    pub fn new(name: &'a str, label: &'a str, input_type: &'a str, autocomplete: &'a str) -> Self {
        Self {
            id: name,
            label,
            name,
            input_type,
            autocomplete,
            hint: None,
            error: None,
            value: None,
        }
    }
}

/// Id of a field's hint element.
fn hint_id(field: &Field<'_>) -> String {
    format!("{}-hint", field.id)
}

/// Id of a field's error element.
fn error_id(field: &Field<'_>) -> String {
    format!("{}-error", field.id)
}

/// Space-separated ids of the hint and error elements that are present.
fn described_by(field: &Field<'_>) -> Option<String> {
    let mut ids = Vec::new();
    if field.hint.is_some() {
        ids.push(hint_id(field));
    }
    if field.error.is_some() {
        ids.push(error_id(field));
    }
    (!ids.is_empty()).then(|| ids.join(" "))
}

/// Labelled text input with its hint and error wired to `aria-describedby`.
#[must_use]
pub fn text_field(field: &Field<'_>) -> Markup {
    html! {
        div class="field" {
            label for=(field.id) { (field.label) }
            input class="input" id=(field.id) name=(field.name) type=(field.input_type)
                autocomplete=(field.autocomplete) value=[field.value]
                aria-invalid=[field.error.map(|_| "true")]
                aria-describedby=[described_by(field)];
            @if let Some(hint) = field.hint {
                p class="field-hint" id=(hint_id(field)) { (hint) }
            }
            @if let Some(error) = field.error {
                p class="field-error" id=(error_id(field)) { (error) }
            }
        }
    }
}

/// A POST form around `body`. Every form on the site posts to its own origin.
#[must_use]
pub fn form(action: &str, body: &Markup) -> Markup {
    html! {
        form method="post" action=(action) { (PreEscaped(body.0.as_str())) }
    }
}

/// Several fragments rendered one after another.
#[must_use]
pub fn compose(parts: &[Markup]) -> Markup {
    PreEscaped(parts.iter().map(|part| part.0.as_str()).collect())
}

/// A labelled checkbox with an optional hint.
#[derive(Debug, Clone, Copy)]
pub struct CheckboxField<'a> {
    /// Element id.
    pub id: &'a str,
    /// Visible label.
    pub label: &'a str,
    /// Form field name; the value `on` is sent when ticked.
    pub name: &'a str,
    /// Whether the box starts ticked.
    pub checked: bool,
    /// Optional help text.
    pub hint: Option<&'a str>,
}

/// Labelled checkbox with its hint wired to `aria-describedby`. It submits `on` when ticked.
#[must_use]
pub fn checkbox_field(field: &CheckboxField<'_>) -> Markup {
    checkbox_field_with_value(field, "on")
}

/// Labelled checkbox that submits `value` when ticked, for choice lists such as scopes.
#[must_use]
pub fn checkbox_field_with_value(field: &CheckboxField<'_>, value: &str) -> Markup {
    let hint_id = format!("{}-hint", field.id);
    html! {
        div class="field field-check" {
            input id=(field.id) name=(field.name) type="checkbox" value=(value)
                checked[field.checked]
                aria-describedby=[field.hint.map(|_| hint_id.as_str())];
            label for=(field.id) { (field.label) }
            @if let Some(hint) = field.hint {
                p class="field-hint" id=(hint_id) { (hint) }
            }
        }
    }
}

/// A labelled single-choice select with an optional hint and error message.
#[derive(Debug, Clone, Copy)]
pub struct SelectField<'a> {
    /// Element id.
    pub id: &'a str,
    /// Visible label.
    pub label: &'a str,
    /// Form field name.
    pub name: &'a str,
    /// `(value, label)` choices in display order.
    pub options: &'a [(&'a str, &'a str)],
    /// Value of the selected choice. With none, the browser shows the first choice.
    pub selected: Option<&'a str>,
    /// Optional help text under the select.
    pub hint: Option<&'a str>,
    /// Optional error message.
    pub error: Option<&'a str>,
}

/// Labelled select with its hint and error wired to `aria-describedby`.
#[must_use]
pub fn select_field(field: &SelectField<'_>) -> Markup {
    let hint_id = format!("{}-hint", field.id);
    let error_id = format!("{}-error", field.id);
    let described: Vec<&str> = [
        field.hint.map(|_| hint_id.as_str()),
        field.error.map(|_| error_id.as_str()),
    ]
    .into_iter()
    .flatten()
    .collect();
    html! {
        div class="field" {
            label for=(field.id) { (field.label) }
            select class="input" id=(field.id) name=(field.name)
                aria-invalid=[field.error.map(|_| "true")]
                aria-describedby=[(!described.is_empty()).then(|| described.join(" "))] {
                @for (value, label) in field.options {
                    option value=(value) selected[field.selected == Some(*value)] { (label) }
                }
            }
            @if let Some(hint) = field.hint {
                p class="field-hint" id=(hint_id) { (hint) }
            }
            @if let Some(error) = field.error {
                p class="field-error" id=(error_id) { (error) }
            }
        }
    }
}

/// Hidden form input, used for the CSRF token.
#[must_use]
pub fn hidden_input(name: &str, value: &str) -> Markup {
    html! {
        input type="hidden" name=(name) value=(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(markup: Markup) -> String {
        markup.into_string()
    }

    #[test]
    fn each_visibility_badge_has_its_text_and_an_svg() {
        let expected = ["Public", "View-only", "Internal", "Gated", "Private"];
        for (visibility, label) in VISIBILITIES.into_iter().zip(expected) {
            let out = rendered(visibility_badge(visibility));
            assert!(out.contains(label), "missing {label}: {out}");
            assert!(out.contains("<svg"), "missing icon for {label}: {out}");
            assert!(out.contains("class=\"badge "), "not a badge: {out}");
        }
    }

    #[test]
    fn view_only_badge_is_outlined_with_eye_icon_class() {
        let out = rendered(visibility_badge(Visibility::ViewOnly));
        assert!(out.contains("badge-view-only"));
        assert!(!out.contains("badge-public"));
    }

    #[test]
    fn primary_button_is_a_real_button_of_its_variant() {
        let out = rendered(button(ButtonVariant::Primary, "Save"));
        assert!(out.starts_with("<button type=\"button\" class=\"btn btn-primary\">"));
        assert!(out.contains("Save</button>"));
    }

    #[test]
    fn submit_button_submits_and_danger_has_its_class() {
        let out = rendered(submit_button(ButtonVariant::Danger, "Delete"));
        assert!(out.contains("type=\"submit\""));
        assert!(out.contains("btn-danger"));
    }

    #[test]
    fn tabs_mark_only_the_active_tab_as_current() {
        let items = [
            Tab {
                label: "Models",
                href: "/a",
                count: Some(3),
            },
            Tab {
                label: "Members",
                href: "/b",
                count: None,
            },
        ];
        let out = rendered(tabs("Sections", &items, 1));
        assert_eq!(out.matches("aria-current=\"page\"").count(), 1);
        assert!(out.contains("href=\"/b\" aria-current=\"page\""));
        assert!(out.contains("<span class=\"counter\">3</span>"));
    }

    #[test]
    fn box_and_model_rows_render_name_and_badge() {
        let rows = [ModelRow {
            name: "ns/model",
            href: "/ns/model",
            visibility: Visibility::Gated,
            summary: "A model",
            topic: None,
        }];
        let out = rendered(model_list(&rows));
        assert!(out.contains("ns/model"));
        assert!(out.contains("badge-gated"));
        assert!(rendered(box_panel("Title", &html! { p { "Body" } })).contains("box-title"));
    }

    #[test]
    fn file_table_puts_digest_in_monospace_code() {
        let files = [FileEntry {
            name: "weights.bin",
            digest: "blake3:abc",
            message: "first commit",
            size: "1.2 GiB",
            updated: "today",
        }];
        let out = rendered(file_table(&files));
        assert!(out.contains("<code class=\"digest\">blake3:abc</code>"));
        assert!(out.contains("col-secondary"));
    }

    #[test]
    fn command_snippet_escapes_quotes_in_the_copy_attribute() {
        let out = rendered(command_snippet("echo \"hi\""));
        assert!(out.contains("data-copy=\"echo &quot;hi&quot;\""));
        assert!(out.contains("<code>echo &quot;hi&quot;</code>"));
    }

    #[test]
    fn banners_use_alert_role_only_for_problems() {
        assert!(rendered(banner(BannerKind::Critical, "x")).contains("role=\"alert\""));
        assert!(rendered(banner(BannerKind::Warning, "x")).contains("role=\"alert\""));
        assert!(rendered(banner(BannerKind::Info, "x")).contains("role=\"status\""));
        assert!(rendered(banner(BannerKind::Success, "x")).contains("role=\"status\""));
    }

    #[test]
    fn every_banner_kind_has_its_class_and_icon() {
        let classes = [
            "banner-info",
            "banner-success",
            "banner-warning",
            "banner-critical",
        ];
        for (kind, class) in BannerKind::ALL.into_iter().zip(classes) {
            let out = rendered(banner(kind, "msg"));
            assert!(out.contains(class), "missing {class}: {out}");
            assert!(out.contains("<svg"), "missing icon for {class}");
        }
    }

    #[test]
    fn blank_slate_renders_heading_text_and_action() {
        let action = button(ButtonVariant::Primary, "New model");
        let out = rendered(blank_slate(
            &icons::globe(),
            "No models",
            "Push one.",
            &action,
        ));
        assert!(out.contains("<h2 class=\"blank-slate-heading\">No models</h2>"));
        assert!(out.contains("New model"));
    }

    #[test]
    fn breadcrumb_links_ancestors_and_marks_the_current_page() {
        let out = rendered(breadcrumb(&[("ns", Some("/ns")), ("model", None)]));
        assert!(out.contains("<a href=\"/ns\">ns</a>"));
        assert!(out.contains("<span aria-current=\"page\">model</span>"));
    }

    #[test]
    fn text_field_labels_its_input_and_describes_errors() {
        let field = Field {
            id: "token",
            label: "Token",
            name: "token",
            input_type: "password",
            autocomplete: "off",
            hint: Some("From the log"),
            error: Some("Wrong token"),
            value: None,
        };
        let out = rendered(text_field(&field));
        assert!(out.contains("<label for=\"token\">Token</label>"));
        assert!(out.contains("aria-invalid=\"true\""));
        assert!(out.contains("aria-describedby=\"token-hint token-error\""));
    }

    #[test]
    fn text_field_without_messages_has_no_describedby() {
        let field = Field {
            id: "name",
            label: "Name",
            name: "name",
            input_type: "text",
            autocomplete: "off",
            hint: None,
            error: None,
            value: None,
        };
        let out = rendered(text_field(&field));
        assert!(!out.contains("aria-describedby"));
        assert!(!out.contains("aria-invalid"));
    }

    #[test]
    fn hidden_input_carries_name_and_value() {
        let out = rendered(hidden_input("csrf", "abc"));
        assert!(out.contains("type=\"hidden\""));
        assert!(out.contains("name=\"csrf\""));
        assert!(out.contains("value=\"abc\""));
    }

    #[test]
    fn form_wraps_its_body_in_a_post_form() {
        let html = rendered(form("/setup", &hidden_input("a", "b")));
        assert!(html.starts_with("<form method=\"post\" action=\"/setup\">"));
        assert!(html.contains("name=\"a\""));
    }

    #[test]
    fn compose_joins_fragments_without_escaping_them() {
        let html = rendered(compose(&[hidden_input("a", "1"), hidden_input("b", "2")]));
        assert!(html.contains("name=\"a\"") && html.contains("name=\"b\""));
    }

    #[test]
    fn text_field_puts_the_value_back_escaped() {
        let field = Field {
            id: "x",
            label: "X",
            name: "x",
            input_type: "text",
            autocomplete: "off",
            hint: None,
            error: None,
            value: Some("\"><b>"),
        };
        let html = rendered(text_field(&field));
        assert!(html.contains("value=\"&quot;&gt;&lt;b&gt;\""));
        assert!(!html.contains("<b>"));
    }

    #[test]
    fn checkbox_is_checked_only_when_asked() {
        let mut field = CheckboxField {
            id: "c",
            label: "C",
            name: "c",
            checked: false,
            hint: Some("help"),
        };
        assert!(!rendered(checkbox_field(&field)).contains("checked"));
        field.checked = true;
        let html = rendered(checkbox_field(&field));
        assert!(html.contains("checked") && html.contains("aria-describedby=\"c-hint\""));
    }

    #[test]
    fn checkbox_with_value_submits_its_own_value() {
        let field = CheckboxField {
            id: "scope-models-read",
            label: "models:read",
            name: "scope",
            checked: false,
            hint: None,
        };
        let html = rendered(checkbox_field_with_value(&field, "models:read"));
        assert!(html.contains("name=\"scope\" type=\"checkbox\" value=\"models:read\""));
        assert!(!html.contains("value=\"on\""));
        assert!(rendered(checkbox_field(&field)).contains("value=\"on\""));
    }

    #[test]
    fn select_marks_the_chosen_option_and_wires_errors() {
        let field = SelectField {
            id: "s",
            label: "S",
            name: "s",
            options: &[("a", "Alpha"), ("b", "Beta")],
            selected: Some("b"),
            hint: None,
            error: Some("Pick one."),
        };
        let html = rendered(select_field(&field));
        assert!(html.contains("<option value=\"b\" selected>Beta</option>"));
        assert!(!html.contains("<option value=\"a\" selected"));
        assert!(html.contains("aria-invalid=\"true\"") && html.contains("s-error"));
    }
}
