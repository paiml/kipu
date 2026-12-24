// SPDX-License-Identifier: Apache-2.0
//! The settings tab of a model: who can see it, and the danger zone with typed-name deletion. The
//! page is also the place that lists soft-deleted models for restoring.

use kipu_core::urls;
use maud::{html, Markup};

use crate::components::{
    banner, box_panel, hidden_input, page_title, select_field, submit_button, tabs, text_field,
    BannerKind, ButtonVariant, Field, SelectField, Tab,
};
use crate::layout::{page_for, Viewer};
use crate::model_chrome::{model_header, Section};
use crate::models::{full_name, model_path, ModelHeader};

/// Visibility choices of the settings form, as `(keyword, label)` pairs.
const VISIBILITY_CHOICES: [(&str, &str); 4] = [
    ("public", "Public"),
    ("view_only", "View-only"),
    ("internal", "Internal"),
    ("private", "Private"),
];

/// The sub-tabs under the Settings tab: which part of the settings a page shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsPart {
    /// Visibility and the danger zone.
    General,
    /// Who has a role on the model.
    Access,
}

/// The General and Access links under the Settings tab, with the open one marked.
pub(crate) fn settings_tabs(header: &ModelHeader<'_>, part: SettingsPart) -> Markup {
    let base = format!("{}/settings", model_path(header));
    let access = format!("{base}/access");
    let items = [
        Tab {
            label: "General",
            href: &base,
            count: None,
        },
        Tab {
            label: "Access",
            href: &access,
            count: None,
        },
    ];
    let active = match part {
        SettingsPart::General => 0,
        SettingsPart::Access => 1,
    };
    tabs("Settings sections", &items, active)
}

/// What the settings page shows besides the model header.
#[derive(Debug, Clone, Copy)]
pub struct SettingsForm<'a> {
    /// CSRF value for both forms.
    pub csrf: &'a str,
    /// Keyword of the current visibility.
    pub visibility: &'a str,
    /// Name of the storage backend that holds the files. Shown read-only.
    pub storage: &'a str,
    /// Days a deleted model can be restored.
    pub restore_days: i64,
    /// A confirmation line, such as "Visibility saved."
    pub notice: Option<&'a str>,
    /// An error for the form as a whole.
    pub error: Option<&'a str>,
    /// An error for the typed-name field of the delete form.
    pub confirm_error: Option<&'a str>,
}

/// The "Move to other storage" panel: the form that starts a move of the model to another backend.
#[derive(Debug, Clone, Copy)]
pub struct MoveForm<'a> {
    /// Route the form posts to.
    pub action: &'a str,
    /// CSRF value of the form.
    pub csrf: &'a str,
    /// Name of the backend that holds the files now.
    pub current: &'a str,
    /// Names of the other configured backends, in name order.
    pub targets: &'a [&'a str],
}

/// Settings page: the visibility form and the danger zone.
#[must_use]
pub fn model_settings_page(
    viewer: &Viewer<'_>,
    header: &ModelHeader<'_>,
    form: &SettingsForm<'_>,
) -> Markup {
    model_settings_page_with_move(viewer, header, form, None)
}

/// Settings page, with the move panel after the storage box when `move_to` is given.
#[must_use]
pub fn model_settings_page_with_move(
    viewer: &Viewer<'_>,
    header: &ModelHeader<'_>,
    form: &SettingsForm<'_>,
    move_to: Option<&MoveForm<'_>>,
) -> Markup {
    page_for(
        Some(viewer),
        &format!("Settings · {}", full_name(header)),
        html! {
            (model_header(header, header.name, Section::Settings))
            (settings_tabs(header, SettingsPart::General))
            @if let Some(message) = form.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = form.error {
                (banner(BannerKind::Critical, message))
            }
            (box_panel("Visibility", &visibility_form(header, form)))
            (box_panel("Storage", &storage_field(form)))
            @if let Some(move_form) = move_to {
                (box_panel("Move to other storage", &move_panel(move_form)))
            }
            (danger_zone(header, form))
        },
    )
}

/// The move form. It says that the model keeps working and that garbage collection removes the
/// old files later; the select offers the other backends.
fn move_panel(form: &MoveForm<'_>) -> Markup {
    let options: Vec<(&str, &str)> = form.targets.iter().map(|name| (*name, *name)).collect();
    html! {
        p {
            "The model keeps working during the move. Its files are copied to the backend you "
            "choose, then the model uses that backend. The old files on " (form.current)
            " are removed later by garbage collection."
        }
        form method="post" action=(form.action) {
            (hidden_input("csrf", form.csrf))
            (select_field(&SelectField {
                id: "move-to",
                label: "Move to",
                name: "to",
                options: &options,
                selected: None,
                hint: Some("Only the backends that are not the current one are offered."),
                error: None,
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Default, "Move to other storage"))
            }
        }
    }
}

fn visibility_form(header: &ModelHeader<'_>, form: &SettingsForm<'_>) -> Markup {
    html! {
        form method="post" action=(format!("{}/settings/visibility", model_path(header))) {
            (hidden_input("csrf", form.csrf))
            (select_field(&SelectField {
                id: "visibility",
                label: "Who can see this model",
                name: "visibility",
                options: &VISIBILITY_CHOICES,
                selected: Some(form.visibility),
                hint: Some(
                    "View-only shows the card, files and history to everyone, but only accounts \
                     with read access can download file contents.",
                ),
                error: None,
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Save visibility"))
            }
        }
    }
}

/// The storage name as a read-only input. It is chosen at creation and cannot change afterwards.
fn storage_field(form: &SettingsForm<'_>) -> Markup {
    html! {
        div class="field" {
            label for="storage" { "Storage backend" }
            input class="input" id="storage" type="text" value=(form.storage) readonly
                aria-describedby="storage-hint";
            p class="field-hint" id="storage-hint" {
                "Read-only. An instance administrator can move the model to another backend."
            }
        }
    }
}

fn danger_zone(header: &ModelHeader<'_>, form: &SettingsForm<'_>) -> Markup {
    let name = full_name(header);
    let body = html! {
        p {
            "Deleting hides this model and keeps its name reserved. You can restore it within "
            (form.restore_days) " days from Deleted models in the account menu."
        }
        form method="post" action=(format!("{}/settings/delete", model_path(header))) {
            (hidden_input("csrf", form.csrf))
            (text_field(&Field {
                value: None,
                error: form.confirm_error,
                hint: Some("Type the full name of the model to confirm."),
                ..Field::new("confirm", &format!("Type {name}"), "text", "off")
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Danger, "Delete this model"))
            }
        }
    };
    box_panel("Danger zone", &body)
}

/// One soft-deleted model in the restore list.
#[derive(Debug, Clone, Copy)]
pub struct DeletedRow<'a> {
    /// Owning namespace.
    pub namespace: &'a str,
    /// Repository name.
    pub name: &'a str,
    /// When it was deleted, RFC 3339.
    pub deleted_at: &'a str,
    /// Last moment it can be restored, RFC 3339.
    pub restorable_until: &'a str,
}

/// The list of models the viewer deleted, each with a restore button.
#[must_use]
pub fn deleted_models_page(
    viewer: &Viewer<'_>,
    rows: &[DeletedRow<'_>],
    notice: Option<&str>,
) -> Markup {
    page_for(
        Some(viewer),
        "Deleted models",
        html! {
            (page_title("Deleted models"))
            @if let Some(message) = notice {
                (banner(BannerKind::Success, message))
            }
            @if rows.is_empty() {
                p class="muted" { "You have no deleted models." }
            } @else {
                (deleted_table(viewer, rows))
            }
        },
    )
}

fn deleted_table(viewer: &Viewer<'_>, rows: &[DeletedRow<'_>]) -> Markup {
    html! {
        div class="table-wrap" { table class="user-table" {
            thead { tr {
                th scope="col" { "Model" }
                th scope="col" { "Deleted" }
                th scope="col" { "Restorable until" }
                th scope="col" { span class="visually-hidden" { "Action" } }
            } }
            tbody {
                @for row in rows {
                    tr {
                        td { code { (row.namespace) "/" (row.name) } }
                        td { (row.deleted_at) }
                        td { (row.restorable_until) }
                        td {
                            form method="post"
                                action=(format!("{}/settings/restore", urls::model_path(row.namespace, row.name))) {
                                (hidden_input("csrf", viewer.csrf))
                                (submit_button(ButtonVariant::Default, "Restore"))
                            }
                        }
                    }
                }
            }
        } }
    }
}

#[cfg(test)]
#[path = "model_settings_tests.rs"]
mod tests;
