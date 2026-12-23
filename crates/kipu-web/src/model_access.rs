// SPDX-License-Identifier: Apache-2.0
//! The access page of a model: the accounts and teams with a role on it, a form per row to change
//! or remove that role, and a form to give a new one. Controls appear only for those who may manage
//! access; everyone who reaches the page otherwise sees the list alone.

use kipu_core::wire_orgs::AccessInfo;
use maud::{html, Markup};

use crate::components::{
    banner, box_panel, hidden_input, select_field, submit_button, text_field, BannerKind,
    ButtonVariant, Field, SelectField,
};
use crate::layout::{page_for, Viewer};
use crate::model_chrome::{model_header, Section};
use crate::model_settings::{settings_tabs, SettingsPart};
use crate::models::{encode_segment, full_name, model_path, ModelHeader};

/// Kinds of grantee the add form offers, as `(keyword, label)` pairs.
const KIND_CHOICES: [(&str, &str); 2] = [("account", "Account"), ("team", "Team")];

/// Roles a grantee may hold on a model, as `(keyword, label)` pairs.
const ROLE_CHOICES: [(&str, &str); 3] = [("read", "Read"), ("write", "Write"), ("admin", "Admin")];

/// What the access page shows besides the model header.
#[derive(Debug, Clone, Copy)]
pub struct AccessForm<'a> {
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// Roles given on the model. Its owner is not listed.
    pub access: &'a [AccessInfo],
    /// Whether the viewer may change or remove roles and give new ones.
    pub can_manage: bool,
    /// Kind selected in the add form: `account` or `team`.
    pub kind: &'a str,
    /// Account handle or team name typed in the add form, put back after a refusal.
    pub name: &'a str,
    /// Role selected in the add form: `read`, `write` or `admin`.
    pub role: &'a str,
    /// A confirmation line, such as "Access saved."
    pub notice: Option<&'a str>,
    /// An error for the page as a whole.
    pub error: Option<&'a str>,
    /// An error for the name field of the add form.
    pub name_error: Option<&'a str>,
}

/// Access page: the roles on the model, and the forms that change them.
#[must_use]
pub fn model_access_page(
    viewer: &Viewer<'_>,
    header: &ModelHeader<'_>,
    form: &AccessForm<'_>,
) -> Markup {
    page_for(
        Some(viewer),
        &format!("Access · {}", full_name(header)),
        html! {
            (model_header(header, header.name, Section::Settings))
            (settings_tabs(header, SettingsPart::Access))
            @if let Some(message) = form.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = form.error {
                (banner(BannerKind::Critical, message))
            }
            (box_panel("Roles", &access_list(header, form)))
            @if form.can_manage {
                (box_panel("Give a role", &add_form(header, form)))
            }
        },
    )
}

/// The table of roles, or a line saying there are none.
fn access_list(header: &ModelHeader<'_>, form: &AccessForm<'_>) -> Markup {
    html! {
        @if form.access.is_empty() {
            p class="muted" { "No account or team has a role on this model yet." }
        } @else {
            div class="table-wrap" { table class="user-table" {
                thead { tr {
                    th scope="col" { "Account or team" }
                    th scope="col" { "Kind" }
                    th scope="col" { "Role" }
                    @if form.can_manage {
                        th scope="col" { span class="visually-hidden" { "Action" } }
                    }
                } }
                tbody {
                    @for (index, grant) in form.access.iter().enumerate() {
                        (access_row(header, form, index, grant))
                    }
                }
            } }
        }
    }
}

/// One role: its name and kind, the role itself, and with rights the change and remove forms.
fn access_row(
    header: &ModelHeader<'_>,
    form: &AccessForm<'_>,
    index: usize,
    grant: &AccessInfo,
) -> Markup {
    let base = format!(
        "{}/settings/access/{}/{}",
        model_path(header),
        encode_segment(&grant.kind),
        encode_segment(&grant.name)
    );
    html! {
        tr {
            td { (grant.name) }
            td { (grant.kind) }
            td {
                @if form.can_manage {
                    (role_change_form(form, &base, index, &grant.name, &grant.role))
                } @else {
                    (grant.role)
                }
            }
            @if form.can_manage {
                td {
                    form method="post" action=(format!("{base}/remove")) {
                        (hidden_input("csrf", form.csrf))
                        (submit_button(ButtonVariant::Danger, "Remove"))
                    }
                }
            }
        }
    }
}

/// A role select with its own label and a save button, posting to the row's role route.
fn role_change_form(
    form: &AccessForm<'_>,
    base: &str,
    index: usize,
    name: &str,
    current: &str,
) -> Markup {
    let id = format!("role-{index}");
    html! {
        form method="post" action=(format!("{base}/role")) class="role-form" {
            (hidden_input("csrf", form.csrf))
            label class="visually-hidden" for=(id) { "Role for " (name) }
            select class="input" id=(id) name="role" {
                @for (value, label) in ROLE_CHOICES {
                    option value=(value) selected[current == value] { (label) }
                }
            }
            (submit_button(ButtonVariant::Default, "Save role"))
        }
    }
}

/// The form that gives a role to an account or a team.
fn add_form(header: &ModelHeader<'_>, form: &AccessForm<'_>) -> Markup {
    html! {
        form method="post" action=(format!("{}/settings/access", model_path(header))) {
            (hidden_input("csrf", form.csrf))
            (select_field(&SelectField {
                id: "access-kind",
                label: "Kind",
                name: "kind",
                options: &KIND_CHOICES,
                selected: Some(form.kind),
                hint: None,
                error: None,
            }))
            (text_field(&Field {
                value: Some(form.name),
                error: form.name_error,
                hint: Some("An account handle, or the name of a team in the organization."),
                ..Field::new("name", "Account or team name", "text", "off")
            }))
            (select_field(&SelectField {
                id: "access-role",
                label: "Role",
                name: "role",
                options: &ROLE_CHOICES,
                selected: Some(form.role),
                hint: None,
                error: None,
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Give role"))
            }
        }
    }
}

#[cfg(test)]
#[path = "model_access_tests.rs"]
mod tests;
