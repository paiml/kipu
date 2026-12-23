// SPDX-License-Identifier: Apache-2.0
//! The administration pages: an overview with the instance totals, the users and their roles,
//! the storage backends and the audit log. They share one title and one row of tabs, and an
//! instance administrator reaches them from the account menu.

use maud::{html, Markup};

use crate::account::{notice_banners, with_error, FormNotice};
use crate::components::{
    blank_slate, box_panel, checkbox_field, hidden_input, page_title, tabs, text_field,
    CheckboxField, Field, Tab,
};
use crate::icons;
use crate::layout::{page_for, Viewer};
use crate::models::human_size;

/// Form fields of the new-user form, used to tell field errors from form-level ones.
const USER_FIELDS: [&str; 4] = ["handle", "display_name", "email", "password"];

/// One row of the audit log.
#[derive(Debug, Clone, Copy)]
pub struct AuditRow<'a> {
    /// Human-readable time of the event.
    pub at: &'a str,
    /// Who acted.
    pub actor: &'a str,
    /// What was done.
    pub action: &'a str,
    /// What it was done to.
    pub target: &'a str,
    /// Free-form detail.
    pub detail: &'a str,
    /// Client address, when recorded.
    pub ip: Option<&'a str>,
}

/// The totals the overview shows.
#[derive(Debug, Clone, Copy)]
pub struct StatsView {
    /// Models that are not deleted.
    pub models: u64,
    /// Models in the deleted list.
    pub deleted_models: u64,
    /// Commits across every model.
    pub revisions: u64,
    /// Stored files, counted once.
    pub files: u64,
    /// Bytes of the stored files, counted once.
    pub storage_bytes: u64,
    /// Accounts.
    pub users: u64,
    /// Accounts with the administrator role.
    pub admins: u64,
}

/// One account in the users table.
#[derive(Debug, Clone, Copy)]
pub struct UserRow<'a> {
    /// Handle.
    pub handle: &'a str,
    /// Name shown on the profile.
    pub display_name: &'a str,
    /// Contact address.
    pub email: &'a str,
    /// Whether the account holds the administrator role.
    pub admin: bool,
    /// Date the account was created.
    pub created: &'a str,
    /// Whether this is the account looking at the page, which cannot change its own role.
    pub is_self: bool,
}

/// What the new-user form holds. The password is never put back.
#[derive(Debug, Clone, Copy, Default)]
pub struct NewUserValues<'a> {
    /// Handle as typed.
    pub handle: &'a str,
    /// Display name as typed.
    pub display_name: &'a str,
    /// Email as typed.
    pub email: &'a str,
    /// Whether the administrator box was ticked.
    pub admin: bool,
}

/// Which tab of the administration pages is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminTab {
    /// The instance totals.
    Overview,
    /// Accounts and roles.
    Users,
    /// The storage backends and their state.
    Storage,
    /// Garbage collection and integrity checks.
    Jobs,
    /// The audit log.
    Audit,
}

impl AdminTab {
    fn index(self) -> usize {
        match self {
            Self::Overview => 0,
            Self::Users => 1,
            Self::Storage => 2,
            Self::Jobs => 3,
            Self::Audit => 4,
        }
    }
}

/// The page frame: title, the row of tabs and `body`.
pub(crate) fn admin_page(viewer: &Viewer<'_>, tab: AdminTab, title: &str, body: &Markup) -> Markup {
    let items = [
        Tab {
            label: "Overview",
            href: "/admin",
            count: None,
        },
        Tab {
            label: "Users",
            href: "/admin/users",
            count: None,
        },
        Tab {
            label: "Storage",
            href: "/admin/storage",
            count: None,
        },
        Tab {
            label: "Maintenance",
            href: "/admin/jobs",
            count: None,
        },
        Tab {
            label: "Audit log",
            href: "/admin/audit",
            count: None,
        },
    ];
    page_for(
        Some(viewer),
        &format!("{title} - Administration"),
        html! {
            (page_title("Administration"))
            (tabs("Administration sections", &items, tab.index()))
            div class="admin-body" { (body) }
        },
    )
}

/// `one` when `count` is exactly one, otherwise `many`.
pub(crate) fn plural(count: u64, one: &'static str, many: &'static str) -> &'static str {
    if count == 1 {
        one
    } else {
        many
    }
}

/// The overview: one tile per total.
#[must_use]
pub fn overview_page(viewer: &Viewer<'_>, stats: &StatsView) -> Markup {
    let storage = human_size(stats.storage_bytes);
    let tiles = [
        ("Models", stats.models.to_string(), "Not deleted".to_owned()),
        (
            "Storage used",
            storage,
            format!(
                "{} stored {}",
                stats.files,
                plural(stats.files, "file", "files")
            ),
        ),
        (
            "Commits",
            stats.revisions.to_string(),
            "Across all models".to_owned(),
        ),
        (
            "Users",
            stats.users.to_string(),
            format!(
                "{} {}",
                stats.admins,
                plural(stats.admins, "administrator", "administrators")
            ),
        ),
        (
            "Deleted models",
            stats.deleted_models.to_string(),
            "Can be restored".to_owned(),
        ),
    ];
    let body = html! {
        ul class="stat-grid" {
            @for (label, value, note) in &tiles {
                li class="stat" {
                    span class="stat-label" { (label) }
                    span class="stat-value" { (value) }
                    span class="stat-note" { (note) }
                }
            }
        }
    };
    admin_page(viewer, AdminTab::Overview, "Overview", &body)
}

/// The users: the add-user form and the table of accounts with a button that grants or removes
/// the administrator role.
#[must_use]
pub fn users_page(
    viewer: &Viewer<'_>,
    users: &[UserRow<'_>],
    values: &NewUserValues<'_>,
    notice: &FormNotice<'_>,
) -> Markup {
    let body = html! {
        (notice_banners(notice, &USER_FIELDS))
        (box_panel("Add a user", &new_user_form(viewer.csrf, values, notice)))
        (box_panel("Users", &user_table(users, viewer.csrf)))
    };
    admin_page(viewer, AdminTab::Users, "Users", &body)
}

fn new_user_form(csrf: &str, values: &NewUserValues<'_>, notice: &FormNotice<'_>) -> Markup {
    let handle = Field {
        value: Some(values.handle),
        hint: Some("2 to 39 letters, digits and hyphens. It is also their namespace."),
        ..Field::new("handle", "Handle", "text", "off")
    };
    let name = Field {
        value: Some(values.display_name),
        ..Field::new("display_name", "Display name", "text", "off")
    };
    let email = Field {
        value: Some(values.email),
        ..Field::new("email", "Email", "email", "off")
    };
    let password = Field {
        hint: Some("At least 12 characters. They can change it after signing in."),
        ..Field::new("password", "Initial password", "password", "new-password")
    };
    let admin = CheckboxField {
        id: "admin",
        label: "Administrator",
        name: "admin",
        checked: values.admin,
        hint: Some("Can manage users and see the audit log."),
    };
    html! {
        form method="post" action="/admin/users" {
            (hidden_input("csrf", csrf))
            (text_field(&with_error(handle, notice.errors)))
            (text_field(&with_error(name, notice.errors)))
            (text_field(&with_error(email, notice.errors)))
            (text_field(&with_error(password, notice.errors)))
            (checkbox_field(&admin))
            div class="form-actions" {
                button type="submit" class="btn btn-primary" { "Add user" }
            }
        }
    }
}

fn user_table(users: &[UserRow<'_>], csrf: &str) -> Markup {
    html! {
        div class="table-wrap table-flush" role="region" aria-label="Users" tabindex="0" {
            table class="user-table" {
                caption class="visually-hidden" { "Users" }
                thead {
                    tr {
                        th scope="col" { "User" }
                        th scope="col" { "Email" }
                        th scope="col" { "Role" }
                        th scope="col" { "Created" }
                        th scope="col" { span class="visually-hidden" { "Actions" } }
                    }
                }
                tbody {
                    @for user in users {
                        (user_row(user, csrf))
                    }
                }
            }
        }
    }
}

fn user_row(user: &UserRow<'_>, csrf: &str) -> Markup {
    html! {
        tr {
            th scope="row" {
                span class="user-handle" { (user.handle) }
                @if !user.display_name.is_empty() {
                    span class="muted user-name" { (user.display_name) }
                }
            }
            td { (user.email) }
            td { (role_badge(user.admin)) }
            td { (user.created) }
            td class="num" { (role_button(user, csrf)) }
        }
    }
}

fn role_badge(admin: bool) -> Markup {
    html! {
        @if admin {
            span class="badge badge-admin" { (icons::shield()) span { "Administrator" } }
        } @else {
            span class="muted" { "Member" }
        }
    }
}

/// The form that grants or removes the role. Nobody changes their own role from here, so an
/// administrator cannot lock themselves out.
fn role_button(user: &UserRow<'_>, csrf: &str) -> Markup {
    let (action, label, value) = if user.admin {
        ("Remove administrator", "Remove admin", "0")
    } else {
        ("Make administrator", "Make admin", "1")
    };
    html! {
        @if user.is_self {
            span class="muted" { "You" }
        } @else {
            form method="post" action=(format!("/admin/users/{}/admin", user.handle)) class="inline-form" {
                (hidden_input("csrf", csrf))
                (hidden_input("admin", value))
                button type="submit" class="btn btn-default" aria-label=(format!("{action}: {}", user.handle)) { (label) }
            }
        }
    }
}

/// The audit log: a captioned table of events, or a blank slate when there are none.
#[must_use]
pub fn audit_page(viewer: &Viewer<'_>, events: &[AuditRow<'_>]) -> Markup {
    let body = html! {
        p class="muted" { "Changes made on this instance, as recorded by the server." }
        @if events.is_empty() {
            (blank_slate(
                &icons::info(),
                "No events yet",
                "Actions taken on this instance will be listed here.",
                &html! {},
            ))
        } @else {
            (audit_table(events))
        }
    };
    admin_page(viewer, AdminTab::Audit, "Audit log", &body)
}

/// The audit table in a scrollable wrapper that can take keyboard focus.
fn audit_table(events: &[AuditRow<'_>]) -> Markup {
    html! {
        div class="table-wrap" role="region" aria-label="Audit events" tabindex="0" {
            table class="audit-table" {
                caption { "Audit events" }
                thead {
                    tr {
                        th scope="col" { "When" }
                        th scope="col" { "Actor" }
                        th scope="col" { "Action" }
                        th scope="col" { "Target" }
                        th scope="col" { "Detail" }
                        th scope="col" { "IP" }
                    }
                }
                tbody {
                    @for event in events {
                        (audit_row(event))
                    }
                }
            }
        }
    }
}

/// One audit row. The client address shows a dash when none was recorded.
fn audit_row(event: &AuditRow<'_>) -> Markup {
    html! {
        tr {
            th scope="row" { (event.at) }
            td { (event.actor) }
            td { (event.action) }
            td { (event.target) }
            td { (event.detail) }
            td class="mono" { (event.ip.unwrap_or("-")) }
        }
    }
}

#[cfg(test)]
#[path = "admin_tests.rs"]
pub(crate) mod tests;
