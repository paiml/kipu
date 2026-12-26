// SPDX-License-Identifier: Apache-2.0
//! The administration pages: an overview with the instance totals, the users and their roles,
//! the storage backends and the audit log. They share one title and one row of tabs, and an
//! instance administrator reaches them from the account menu.

use kipu_core::Visibility;
use maud::{html, Markup};

use crate::account::{notice_banners, with_error, FormNotice};
use crate::components::{
    blank_slate, box_panel, checkbox_field, hidden_input, page_title, select_field, submit_button,
    tabs, text_field, ButtonVariant, CheckboxField, Field, SelectField, Tab, VISIBILITY_CHOICES,
};
use crate::icons;
use crate::layout::{page_for, Viewer};
use crate::models::{encode_segment, human_size};
use crate::notices::contact_href;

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

/// Whether an account can be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Its person can log in.
    Active,
    /// Nobody can log in to it.
    Suspended,
    /// Its personal data is gone for good. It has no actions.
    Erased,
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
    /// Whether the account can be used.
    pub standing: Standing,
}

/// The access settings of the instance, as the form on the overview shows them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessView {
    /// Whether visitors may browse public models without signing in.
    pub anonymous: bool,
    /// Visibility of a new model when its creator names none.
    pub default_visibility: Visibility,
    /// Whether the settings were just stored, which shows a message.
    pub saved: bool,
}

/// Retention settings and notice links shown read-only on the overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionView<'a> {
    /// Days a sign-in lasts.
    pub session_days: u32,
    /// Days audit events are kept; zero keeps them for good.
    pub audit_days: u32,
    /// Privacy notice address, when configured.
    pub privacy_url: Option<&'a str>,
    /// Terms address, when configured.
    pub terms_url: Option<&'a str>,
    /// Abuse contact, an email address or an http(s) address, when configured.
    pub abuse_contact: Option<&'a str>,
}

impl Default for RetentionView<'_> {
    /// The configuration defaults: seven days of sessions, audit events kept for good, no links.
    fn default() -> Self {
        Self {
            session_days: 7,
            audit_days: 0,
            privacy_url: None,
            terms_url: None,
            abuse_contact: None,
        }
    }
}

/// The external sign-in service, as the overview describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalSignInView<'a> {
    /// Name of the service, as the sign-in button calls it.
    pub name: &'a str,
    /// The address the service calls itself by. It is shown as text, without its scheme.
    pub issuer: &'a str,
    /// Whether people without an account get one on their first sign-in. Otherwise they are
    /// refused and link their identity under their settings.
    pub creates_accounts: bool,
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

/// The overview: one tile per total, then the access form, the retention and notices panel and the
/// external sign-in panel. `external` is `None` when no external sign-in service is configured.
#[must_use]
pub fn overview_page(
    viewer: &Viewer<'_>,
    stats: &StatsView,
    access: AccessView,
    retention: &RetentionView<'_>,
    external: Option<&ExternalSignInView<'_>>,
) -> Markup {
    let saved = FormNotice {
        success: access.saved.then_some("Access settings saved."),
        errors: &[],
    };
    let body = html! {
        (notice_banners(&saved, &[]))
        (stat_grid(stats))
        (access_panel(viewer, access))
        (retention_panel(retention))
        (external_panel(external))
    };
    admin_page(viewer, AdminTab::Overview, "Overview", &body)
}

/// One tile per total.
fn stat_grid(stats: &StatsView) -> Markup {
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
    html! {
        ul class="stat-grid" {
            @for (label, value, note) in &tiles {
                li class="stat" {
                    span class="stat-label" { (label) }
                    span class="stat-value" { (value) }
                    span class="stat-note" { (note) }
                }
            }
        }
    }
}

/// The form for anonymous browsing and the visibility of new models.
fn access_panel(viewer: &Viewer<'_>, access: AccessView) -> Markup {
    let body = html! {
        form method="post" action="/admin/settings" {
            (hidden_input("csrf", viewer.csrf))
            (checkbox_field(&CheckboxField {
                id: "anonymous_access",
                label: "Allow anonymous access",
                name: "anonymous_access",
                checked: access.anonymous,
                hint: Some("Visitors can browse public models without signing in. Untick the box to make everyone sign in first."),
            }))
            (select_field(&SelectField {
                id: "default_visibility",
                label: "Default visibility for new repositories",
                name: "default_visibility",
                options: &VISIBILITY_CHOICES,
                selected: Some(access.default_visibility.as_str()),
                hint: Some("Used when the creator does not choose one. Existing models keep theirs."),
                error: None,
            }))
            (submit_button(ButtonVariant::Primary, "Save access settings"))
        }
    };
    box_panel("Access", &body)
}

/// The panel that says whether external sign-in is on, which service it uses and what happens to
/// people without an account.
fn external_panel(external: Option<&ExternalSignInView<'_>>) -> Markup {
    let body = html! {
        @if let Some(sign_in) = external {
            p {
                "External sign-in is on. People sign in with " (sign_in.name)
                " at " (without_scheme(sign_in.issuer)) "."
            }
            p {
                @if sign_in.creates_accounts {
                    "People without an account get one the first time they sign in."
                } @else {
                    "People without an account are refused. They link their identity under Settings."
                }
            }
        } @else {
            p class="muted" { "External sign-in is off." }
        }
    };
    box_panel("External sign-in", &body)
}

/// The address without its `https://` or `http://` scheme, so that the page holds no URL.
fn without_scheme(address: &str) -> &str {
    address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("http://"))
        .unwrap_or(address)
}

/// The read-only panel of retention and notices.
fn retention_panel(retention: &RetentionView<'_>) -> Markup {
    let body = html! {
        dl class="retention-list" {
            dt { "Sign-in sessions" }
            dd { (retention.session_days) " " (plural(u64::from(retention.session_days), "day", "days")) }
            dt { "Audit events" }
            dd { (audit_retention(retention.audit_days)) }
            dt { "Privacy notice" }
            dd { (notice_value(retention.privacy_url, str::to_owned)) }
            dt { "Terms" }
            dd { (notice_value(retention.terms_url, str::to_owned)) }
            dt { "Abuse contact" }
            dd { (notice_value(retention.abuse_contact, contact_href)) }
        }
    };
    box_panel("Retention and notices", &body)
}

/// How long audit events are kept, in words.
fn audit_retention(days: u32) -> String {
    if days == 0 {
        "Kept for good".to_owned()
    } else {
        format!("{days} {}", plural(u64::from(days), "day", "days"))
    }
}

/// The configured value as a link, or a note that it is not set.
fn notice_value(value: Option<&str>, href_of: fn(&str) -> String) -> Markup {
    html! {
        @if let Some(value) = value {
            a href=(href_of(value)) rel="noopener noreferrer nofollow" { (value) }
        } @else {
            span class="muted" { "Not set" }
        }
    }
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
        (box_panel("Users", &html! {
            p class="muted" { "Suspending an account logs it out everywhere and deletes its API tokens. Letting it in again does not bring them back." }
            (user_table(users, viewer.csrf))
        }))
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
            td {
                (role_badge(user.admin))
                @if user.standing == Standing::Suspended { " " span class="badge badge-suspended" { "Suspended" } }
            }
            td { (user.created) }
            td class="num" { (user_actions(user, csrf)) }
        }
    }
}

/// The row actions: a link to the personal data and the role button. An erased account has
/// neither, only the word "Erased".
fn user_actions(user: &UserRow<'_>, csrf: &str) -> Markup {
    html! {
        @if user.standing == Standing::Erased {
            span class="muted" { "Erased" }
        } @else {
            a class="btn btn-default" href=(format!("/admin/users/{}/data", encode_segment(user.handle)))
                aria-label=(format!("Personal data: {}", user.handle)) { "Data" }
            (role_button(user, csrf))
            (access_button(user, csrf))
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

/// The form that suspends an account or lets it in again. Nobody suspends themselves.
fn access_button(user: &UserRow<'_>, csrf: &str) -> Markup {
    let (action, value, class) = if user.standing == Standing::Suspended {
        ("Let in again", "1", "btn btn-default")
    } else {
        ("Suspend", "0", "btn btn-danger")
    };
    html! {
        @if !user.is_self {
            form method="post" action=(format!("/admin/users/{}/access", user.handle)) class="inline-form" {
                (hidden_input("csrf", csrf))
                (hidden_input("access", value))
                button type="submit" class=(class) aria-label=(format!("{action}: {}", user.handle)) { (action) }
            }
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
