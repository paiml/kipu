// SPDX-License-Identifier: Apache-2.0
//! Personal data pages. A person downloads what the registry stores about them and erases their
//! own account from the "Your data" page. An administrator does the same for another account
//! from the administration pages. The page that confirms an erasure stands on its own.

use maud::{html, Markup};

use crate::account::{notice_banners, with_error, FormNotice};
use crate::admin::{admin_page, AdminTab};
use crate::components::{
    box_panel, hidden_input, page_title, submit_button, text_field, ButtonVariant, Field,
};
use crate::layout::{page_bare, page_for, Viewer};
use crate::models::encode_segment;

/// Form fields of the erase forms, used to tell field errors from form-level ones.
const ERASE_FIELDS: [&str; 2] = ["current_password", "confirm_handle"];

/// What the registry keeps about an account, one line each.
const STORED_DATA: [&str; 8] = [
    "Your profile: handle, display name and email address.",
    "Your password, kept only as a salted hash.",
    "The external sign-in linked to your account.",
    "Your web sessions, with the client address and browser name they were started from.",
    "Your personal access tokens and signing keys.",
    "Your organizations, teams, invitations and roles.",
    "Your models, and the revisions you published.",
    "Audit events that you caused or that concern your account.",
];

/// What an erasure does, one line each.
const ERASE_EFFECTS: [&str; 6] = [
    "Your handle and display name become a pseudonym, such as deleted-user-42.",
    "Your email address, password, sessions, tokens, memberships, invitations and roles are deleted.",
    "Your signing keys are revoked.",
    "Models you deleted, and could still restore, are removed for good.",
    "Your revisions stay in place and show the pseudonym as their author.",
    "The handle you had becomes free for others to claim.",
];

/// Something that must be settled before an account can be erased.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocker<'a> {
    /// Models in the account's namespace, as `namespace/name`.
    OwnsModels(&'a [String]),
    /// Organizations where the account is the last owner, by handle.
    LastOwner(&'a [String]),
    /// The account is the last instance administrator.
    LastAdmin,
}

/// The erasure part of a data page.
#[derive(Debug, Clone, Copy, Default)]
pub struct EraseForm<'a> {
    /// What must be settled first. The form is shown only when there is nothing.
    pub blockers: &'a [Blocker<'a>],
    /// The handle that was typed into a refused form.
    pub typed: &'a str,
    /// The messages of a refused form.
    pub notice: FormNotice<'a>,
    /// Whether the account has no password. The erasure of such an account asks for the typed
    /// handle only; the default asks for the password too.
    pub no_password: bool,
}

/// Your own data page: what is stored, the download, and the erasure, which is a form only when
/// nothing blocks it. The form asks for the current password, unless the account has none, and
/// for the handle, typed again.
#[must_use]
pub fn privacy_page(viewer: &Viewer<'_>, form: &EraseForm<'_>) -> Markup {
    let delete = delete_section(
        "/settings/privacy/erase",
        viewer.csrf,
        viewer.handle,
        form,
        !form.no_password,
    );
    page_for(
        Some(viewer),
        "Your data",
        html! {
            (page_title("Your data"))
            (notice_banners(&form.notice, &ERASE_FIELDS))
            (box_panel("What is stored", &stored_list()))
            (box_panel("Download", &download_section("/settings/privacy/export", "Download your data")))
            (box_panel("Delete your account", &delete))
        },
    )
}

/// The data page of another account, for an administrator. It has the same download and erasure
/// as [`privacy_page`], but the erasure asks only for the handle, typed again.
#[must_use]
pub fn account_data_page(viewer: &Viewer<'_>, handle: &str, form: &EraseForm<'_>) -> Markup {
    let base = format!("/admin/users/{}/data", encode_segment(handle));
    let heading = format!("Data of {handle}");
    let delete = delete_section(&format!("{base}/erase"), viewer.csrf, handle, form, false);
    let body = html! {
        (notice_banners(&form.notice, &ERASE_FIELDS))
        (box_panel("What is stored", &stored_list()))
        (box_panel("Download", &download_section(&format!("{base}/export"), "Download this data")))
        (box_panel("Delete this account", &delete))
    };
    admin_page(viewer, AdminTab::Users, &heading, &body)
}

/// The page that says the account is gone. It has no form and links back to the home page.
#[must_use]
pub fn erased_page() -> Markup {
    page_bare(
        "Account erased",
        html! {
            div class="glass-backdrop" {
                section class="glass" aria-labelledby="erased-heading" {
                    h1 id="erased-heading" class="glass-heading" { "Your account has been erased." }
                    p class="glass-lede" {
                        "Your personal data is gone from this registry. Commits you made remain, under a pseudonym."
                    }
                    p { a href="/" { "Back to the home page" } }
                }
            }
        },
    )
}

/// The stored-data list shared by both pages.
fn stored_list() -> Markup {
    html! {
        ul {
            @for line in STORED_DATA {
                li { (line) }
            }
        }
    }
}

/// The download paragraph and its button, a plain link because the export is a GET request.
fn download_section(href: &str, label: &str) -> Markup {
    html! {
        p { "A JSON file with everything listed above. It holds no passwords, session identifiers or token secrets." }
        a class="btn btn-primary" href=(href) { (label) }
    }
}

/// The erasure section: what happens, then either the blockers to settle or the form. The form is
/// never rendered while a blocker exists. `password` adds the current password field.
fn delete_section(
    action: &str,
    csrf: &str,
    handle: &str,
    form: &EraseForm<'_>,
    password: bool,
) -> Markup {
    html! {
        p { "Deleting an account cannot be undone. This is what happens:" }
        ul {
            @for line in ERASE_EFFECTS {
                li { (line) }
            }
        }
        @if form.blockers.is_empty() {
            (erase_form(action, csrf, handle, form, password))
        } @else {
            h3 { "Settle these first" }
            p { "The account cannot be deleted until these are settled. Each item links to the page where it is fixed." }
            (blocker_list(form.blockers))
        }
    }
}

/// The erase form. Its handle field is compared without regard to case by the server.
fn erase_form(
    action: &str,
    csrf: &str,
    handle: &str,
    form: &EraseForm<'_>,
    password: bool,
) -> Markup {
    let confirm_label = format!("Type {handle} to confirm");
    let confirm = with_error(
        Field {
            hint: Some("Capitals do not matter."),
            value: Some(form.typed),
            ..Field::new("confirm_handle", &confirm_label, "text", "off")
        },
        form.notice.errors,
    );
    let current = with_error(
        Field::new(
            "current_password",
            "Current password",
            "password",
            "current-password",
        ),
        form.notice.errors,
    );
    html! {
        form method="post" action=(action) {
            (hidden_input("csrf", csrf))
            @if password {
                (text_field(&current))
            }
            (text_field(&confirm))
            div class="form-actions" {
                (submit_button(ButtonVariant::Danger, "Delete this account"))
            }
        }
    }
}

/// The blockers as a list. Each item links to the page that settles it.
fn blocker_list(blockers: &[Blocker<'_>]) -> Markup {
    html! {
        ul class="blocker-list" {
            @for blocker in blockers {
                (blocker_item(blocker))
            }
        }
    }
}

/// One blocker with its links.
fn blocker_item(blocker: &Blocker<'_>) -> Markup {
    match blocker {
        Blocker::OwnsModels(models) => html! {
            li {
                "Remove these models from your namespace first:"
                ul {
                    @for name in models.iter() {
                        li { (model_link(name)) }
                    }
                }
            }
        },
        Blocker::LastOwner(handles) => html! {
            li {
                "Name another owner for these organizations:"
                ul {
                    @for handle in handles.iter() {
                        li {
                            a href=(format!("/orgs/{}/members", encode_segment(handle))) { (handle) }
                        }
                    }
                }
            }
        },
        Blocker::LastAdmin => html! {
            li {
                "Make another person an instance administrator. "
                a href="/admin/users" { "Open the users page" }
            }
        },
    }
}

/// Link to the settings of `namespace/name`. A name without a slash is shown as plain text.
fn model_link(name: &str) -> Markup {
    let Some((namespace, model)) = name.split_once('/') else {
        return html! { (name) };
    };
    let href = format!(
        "/models/{}/{}/settings",
        encode_segment(namespace),
        encode_segment(model)
    );
    html! { a href=(href) { (name) } }
}

#[cfg(test)]
#[path = "privacy_tests.rs"]
pub(crate) mod tests;
