// SPDX-License-Identifier: Apache-2.0
//! Pages of the external sign-in: the button on the log in page, the settings page that links or
//! unlinks the external identity, the page that continues to the service, and the page for a
//! sign-in that could not be finished.

use maud::{html, Markup};

use crate::account::{notice_banners, with_error, FormNotice};
use crate::components::{
    box_panel, hidden_input, page_title, submit_button, text_field, ButtonVariant, Field,
};
use crate::dates::time_text;
use crate::layout::{page_bare, page_for, Viewer};
use crate::models::encode_segment;

/// Form fields of the link and unlink forms, used to tell field errors from form-level ones.
const PASSWORD_FIELDS: [&str; 1] = ["current_password"];

/// The external identity linked to an account, as the settings page shows it.
#[derive(Debug, Clone, Copy)]
pub struct LinkedIdentity<'a> {
    /// Label the service gave the identity: its username, name or address.
    pub label: &'a str,
    /// Timestamp of when the identity was linked.
    pub linked_at: &'a str,
    /// Timestamp of when the identity last signed in, or `None` when it never did.
    pub last_used_at: Option<&'a str>,
}

/// What the linked sign-in settings page shows.
#[derive(Debug, Clone, Copy)]
pub struct IdentityView<'a> {
    /// Name of the external sign-in service, as the button calls it.
    pub service: &'a str,
    /// The linked identity, or `None` when the account is not linked.
    pub linked: Option<LinkedIdentity<'a>>,
    /// Whether the account has a password. Linking and unlinking ask for it when it does.
    pub has_password: bool,
}

/// The linked sign-in settings page: the linked identity with an unlink form, or the link form.
#[must_use]
pub fn identity_page(
    viewer: &Viewer<'_>,
    view: &IdentityView<'_>,
    notice: &FormNotice<'_>,
) -> Markup {
    page_for(
        Some(viewer),
        "Linked sign-in",
        html! {
            (page_title("Linked sign-in"))
            (notice_banners(notice, &PASSWORD_FIELDS))
            (box_panel("Linked sign-in", &identity_body(viewer, view, notice)))
        },
    )
}

/// The body of the settings panel: the linked identity or the link form, and the actions.
fn identity_body(viewer: &Viewer<'_>, view: &IdentityView<'_>, notice: &FormNotice<'_>) -> Markup {
    html! {
        @if let Some(linked) = view.linked {
            p { "Your account is linked to " (view.service) "." }
            dl class="token-meta" {
                dt { "Signed in as" }
                dd { (linked.label) }
                dt { "Linked" }
                dd { (time_text(linked.linked_at)) }
                dt { "Last used" }
                dd {
                    @if let Some(at) = linked.last_used_at { (time_text(at)) } @else { "never" }
                }
            }
            @if view.has_password {
                (identity_form(viewer, "/settings/identity/unlink", "Unlink", ButtonVariant::Danger, notice, true))
            } @else {
                p { "This account has no password, so the link stays in place." }
            }
        } @else {
            p { "Link your account to " (view.service) " to sign in with it. Your password keeps working." }
            (identity_form(viewer, "/settings/identity/link", "Link account", ButtonVariant::Primary, notice, view.has_password))
        }
    }
}

/// A form with the CSRF value and, when `password` is set, the current password field.
fn identity_form(
    viewer: &Viewer<'_>,
    action: &str,
    label: &str,
    variant: ButtonVariant,
    notice: &FormNotice<'_>,
    password: bool,
) -> Markup {
    let current = with_error(
        Field::new(
            "current_password",
            "Current password",
            "password",
            "current-password",
        ),
        notice.errors,
    );
    html! {
        form method="post" action=(action) {
            (hidden_input("csrf", viewer.csrf))
            @if password {
                (text_field(&current))
            }
            div class="form-actions" {
                (submit_button(variant, label))
            }
        }
    }
}

/// The page that follows a link form. The sign-in cookie is already set; the person follows the
/// one link on the page to the service.
#[must_use]
pub fn continue_page(viewer: &Viewer<'_>, name: &str, href: &str) -> Markup {
    page_for(
        Some(viewer),
        "Continue",
        html! {
            (page_title("Continue"))
            p { "Your sign-in with " (name) " is ready." }
            p { a class="btn btn-primary" href=(href) { "Continue to " (name) } }
        },
    )
}

/// The page for a sign-in that could not be finished: a title, one sentence and a way back to the
/// log in page. It has no form.
#[must_use]
pub fn sign_in_problem_page(title: &str, sentence: &str) -> Markup {
    page_bare(
        title,
        html! {
            div class="glass-backdrop" {
                section class="glass" aria-labelledby="problem-heading" {
                    h1 id="problem-heading" class="glass-heading" { (title) }
                    p class="glass-lede" { (sentence) }
                    p { a href="/login" { "Back to log in" } }
                }
            }
        },
    )
}

/// The separator and the button that starts a sign-in with the external service. The button is a
/// plain link, and `next` is kept in its query.
pub(crate) fn external_sign_in_button(next: Option<&str>, name: &str) -> Markup {
    let href = match next {
        Some(next) => format!("/login/oidc?next={}", encode_segment(next)),
        None => "/login/oidc".to_owned(),
    };
    html! {
        p class="glass-separator" aria-hidden="true" { "or" }
        a class="btn btn-default glass-submit" href=(href) { "Log in with " (name) }
    }
}

/// The note in place of the password form for an account without a password. It names the
/// external service when one is configured.
pub(crate) fn no_password_note(service: Option<&str>) -> Markup {
    html! {
        p {
            "Your account has no password."
            @if let Some(name) = service {
                " You sign in with " (name) "."
            }
        }
    }
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
