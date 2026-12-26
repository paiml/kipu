// SPDX-License-Identifier: Apache-2.0
//! Signing keys page, for an account or for an organization. A key is registered by its public
//! half; the private half never reaches the server. The caller decides every right: the add
//! form and the revoke buttons are shown only when `can_change` is set.

use maud::{html, Markup};

use crate::components::{
    banner, blank_slate, box_panel, command_snippet, hidden_input, page_title, submit_button,
    text_field, BannerKind, ButtonVariant, Field,
};
use crate::dates::human_date;
use crate::icons;
use crate::layout::{page_for, Viewer};
use crate::models::encode_segment;
use crate::org_settings::{org_tabs, OrgSection};
use crate::orgs::{org_url, OrgHeader};

/// Path of the account keys page.
const ACCOUNT_KEYS: &str = "/settings/keys";

/// Whose keys the page lists and where its forms post.
#[derive(Debug, Clone, Copy)]
pub enum KeyScope<'a> {
    /// The signed-in account's own keys.
    Account,
    /// The keys of an organization, shown under its tabs.
    Organization(&'a OrgHeader<'a>),
}

impl KeyScope<'_> {
    /// Address of the page, where the add form posts. Revoke buttons post to `{base}/{id}/revoke`.
    fn base(self) -> String {
        match self {
            Self::Account => ACCOUNT_KEYS.to_owned(),
            Self::Organization(org) => org_url(org.handle, "/keys"),
        }
    }
}

/// One registered key as the page lists it.
#[derive(Debug, Clone, Copy)]
pub struct KeyRow<'a> {
    /// Identifier used by the revoke address.
    pub id: &'a str,
    /// Name given when the key was added.
    pub name: &'a str,
    /// Fingerprint of the public key.
    pub fingerprint: &'a str,
    /// RFC 3339 time the key was added; empty when unknown.
    pub created: &'a str,
    /// RFC 3339 time the key was revoked; `None` while it is active.
    pub revoked: Option<&'a str>,
}

/// Values and messages of the add form. A pasted private key is never put back into
/// `public_key` by the caller.
#[derive(Debug, Clone, Copy)]
pub struct KeyForm<'a> {
    /// Name typed for the key.
    pub name: &'a str,
    /// Public key text typed or pasted.
    pub public_key: &'a str,
    /// Message for the name field, when it was refused.
    pub name_error: Option<&'a str>,
    /// Message for the key field, when it was refused.
    pub key_error: Option<&'a str>,
}

/// What the keys page shows: the keys, the add form and the messages.
#[derive(Debug, Clone, Copy)]
pub struct KeysView<'a> {
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// Keys to list, newest first as the server gives them.
    pub keys: &'a [KeyRow<'a>],
    /// Whether the viewer may add and revoke keys here.
    pub can_change: bool,
    /// Add form values.
    pub form: KeyForm<'a>,
    /// Confirmation line, such as "Key added."
    pub notice: Option<&'a str>,
    /// Message for the form as a whole.
    pub form_error: Option<&'a str>,
}

/// Signing keys page. For an organization it sits under the organization tabs.
#[must_use]
pub fn keys_page(viewer: &Viewer<'_>, scope: KeyScope<'_>, view: &KeysView<'_>) -> Markup {
    let title = match scope {
        KeyScope::Account => "Signing keys".to_owned(),
        KeyScope::Organization(org) => format!("Signing keys · {}", org.handle),
    };
    page_for(
        Some(viewer),
        &title,
        html! {
            (heading(scope))
            (notices(view))
            (box_panel("Registered keys", &key_list(scope, view)))
            @if view.can_change {
                (box_panel("Add a key", &add_form(scope, view)))
            }
            (box_panel("Make a key", &how_to_make()))
        },
    )
}

/// The page title, with the organization tabs above it for an organization.
fn heading(scope: KeyScope<'_>) -> Markup {
    match scope {
        KeyScope::Account => page_title("Signing keys"),
        KeyScope::Organization(org) => html! {
            (page_title(org.handle))
            (org_tabs(org.handle, OrgSection::Keys, org.is_owner))
        },
    }
}

/// Confirmation and form-level banners.
fn notices(view: &KeysView<'_>) -> Markup {
    html! {
        @if let Some(message) = view.notice {
            (banner(BannerKind::Success, message))
        }
        @if let Some(message) = view.form_error {
            (banner(BannerKind::Critical, message))
        }
    }
}

/// The registered keys: name, fingerprint, dates and state, with a revoke button on active keys
/// when the viewer may change them.
fn key_list(scope: KeyScope<'_>, view: &KeysView<'_>) -> Markup {
    if view.keys.is_empty() {
        return blank_slate(
            &icons::info(),
            "No keys yet",
            "Keys you register can sign revisions that you push.",
            &html! {},
        );
    }
    let base = scope.base();
    html! {
        ul class="model-list" {
            @for key in view.keys {
                (key_row(&base, key, view.csrf, view.can_change))
            }
        }
    }
}

/// One key: its name, fingerprint and state, and its revoke button when it may be revoked.
fn key_row(base: &str, key: &KeyRow<'_>, csrf: &str, can_change: bool) -> Markup {
    html! {
        li class="model-row" {
            span class="model-name" { (key.name) }
            p class="model-summary mono" { (key.fingerprint) }
            p class="model-summary" {
                "Added " (human_date(key.created))
                @if let Some(revoked) = key.revoked {
                    " · Revoked " (human_date(revoked))
                } @else {
                    " · Active"
                }
            }
            @if can_change && key.revoked.is_none() {
                form method="post" action=(format!("{base}/{}/revoke", encode_segment(key.id))) {
                    (hidden_input("csrf", csrf))
                    (submit_button(ButtonVariant::Danger, "Revoke"))
                }
            }
        }
    }
}

/// The add form: a name and a public key. Posts to the page's own address.
fn add_form(scope: KeyScope<'_>, view: &KeysView<'_>) -> Markup {
    html! {
        form method="post" action=(scope.base()) {
            (hidden_input("csrf", view.csrf))
            (text_field(&Field {
                value: Some(view.form.name),
                hint: Some("1 to 100 characters, such as laptop or release signing."),
                error: view.form.name_error,
                ..Field::new("name", "Name", "text", "off")
            }))
            (public_key_field(&view.form))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Add key"))
            }
        }
    }
}

/// The public key textarea, labelled and described like the text fields.
fn public_key_field(form: &KeyForm<'_>) -> Markup {
    html! {
        div class="field" {
            label for="public_key" { "Public key" }
            textarea class="input key-input" id="public_key" name="public_key" rows="6"
                spellcheck="false" autocomplete="off"
                aria-invalid=[form.key_error.map(|_| "true")]
                aria-describedby=[form.key_error.map(|_| "public_key_error")] {
                (form.public_key)
            }
            p class="field-hint" { "The line that kipu key generate prints as the public key, or the text of a public key PEM file. The private key is never needed here." }
            @if let Some(message) = form.key_error {
                p class="field-error" id="public_key_error" { (message) }
            }
        }
    }
}

/// How to make a key with the command line tool, and how to register it.
fn how_to_make() -> Markup {
    html! {
        p { "Make a key with the command line tool, then register its public half. The private key stays on your machine." }
        (command_snippet("kipu key generate signing.pem"))
        (command_snippet("kipu key add signing.pem --name laptop"))
    }
}

#[cfg(test)]
#[path = "keys_tests.rs"]
pub(crate) mod keys_tests;
