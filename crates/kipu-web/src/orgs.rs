// SPDX-License-Identifier: Apache-2.0
//! Organizations: the profile block shown above an organization's models, the list of the
//! caller's organizations with their open invitations, and the form that creates one. Values
//! arrive as plain view structs; a field the viewer may not read is `None` and is left out.

use maud::{html, Markup};

use crate::components::{
    banner, blank_slate, hidden_input, page_title, submit_button, text_field, BannerKind,
    ButtonVariant, Field,
};
use crate::dates::human_date;
use crate::icons;
use crate::layout::{page_for, Viewer};
use crate::models::encode_segment;

/// Keywords and labels of the visibility levels of a profile field.
pub const FIELD_VISIBILITY_CHOICES: [(&str, &str); 3] = [
    ("public", "Public"),
    ("signed_in", "Signed-in accounts"),
    ("members", "Members only"),
];

/// Organization role keywords and labels, highest first.
pub const ROLE_CHOICES: [(&str, &str); 3] = [
    ("owner", "Owner"),
    ("maintainer", "Maintainer"),
    ("member", "Member"),
];

/// The organization a page is about, with what its tabs need.
#[derive(Debug, Clone, Copy)]
pub struct OrgHeader<'a> {
    /// Handle, the first part of its models' addresses.
    pub handle: &'a str,
    /// Name shown on the profile, when the viewer may read it.
    pub display_name: Option<&'a str>,
    /// Whether the viewer is an owner, which adds the Settings tab.
    pub is_owner: bool,
}

/// Path of an organization page: `/orgs/{handle}` followed by `rest`, with the handle encoded.
#[must_use]
pub(crate) fn org_url(handle: &str, rest: &str) -> String {
    format!("/orgs/{}{rest}", encode_segment(handle))
}

/// The profile fields of one organization that the viewer may read. `None` means absent.
#[derive(Debug, Clone, Copy)]
pub struct OrgProfileView<'a> {
    /// Handle of the organization.
    pub handle: &'a str,
    /// Name shown on the profile.
    pub display_name: Option<&'a str>,
    /// What the organization is about.
    pub description: Option<&'a str>,
    /// Address of its website. Linked only when it is an `http://` or `https://` address.
    pub website: Option<&'a str>,
    /// The viewer's role, when they are a member.
    pub role: Option<&'a str>,
}

/// Profile block shown above the models of an organization. Each field appears only when it has
/// text; a website is a link only for `http://` and `https://` addresses.
#[must_use]
pub fn profile_block(profile: &OrgProfileView<'_>) -> Markup {
    let name = non_blank(profile.display_name);
    let description = non_blank(profile.description);
    let website = non_blank(profile.website);
    let role = non_blank(profile.role);
    html! {
        section class="org-profile" aria-label="Organization profile" {
            @if let Some(name) = name {
                p class="org-name" { strong { (name) } }
            }
            @if let Some(description) = description {
                p class="org-description" { (description) }
            }
            @if let Some(url) = website {
                p class="org-website" {
                    @if is_web_link(url) {
                        a href=(url) rel="nofollow noopener noreferrer" { (url) }
                    } @else {
                        (url)
                    }
                }
            }
            @if let Some(role) = role {
                p class="muted" { "Your role: " (role) }
            }
        }
    }
}

/// Trimmed text, or `None` when absent or blank.
pub(crate) fn non_blank(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

/// Whether a website may be a link: only `http://` and `https://` addresses are.
#[must_use]
pub(crate) fn is_web_link(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

/// Options of a role select: the entries of [`ROLE_CHOICES`] whose keyword is in `keywords`, in
/// the same order.
#[must_use]
pub(crate) fn role_options(keywords: &[&str]) -> Vec<(&'static str, &'static str)> {
    ROLE_CHOICES
        .into_iter()
        .filter(|(value, _)| keywords.contains(value))
        .collect()
}

/// One organization in the caller's list.
#[derive(Debug, Clone, Copy)]
pub struct OrgCard<'a> {
    /// Handle, which also addresses its models.
    pub handle: &'a str,
    /// Name shown on the profile, when the viewer may read it.
    pub display_name: Option<&'a str>,
    /// The caller's role in it.
    pub role: &'a str,
}

/// An invitation that has not been answered. On the members page `handle` is the invited account;
/// on the caller's own list it is the caller.
#[derive(Debug, Clone, Copy)]
pub struct InvitationRow<'a> {
    /// Handle of the organization.
    pub org: &'a str,
    /// Invited account.
    pub handle: &'a str,
    /// Role it gets on accepting.
    pub role: &'a str,
    /// Handle of the account that sent it.
    pub invited_by: &'a str,
    /// RFC 3339 UTC timestamp.
    pub created_at: &'a str,
    /// Whether the viewer may withdraw it. Read only on the members page.
    pub can_withdraw: bool,
}

/// Everything the `/orgs` page shows.
#[derive(Debug, Clone, Copy)]
pub struct OrgsView<'a> {
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// The caller's organizations, ordered by handle.
    pub orgs: &'a [OrgCard<'a>],
    /// The caller's open invitations.
    pub invitations: &'a [InvitationRow<'a>],
    /// Whether the caller may create an organization.
    pub can_create: bool,
    /// A confirmation line, such as "Invitation declined."
    pub notice: Option<&'a str>,
    /// An error for the page as a whole.
    pub error: Option<&'a str>,
}

/// The caller's organizations, their open invitations and, when allowed, the way to create one.
#[must_use]
pub fn orgs_page(viewer: &Viewer<'_>, view: &OrgsView<'_>) -> Markup {
    page_for(
        Some(viewer),
        "Organizations",
        html! {
            (page_title("Organizations"))
            @if let Some(message) = view.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = view.error {
                (banner(BannerKind::Critical, message))
            }
            @if !view.invitations.is_empty() {
                (invitations_section(view))
            }
            @if view.orgs.is_empty() {
                (blank_slate(
                    &icons::globe(),
                    "No organizations yet",
                    "You are not a member of any organization.",
                    &create_link(view.can_create),
                ))
            } @else {
                (org_list(view))
                (create_link(view.can_create))
            }
        },
    )
}

fn org_list(view: &OrgsView<'_>) -> Markup {
    html! {
        ul class="org-list" {
            @for org in view.orgs {
                li {
                    a href=(format!("/models/{}", encode_segment(org.handle))) {
                        (non_blank(org.display_name).unwrap_or(org.handle))
                    }
                    " "
                    code { (org.handle) }
                    " "
                    span class="muted" { (org.role) }
                }
            }
        }
    }
}

fn invitations_section(view: &OrgsView<'_>) -> Markup {
    html! {
        section class="box" {
            header class="box-header" { h2 class="box-title" { "Invitations" } }
            div class="box-body" {
                ul class="menu-list" {
                    @for invite in view.invitations {
                        li { (invitation_row(view, invite)) }
                    }
                }
            }
        }
    }
}

/// One invitation with its Accept and Decline forms. Both act on the caller's own invitation.
fn invitation_row(view: &OrgsView<'_>, invite: &InvitationRow<'_>) -> Markup {
    let org = encode_segment(invite.org);
    html! {
        p {
            "Join " strong { (invite.org) } " as " (invite.role)
            " (invited by " code { (invite.handle) } " on " time datetime=(invite.created_at) { (human_date(invite.created_at)) } ")"
        }
        div class="form-actions" {
            form method="post" action=(format!("/invitations/{org}/accept")) {
                (hidden_input("csrf", view.csrf))
                (submit_button(ButtonVariant::Primary, "Accept"))
            }
            form method="post" action=(format!("/invitations/{org}/decline")) {
                (hidden_input("csrf", view.csrf))
                (submit_button(ButtonVariant::Default, "Decline"))
            }
        }
    }
}

/// Link to the creation form, present only when the viewer may create organizations.
fn create_link(can_create: bool) -> Markup {
    html! {
        @if can_create {
            a class="btn btn-primary" href="/orgs/new" { "New organization" }
        }
    }
}

/// Values and messages of the new organization form.
#[derive(Debug, Clone, Copy)]
pub struct NewOrgForm<'a> {
    /// CSRF value for the hidden field.
    pub csrf: &'a str,
    /// Handle to put back in the field.
    pub handle: &'a str,
    /// Display name to put back in the field.
    pub display_name: &'a str,
    /// Message for the handle field, when the handle was refused.
    pub handle_error: Option<&'a str>,
    /// Form-level message, shown as a banner.
    pub form_error: Option<&'a str>,
}

/// Form that creates an organization. The caller is its owner once it exists.
#[must_use]
pub fn new_org_page(viewer: &Viewer<'_>, form: &NewOrgForm<'_>) -> Markup {
    page_for(
        Some(viewer),
        "New organization",
        html! {
            (page_title("New organization"))
            @if let Some(message) = form.form_error {
                (banner(BannerKind::Critical, message))
            }
            form method="post" action="/orgs" {
                (hidden_input("csrf", form.csrf))
                (text_field(&Field {
                    value: Some(form.handle),
                    error: form.handle_error,
                    hint: Some("Addresses its models, such as /models/handle/model."),
                    ..Field::new("handle", "Handle", "text", "off")
                }))
                (text_field(&Field {
                    value: Some(form.display_name),
                    hint: Some("Shown on the profile. Leave it empty to use the handle."),
                    ..Field::new("display_name", "Display name", "text", "off")
                }))
                div class="form-actions" {
                    (submit_button(ButtonVariant::Primary, "Create organization"))
                }
            }
        },
    )
}

#[cfg(test)]
#[path = "orgs_tests.rs"]
pub(crate) mod tests;
