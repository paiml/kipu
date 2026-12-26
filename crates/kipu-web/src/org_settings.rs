// SPDX-License-Identifier: Apache-2.0
//! Organization pages besides the profile: the tabs every organization page shares, the settings
//! page with the profile, policy and danger zone, and the members page with its invitations. The
//! caller decides every right; a control is rendered only when its view flag allows it.

use maud::{html, Markup};

use crate::components::{
    banner, box_panel, checkbox_field, hidden_input, page_title, select_field, submit_button, tabs,
    text_field, BannerKind, ButtonVariant, CheckboxField, Field, SelectField, Tab,
};
use crate::dates::human_date;
use crate::layout::{page_for, Viewer};
use crate::models::encode_segment;
use crate::orgs::{org_url, role_options, InvitationRow, OrgHeader, FIELD_VISIBILITY_CHOICES};

/// Role the invitation form starts with: the weakest, so a stronger one is always a choice.
const DEFAULT_INVITE_ROLE: &str = "member";

/// The tab of an organization page that is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgSection {
    /// The models of the organization.
    Models,
    /// The member list and invitations.
    Members,
    /// Teams and their members.
    Teams,
    /// Signing keys of the organization. Only owners see this tab.
    Keys,
    /// Profile, policy and deletion. Only owners see this tab.
    Settings,
}

/// The tab row shared by every organization page. The signing keys and settings tabs are offered
/// only when `is_owner`.
#[must_use]
pub fn org_tabs(handle: &str, active: OrgSection, is_owner: bool) -> Markup {
    let base = encode_segment(handle);
    let paths = [
        (OrgSection::Models, "Models", format!("/models/{base}")),
        (
            OrgSection::Members,
            "Members",
            format!("/orgs/{base}/members"),
        ),
        (OrgSection::Teams, "Teams", format!("/orgs/{base}/teams")),
        (
            OrgSection::Keys,
            "Signing keys",
            format!("/orgs/{base}/keys"),
        ),
        (
            OrgSection::Settings,
            "Settings",
            format!("/orgs/{base}/settings"),
        ),
    ];
    let visible: Vec<&(OrgSection, &str, String)> = paths
        .iter()
        .filter(|entry| is_owner || !matches!(entry.0, OrgSection::Keys | OrgSection::Settings))
        .collect();
    let index = visible
        .iter()
        .position(|entry| entry.0 == active)
        .unwrap_or(0);
    let items: Vec<Tab<'_>> = visible
        .iter()
        .map(|entry| Tab {
            label: entry.1,
            href: entry.2.as_str(),
            count: None,
        })
        .collect();
    tabs("Organization", &items, index)
}

/// Values and messages of the settings page. Visibility fields hold their keyword.
#[derive(Debug, Clone, Copy)]
pub struct OrgSettingsForm<'a> {
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// Name shown on the profile.
    pub display_name: &'a str,
    /// Who may read the display name.
    pub display_name_visibility: &'a str,
    /// What the organization is about.
    pub description: &'a str,
    /// Who may read the description.
    pub description_visibility: &'a str,
    /// Website address, or empty.
    pub website: &'a str,
    /// Who may read the website.
    pub website_visibility: &'a str,
    /// Who may read the member list.
    pub members_visibility: &'a str,
    /// Whether plain members may create repositories.
    pub allow_member_repo_create: bool,
    /// Whether the default branch and new tags take only signed revisions.
    pub require_signatures: bool,
    /// A confirmation line, such as "Profile saved."
    pub notice: Option<&'a str>,
    /// An error for the form as a whole.
    pub error: Option<&'a str>,
    /// An error for the typed-handle field of the delete form.
    pub confirm_error: Option<&'a str>,
}

/// Settings page of an organization, for its owners: profile and policy, then the danger zone.
#[must_use]
pub fn org_settings_page(
    viewer: &Viewer<'_>,
    org: &OrgHeader<'_>,
    form: &OrgSettingsForm<'_>,
) -> Markup {
    page_for(
        Some(viewer),
        &format!("Settings · {}", org.handle),
        html! {
            (page_title(org.handle))
            (org_tabs(org.handle, OrgSection::Settings, org.is_owner))
            @if let Some(message) = form.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = form.error {
                (banner(BannerKind::Critical, message))
            }
            (box_panel("Profile and policy", &profile_form(org, form)))
            (danger_zone(org, form))
        },
    )
}

/// A select of the three visibility levels for one profile field.
fn visibility_select(name: &str, label: &str, selected: &str) -> Markup {
    select_field(&SelectField {
        id: name,
        label,
        name,
        options: &FIELD_VISIBILITY_CHOICES,
        selected: Some(selected),
        hint: None,
        error: None,
    })
}

fn profile_form(org: &OrgHeader<'_>, form: &OrgSettingsForm<'_>) -> Markup {
    html! {
        form method="post" action=(org_url(org.handle, "/settings")) {
            (hidden_input("csrf", form.csrf))
            (text_field(&Field {
                value: Some(form.display_name),
                hint: Some("Shown on the profile, 1 to 100 characters."),
                ..Field::new("display_name", "Display name", "text", "off")
            }))
            (visibility_select("display_name_visibility", "Who can see the display name", form.display_name_visibility))
            (text_field(&Field {
                value: Some(form.description),
                hint: Some("Up to 500 characters."),
                ..Field::new("description", "Description", "text", "off")
            }))
            (visibility_select("description_visibility", "Who can see the description", form.description_visibility))
            (text_field(&Field {
                value: Some(form.website),
                hint: Some("A full web address, or leave it empty."),
                ..Field::new("website", "Website", "url", "url")
            }))
            (visibility_select("website_visibility", "Who can see the website", form.website_visibility))
            (visibility_select("members_visibility", "Who can see the member list", form.members_visibility))
            (checkbox_field(&CheckboxField {
                id: "allow_member_repo_create",
                label: "Members may create repositories",
                name: "allow_member_repo_create",
                checked: form.allow_member_repo_create,
                hint: Some("Otherwise only maintainers and owners can create them."),
            }))
            (checkbox_field(&CheckboxField {
                id: "require_signatures",
                label: "Require signatures on the default branch",
                name: "require_signatures",
                checked: form.require_signatures,
                hint: Some("The default branch and new tags take only revisions with a verified signature. Nobody is exempt, owners included."),
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Save settings"))
            }
        }
    }
}

fn danger_zone(org: &OrgHeader<'_>, form: &OrgSettingsForm<'_>) -> Markup {
    let body = html! {
        p {
            "Deleting removes the organization, its teams and its members. It is refused while any \
             of its models exist, deleted ones included."
        }
        form method="post" action=(org_url(org.handle, "/settings/delete")) {
            (hidden_input("csrf", form.csrf))
            (text_field(&Field {
                error: form.confirm_error,
                hint: Some("Type the handle of the organization to confirm."),
                ..Field::new("confirm", &format!("Type {}", org.handle), "text", "off")
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Danger, "Delete this organization"))
            }
        }
    };
    box_panel("Danger zone", &body)
}

/// Members page: the member list when the viewer may see it, the invitation form when they may
/// send invitations, and the open invitations.
#[must_use]
pub fn members_page(
    viewer: Option<&Viewer<'_>>,
    org: &OrgHeader<'_>,
    view: &MembersView<'_>,
) -> Markup {
    page_for(
        viewer,
        &format!("Members · {}", org.handle),
        html! {
            (page_title(org.handle))
            (org_tabs(org.handle, OrgSection::Members, org.is_owner))
            @if let Some(message) = view.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = view.error {
                (banner(BannerKind::Critical, message))
            }
            @if let Some(members) = view.members {
                (box_panel("Members", &members_table(org, view, members)))
            }
            @if !view.invite_roles.is_empty() {
                (box_panel("Invite someone", &invite_form(org, view)))
            }
            @if !view.invitations.is_empty() {
                (box_panel("Open invitations", &invitations_table(org, view)))
            }
        },
    )
}

/// One member of an organization, with the controls the viewer may use on them.
#[derive(Debug, Clone, Copy)]
pub struct MemberRow<'a> {
    /// Account handle.
    pub handle: &'a str,
    /// Name shown on the account's profile.
    pub display_name: &'a str,
    /// Organization role keyword.
    pub role: &'a str,
    /// Roles the viewer may give this member; empty when there is no role control.
    pub role_choices: &'a [&'a str],
    /// Whether the viewer may remove this member.
    pub can_remove: bool,
}

/// Everything the members page shows besides the organization header.
#[derive(Debug, Clone, Copy)]
pub struct MembersView<'a> {
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// The members, or `None` when the viewer may not see the list; the section is then absent.
    pub members: Option<&'a [MemberRow<'a>]>,
    /// Open invitations, shown only when the viewer may see them.
    pub invitations: &'a [InvitationRow<'a>],
    /// Roles the viewer may invite with; empty when there is no invitation form.
    pub invite_roles: &'a [&'a str],
    /// Handle and role typed in a refused invitation, shown again in the form.
    pub invite_typed: Option<(&'a str, &'a str)>,
    /// A confirmation line, such as "Invitation sent."
    pub notice: Option<&'a str>,
    /// An error for the page as a whole.
    pub error: Option<&'a str>,
}

fn members_table(org: &OrgHeader<'_>, view: &MembersView<'_>, members: &[MemberRow<'_>]) -> Markup {
    html! {
        div class="table-wrap" { table class="user-table" {
            thead { tr {
                th scope="col" { "Member" }
                th scope="col" { "Role" }
                th scope="col" { span class="visually-hidden" { "Actions" } }
            } }
            tbody {
                @for row in members {
                    tr {
                        td { (row.display_name) " " code { (row.handle) } }
                        td { (role_cell(org, view, row)) }
                        td { @if row.can_remove { (remove_form(org, view, row)) } }
                    }
                }
            }
        } }
    }
}

/// The role as text, or with a change form when the viewer may give roles.
fn role_cell(org: &OrgHeader<'_>, view: &MembersView<'_>, row: &MemberRow<'_>) -> Markup {
    if row.role_choices.is_empty() {
        return html! { (row.role) };
    }
    let label = format!("Role of {}", row.handle);
    let options = role_options(row.role_choices);
    html! {
        form method="post" action=(member_url(org, row.handle, "/role")) class="role-form" {
            (hidden_input("csrf", view.csrf))
            (select_field(&SelectField {
                id: &format!("role-{}", row.handle),
                label: &label,
                name: "role",
                options: &options,
                selected: Some(row.role),
                hint: None,
                error: None,
            }))
            (submit_button(ButtonVariant::Default, "Change role"))
        }
    }
}

fn remove_form(org: &OrgHeader<'_>, view: &MembersView<'_>, row: &MemberRow<'_>) -> Markup {
    html! {
        form method="post" action=(member_url(org, row.handle, "/remove")) {
            (hidden_input("csrf", view.csrf))
            (submit_button(ButtonVariant::Danger, &format!("Remove {}", row.handle)))
        }
    }
}

/// URL of one member's action, such as its role change.
fn member_url(org: &OrgHeader<'_>, handle: &str, action: &str) -> String {
    org_url(
        org.handle,
        &format!("/members/{}{action}", encode_segment(handle)),
    )
}

fn invite_form(org: &OrgHeader<'_>, view: &MembersView<'_>) -> Markup {
    let options = role_options(view.invite_roles);
    let handle = view.invite_typed.map(|(handle, _)| handle);
    let role = view.invite_typed.map(|(_, role)| role);
    html! {
        form method="post" action=(org_url(org.handle, "/invitations")) {
            (hidden_input("csrf", view.csrf))
            (text_field(&Field {
                id: "invite-handle",
                value: handle,
                hint: Some("The account to invite. It joins only after it accepts."),
                ..Field::new("handle", "Account handle", "text", "off")
            }))
            (select_field(&SelectField {
                id: "invite-role",
                label: "Role on joining",
                name: "role",
                options: &options,
                selected: Some(role.unwrap_or(DEFAULT_INVITE_ROLE)),
                hint: None,
                error: None,
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Send invitation"))
            }
        }
    }
}

fn invitations_table(org: &OrgHeader<'_>, view: &MembersView<'_>) -> Markup {
    html! {
        div class="table-wrap" { table class="user-table" {
            thead { tr {
                th scope="col" { "Invited" }
                th scope="col" { "Role" }
                th scope="col" { "Sent" }
                th scope="col" { span class="visually-hidden" { "Actions" } }
            } }
            tbody {
                @for invite in view.invitations {
                    tr {
                        td { code { (invite.handle) } }
                        td { (invite.role) }
                        td { time datetime=(invite.created_at) { (human_date(invite.created_at)) } }
                        td {
                            @if invite.can_withdraw {
                                form method="post"
                                    action=(org_url(org.handle, &format!("/invitations/{}/withdraw", encode_segment(invite.handle)))) {
                                    (hidden_input("csrf", view.csrf))
                                    (submit_button(ButtonVariant::Danger, &format!("Withdraw {}", invite.handle)))
                                }
                            }
                        }
                    }
                }
            }
        } }
    }
}

#[cfg(test)]
#[path = "org_settings_tests.rs"]
mod tests;
