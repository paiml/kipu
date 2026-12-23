// SPDX-License-Identifier: Apache-2.0
//! Team pages of an organization. The list shows every team with its size and, for those who may
//! manage teams, a form that creates one. A team page lists its members, with a form that adds
//! one and a remove button beside each, and a form that deletes the team. Every control is
//! rendered only when the view says the viewer may use it.

use kipu_core::wire_orgs::{MemberInfo, TeamInfo};
use maud::{html, Markup};

use crate::components::{
    banner, box_panel, breadcrumb, hidden_input, page_title, submit_button, text_field, BannerKind,
    ButtonVariant, Field,
};
use crate::layout::{page_for, Viewer};
use crate::models::encode_segment;
use crate::org_settings::{org_tabs, OrgSection};

/// The teams of an organization and the form that creates one.
#[derive(Debug, Clone, Copy)]
pub struct TeamsView<'a> {
    /// Organization handle.
    pub org: &'a str,
    /// Whether the viewer owns the organization, which decides whether its Settings tab shows.
    pub is_owner: bool,
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// The teams, ordered by name.
    pub teams: &'a [TeamInfo],
    /// Whether the viewer may create teams. Without it there is no form.
    pub can_manage: bool,
    /// Team name to put back in the create form.
    pub name: &'a str,
    /// A confirmation line, such as "Team created."
    pub notice: Option<&'a str>,
    /// An error for the page as a whole.
    pub error: Option<&'a str>,
    /// An error for the name field of the create form.
    pub name_error: Option<&'a str>,
}

/// One team with its members and the forms that change them.
#[derive(Debug, Clone, Copy)]
pub struct TeamView<'a> {
    /// Organization handle.
    pub org: &'a str,
    /// Whether the viewer owns the organization, which decides whether its Settings tab shows.
    pub is_owner: bool,
    /// Team name.
    pub team: &'a str,
    /// CSRF value for every form on the page.
    pub csrf: &'a str,
    /// Members of the team. Their role is not shown.
    pub members: &'a [MemberInfo],
    /// Whether the viewer may change the team's members and delete it.
    pub can_manage: bool,
    /// Account handle to put back in the add form.
    pub handle: &'a str,
    /// A confirmation line, such as "Member added."
    pub notice: Option<&'a str>,
    /// An error for the page as a whole.
    pub error: Option<&'a str>,
    /// An error for the handle field of the add form.
    pub handle_error: Option<&'a str>,
}

/// Path of an organization, with the handle encoded as one segment.
fn org_path(org: &str) -> String {
    format!("/orgs/{}", encode_segment(org))
}

/// Path of one team of an organization.
fn team_path(org: &str, team: &str) -> String {
    format!("{}/teams/{}", org_path(org), encode_segment(team))
}

/// The teams list: each team with its size, the create form when allowed.
#[must_use]
pub fn teams_page(viewer: Option<&Viewer<'_>>, view: &TeamsView<'_>) -> Markup {
    let org = org_path(view.org);
    page_for(
        viewer,
        &format!("Teams · {}", view.org),
        html! {
            (breadcrumb(&[(view.org, Some(org.as_str())), ("Teams", None)]))
            (page_title(&format!("{} teams", view.org)))
            (org_tabs(view.org, OrgSection::Teams, view.is_owner))
            @if let Some(message) = view.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = view.error {
                (banner(BannerKind::Critical, message))
            }
            (box_panel("Teams", &teams_table(view)))
            @if view.can_manage {
                (box_panel("New team", &create_form(view)))
            }
        },
    )
}

/// The table of teams, or a line saying there are none yet.
fn teams_table(view: &TeamsView<'_>) -> Markup {
    html! {
        @if view.teams.is_empty() {
            p class="muted" { "This organization has no teams yet." }
        } @else {
            div class="table-wrap" { table class="user-table" {
                thead { tr {
                    th scope="col" { "Team" }
                    th scope="col" { "Members" }
                } }
                tbody {
                    @for team in view.teams {
                        tr {
                            td {
                                a href=(team_path(view.org, &team.name)) { (team.name) }
                            }
                            td { (team.members) }
                        }
                    }
                }
            } }
        }
    }
}

/// The form that creates a team, posting to the organization's teams route.
fn create_form(view: &TeamsView<'_>) -> Markup {
    html! {
        form method="post" action=(format!("{}/teams", org_path(view.org))) {
            (hidden_input("csrf", view.csrf))
            (text_field(&Field {
                value: Some(view.name),
                error: view.name_error,
                hint: Some(
                    "1 to 39 letters, digits or hyphens. Start with a letter or a digit.",
                ),
                ..Field::new("name", "Team name", "text", "off")
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Create team"))
            }
        }
    }
}

/// One team: its members, the add form, and the delete form, each when the viewer may use it.
#[must_use]
pub fn team_page(viewer: Option<&Viewer<'_>>, view: &TeamView<'_>) -> Markup {
    let org = org_path(view.org);
    let teams = format!("{org}/teams");
    page_for(
        viewer,
        &format!("{} · {} teams", view.team, view.org),
        html! {
            (breadcrumb(&[
                (view.org, Some(org.as_str())),
                ("Teams", Some(teams.as_str())),
                (view.team, None),
            ]))
            (page_title(view.team))
            (org_tabs(view.org, OrgSection::Teams, view.is_owner))
            @if let Some(message) = view.notice {
                (banner(BannerKind::Success, message))
            }
            @if let Some(message) = view.error {
                (banner(BannerKind::Critical, message))
            }
            (box_panel("Members", &members_table(view)))
            @if view.can_manage {
                (box_panel("Add a member", &add_member_form(view)))
                (box_panel("Delete team", &delete_form(view)))
            }
        },
    )
}

/// The members table, or a line saying there are none.
fn members_table(view: &TeamView<'_>) -> Markup {
    html! {
        @if view.members.is_empty() {
            p class="muted" { "This team has no members yet." }
        } @else {
            div class="table-wrap" { table class="user-table" {
                thead { tr {
                    th scope="col" { "Account" }
                    th scope="col" { "Name" }
                    @if view.can_manage {
                        th scope="col" { span class="visually-hidden" { "Action" } }
                    }
                } }
                tbody {
                    @for member in view.members {
                        (member_row(view, member))
                    }
                }
            } }
        }
    }
}

/// One member row; with rights it ends in the remove form.
fn member_row(view: &TeamView<'_>, member: &MemberInfo) -> Markup {
    html! {
        tr {
            td { code { (member.handle) } }
            td { (member.display_name) }
            @if view.can_manage {
                td {
                    form method="post" action=(format!(
                        "{}/members/{}/remove",
                        team_path(view.org, view.team),
                        encode_segment(&member.handle)
                    )) {
                        (hidden_input("csrf", view.csrf))
                        (submit_button(
                            ButtonVariant::Danger,
                            &format!("Remove {}", member.handle),
                        ))
                    }
                }
            }
        }
    }
}

/// The form that adds an account, already a member of the organization, to the team.
fn add_member_form(view: &TeamView<'_>) -> Markup {
    html! {
        form method="post" action=(format!("{}/members", team_path(view.org, view.team))) {
            (hidden_input("csrf", view.csrf))
            (text_field(&Field {
                value: Some(view.handle),
                error: view.handle_error,
                hint: Some("An account that is already a member of the organization."),
                ..Field::new("handle", "Account handle", "text", "off")
            }))
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Add member"))
            }
        }
    }
}

/// The button that deletes the team. The team's members keep their organization roles.
fn delete_form(view: &TeamView<'_>) -> Markup {
    html! {
        p { "Deleting the team removes it and its member list. The accounts stay in the organization." }
        form method="post" action=(format!("{}/delete", team_path(view.org, view.team))) {
            (hidden_input("csrf", view.csrf))
            (submit_button(ButtonVariant::Danger, "Delete team"))
        }
    }
}

#[cfg(test)]
#[path = "teams_tests.rs"]
mod tests;
