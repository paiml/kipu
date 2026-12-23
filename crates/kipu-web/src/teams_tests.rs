// SPDX-License-Identifier: Apache-2.0
//! Tests for the team list and the team page.

use kipu_core::wire_orgs::{MemberInfo, TeamInfo};

use super::*;
use crate::layout::assert_document_rules;
use crate::models::models_tests::{
    assert_csrf_in_every_form, assert_every_field_labelled, content_forms, viewer, ESCAPED, PAYLOAD,
};

const CSRF: &str = "csrf-abc";

fn team(name: &str, members: u64) -> TeamInfo {
    TeamInfo {
        name: name.to_owned(),
        members,
    }
}

fn teams() -> Vec<TeamInfo> {
    vec![team("core", 3), team("docs", 0)]
}

fn member(handle: &str, display_name: &str) -> MemberInfo {
    MemberInfo {
        handle: handle.to_owned(),
        display_name: display_name.to_owned(),
        role: None,
    }
}

fn members() -> Vec<MemberInfo> {
    vec![member("grace", "Grace Hopper"), member("linus", "Linus")]
}

fn list_view(teams: &[TeamInfo], can_manage: bool) -> TeamsView<'_> {
    TeamsView {
        org: "acme",
        is_owner: false,
        csrf: CSRF,
        teams,
        can_manage,
        name: "",
        notice: None,
        error: None,
        name_error: None,
    }
}

fn render_list(teams: &[TeamInfo], can_manage: bool) -> String {
    teams_page(Some(&viewer()), &list_view(teams, can_manage)).into_string()
}

fn team_view(members: &[MemberInfo], can_manage: bool) -> TeamView<'_> {
    TeamView {
        org: "acme",
        is_owner: false,
        team: "core",
        csrf: CSRF,
        members,
        can_manage,
        handle: "",
        notice: None,
        error: None,
        handle_error: None,
    }
}

fn render_team(members: &[MemberInfo], can_manage: bool) -> String {
    team_page(Some(&viewer()), &team_view(members, can_manage)).into_string()
}

#[test]
fn the_list_links_each_team_with_its_size_under_the_teams_tab() {
    let out = render_list(&teams(), true);
    assert_document_rules(&out);
    assert!(out.contains("<title>Teams · acme - Kipu</title>"));
    assert!(out.contains("href=\"/orgs/acme/teams/core\""));
    assert!(out.contains("href=\"/orgs/acme/teams/docs\""));
    assert!(out.contains("<td>3</td>"));
    assert!(out.contains("href=\"/orgs/acme/teams\" aria-current=\"page\""));
}

#[test]
fn the_list_posts_the_create_form_to_the_teams_route() {
    let out = render_list(&teams(), true);
    assert!(out.contains("<form method=\"post\" action=\"/orgs/acme/teams\">"));
    assert!(out.contains("id=\"name\" name=\"name\" type=\"text\""));
    assert!(out.contains("Create team"));
}

#[test]
fn without_rights_the_list_has_no_create_form() {
    let out = render_list(&teams(), false);
    assert!(out.contains("core"));
    assert_eq!(content_forms(&out), 0);
    assert!(!out.contains("name=\"name\""));
    assert!(!out.contains("Create team"));
    assert!(!out.contains("New team"));
}

#[test]
fn an_empty_list_says_so_without_a_table() {
    let out = render_list(&[], true);
    assert!(out.contains("This organization has no teams yet."));
    assert!(!out.contains("<table"));
}

#[test]
fn a_refused_team_name_is_refilled_and_marked_invalid() {
    let view = TeamsView {
        name: "Bad Name",
        name_error: Some("Use letters, digits or hyphens."),
        ..list_view(&[], true)
    };
    let out = teams_page(Some(&viewer()), &view).into_string();
    assert!(out.contains("value=\"Bad Name\""));
    assert!(out.contains("aria-invalid=\"true\""));
    assert!(out.contains("Use letters, digits or hyphens."));
}

#[test]
fn the_list_shows_the_tabs_with_settings_only_for_owners() {
    let owner = TeamsView {
        is_owner: true,
        ..list_view(&[], false)
    };
    assert!(teams_page(Some(&viewer()), &owner)
        .into_string()
        .contains("href=\"/orgs/acme/settings\""));
    let plain = render_list(&[], false);
    assert!(!plain.contains("href=\"/orgs/acme/settings\""));
}

#[test]
fn the_team_page_lists_members_with_their_names() {
    let out = render_team(&members(), true);
    assert_document_rules(&out);
    assert!(out.contains("<title>core · acme teams - Kipu</title>"));
    assert!(out.contains("<code>grace</code>"));
    assert!(out.contains("Grace Hopper"));
    assert!(out.contains("Remove linus"));
    assert!(out.contains("aria-label=\"Organization\""));
}

#[test]
fn the_team_page_posts_add_remove_and_delete_to_the_team_routes() {
    let out = render_team(&members(), true);
    assert!(out.contains("action=\"/orgs/acme/teams/core/members\""));
    assert!(out.contains("action=\"/orgs/acme/teams/core/members/grace/remove\""));
    assert!(out.contains("action=\"/orgs/acme/teams/core/delete\""));
    assert!(out.contains("Delete team"));
}

#[test]
fn an_empty_team_says_so() {
    let out = render_team(&[], true);
    assert!(out.contains("This team has no members yet."));
    assert!(!out.contains("<table"));
}

#[test]
fn without_rights_the_team_page_lists_members_and_renders_no_control() {
    let out = render_team(&members(), false);
    assert!(out.contains("grace"));
    assert!(out.contains("Grace Hopper"));
    assert_eq!(content_forms(&out), 0);
    assert!(!out.contains("name=\"handle\""));
    assert!(!out.contains("Remove "));
    assert!(!out.contains("Delete team"));
}

#[test]
fn the_team_page_refills_a_refused_handle_and_shows_the_error() {
    let view = TeamView {
        handle: "ghost",
        handle_error: Some("Not a member of the organization."),
        ..team_view(&[], true)
    };
    let out = team_page(Some(&viewer()), &view).into_string();
    assert!(out.contains("value=\"ghost\""));
    assert!(out.contains("aria-invalid=\"true\""));
    assert!(out.contains("Not a member of the organization."));
}

#[test]
fn hostile_names_reach_both_pages_escaped() {
    let hostile_teams = vec![team(PAYLOAD, 1)];
    let out = render_list(&hostile_teams, true);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));

    let hostile_members = vec![member(PAYLOAD, PAYLOAD)];
    let out = render_team(&hostile_members, true);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn notices_and_errors_are_banners_on_both_pages() {
    let list = TeamsView {
        notice: Some("Team created."),
        error: Some(PAYLOAD),
        ..list_view(&[], true)
    };
    let out = teams_page(Some(&viewer()), &list).into_string();
    assert!(out.contains("Team created."));
    assert!(out.contains(ESCAPED));

    let page = TeamView {
        notice: Some("Member added."),
        ..team_view(&[], true)
    };
    let out = team_page(Some(&viewer()), &page).into_string();
    assert!(out.contains("Member added."));
}

#[test]
fn every_form_on_both_pages_carries_the_csrf_token() {
    assert_csrf_in_every_form(&render_list(&teams(), true), CSRF);
    assert_csrf_in_every_form(&render_team(&members(), true), CSRF);
}

#[test]
fn every_field_on_both_pages_has_a_label() {
    assert_every_field_labelled(&render_list(&teams(), true));
    assert_every_field_labelled(&render_team(&members(), true));
}
