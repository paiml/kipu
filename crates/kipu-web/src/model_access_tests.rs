// SPDX-License-Identifier: Apache-2.0
//! Tests for the access page of a model.

use super::*;
use crate::models::models_tests::{
    assert_csrf_in_every_form, assert_every_field_labelled, assert_model_rules, content_forms,
    header, viewer, ESCAPED, PAYLOAD,
};

const CSRF: &str = "csrf-abc";

fn grant(kind: &str, name: &str, role: &str) -> AccessInfo {
    AccessInfo {
        kind: kind.to_owned(),
        name: name.to_owned(),
        role: role.to_owned(),
    }
}

fn grants() -> Vec<AccessInfo> {
    vec![
        grant("account", "grace", "write"),
        grant("team", "core", "read"),
    ]
}

fn form(access: &[AccessInfo], can_manage: bool) -> AccessForm<'_> {
    AccessForm {
        csrf: CSRF,
        access,
        can_manage,
        kind: "account",
        name: "",
        role: "read",
        notice: None,
        error: None,
        name_error: None,
    }
}

fn admin_header() -> ModelHeader<'static> {
    ModelHeader {
        can_admin: true,
        ..header()
    }
}

fn render(access: &[AccessInfo], can_manage: bool) -> String {
    model_access_page(&viewer(), &admin_header(), &form(access, can_manage)).into_string()
}

#[test]
fn the_page_lists_each_role_and_sits_under_the_settings_tab() {
    let out = render(&grants(), true);
    assert_model_rules(&out);
    assert!(out.contains("<title>Access · ada/weights - Kipu</title>"));
    assert!(out.contains("grace"));
    assert!(out.contains("core"));
    assert!(out.contains("href=\"/models/ada/weights/settings/access\" aria-current=\"page\""));
    assert!(out.contains("href=\"/models/ada/weights/settings\""));
    assert!(out.contains("aria-label=\"Settings sections\""));
}

#[test]
fn each_row_posts_its_role_change_and_its_removal_to_its_own_route() {
    let out = render(&grants(), true);
    assert!(out.contains("action=\"/models/ada/weights/settings/access/account/grace/role\""));
    assert!(out.contains("action=\"/models/ada/weights/settings/access/account/grace/remove\""));
    assert!(out.contains("action=\"/models/ada/weights/settings/access/team/core/role\""));
    assert!(out.contains("<option value=\"write\" selected>Write</option>"));
    assert!(out.contains("<option value=\"read\" selected>Read</option>"));
}

#[test]
fn the_add_form_offers_kind_name_and_role() {
    let out = render(&grants(), true);
    assert!(out.contains("<form method=\"post\" action=\"/models/ada/weights/settings/access\">"));
    assert!(out.contains("<select class=\"input\" id=\"access-kind\" name=\"kind\""));
    assert!(out.contains("<option value=\"account\" selected>Account</option>"));
    assert!(out.contains("<option value=\"team\">Team</option>"));
    assert!(out.contains("id=\"name\" name=\"name\""));
    assert!(out.contains("<select class=\"input\" id=\"access-role\" name=\"role\""));
    assert!(out.contains("Give role"));
}

#[test]
fn without_rights_the_list_shows_but_no_control_is_rendered() {
    let out = render(&grants(), false);
    assert!(out.contains("grace"));
    assert!(out.contains("write"));
    assert_eq!(content_forms(&out), 0);
    assert!(!out.contains("name=\"role\""));
    assert!(!out.contains("name=\"kind\""));
    assert!(!out.contains("Give a role"));
    assert!(!out.contains("Save role"));
    assert!(!out.contains("Remove"));
}

#[test]
fn an_empty_grant_list_says_so_and_still_offers_the_add_form() {
    let out = render(&[], true);
    assert!(out.contains("No account or team has a role on this model yet."));
    assert!(!out.contains("<table"));
    assert!(out.contains("action=\"/models/ada/weights/settings/access\""));
}

#[test]
fn a_notice_and_an_error_are_shown_as_banners() {
    let mut page = form(&[], true);
    page.notice = Some("Access saved.");
    page.error = Some("That account does not exist.");
    let out = model_access_page(&viewer(), &admin_header(), &page).into_string();
    assert!(out.contains("Access saved."));
    assert!(out.contains("role=\"alert\""));
    assert!(out.contains("That account does not exist."));
}

#[test]
fn a_refused_name_is_refilled_and_marked_invalid() {
    let mut page = form(&[], true);
    page.name = "ghost";
    page.name_error = Some("No account has that handle.");
    let out = model_access_page(&viewer(), &admin_header(), &page).into_string();
    assert!(out.contains("value=\"ghost\""));
    assert!(out.contains("aria-invalid=\"true\""));
    assert!(out.contains("No account has that handle."));
}

#[test]
fn hostile_names_and_messages_reach_the_page_escaped() {
    let hostile = vec![
        grant("account", PAYLOAD, "admin"),
        grant("team", PAYLOAD, "read"),
    ];
    let mut page = form(&hostile, true);
    page.name = PAYLOAD;
    page.name_error = Some(PAYLOAD);
    page.error = Some(PAYLOAD);
    page.notice = Some(PAYLOAD);
    let out = model_access_page(&viewer(), &admin_header(), &page).into_string();
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn every_form_carries_the_csrf_token_and_posts() {
    let out = render(&grants(), true);
    assert_csrf_in_every_form(&out, CSRF);
    assert_eq!(content_forms(&out), 5);
}

#[test]
fn every_field_has_a_label_and_ids_stay_unique_across_rows() {
    let out = render(&grants(), true);
    assert_every_field_labelled(&out);
    assert!(out.contains("for=\"role-0\""));
    assert!(out.contains("for=\"role-1\""));
}
