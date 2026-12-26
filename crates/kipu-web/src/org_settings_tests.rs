// SPDX-License-Identifier: Apache-2.0
//! Tests for the organization tabs, the settings page and the members page.

use super::*;
use crate::layout::assert_document_rules;
use crate::orgs::tests::{
    assert_fields_labelled, assert_forms_have_csrf, viewer, HOSTILE, HOSTILE_ESCAPED,
};

fn owner_header() -> OrgHeader<'static> {
    OrgHeader {
        handle: "acme",
        display_name: Some("Acme"),
        is_owner: true,
    }
}

fn member_header() -> OrgHeader<'static> {
    OrgHeader {
        is_owner: false,
        ..owner_header()
    }
}

fn settings_form(display_name: &'static str) -> OrgSettingsForm<'static> {
    OrgSettingsForm {
        csrf: "csrf-abc",
        display_name,
        display_name_visibility: "public",
        description: "",
        description_visibility: "public",
        website: "",
        website_visibility: "signed_in",
        members_visibility: "members",
        allow_member_repo_create: false,
        require_signatures: false,
        notice: None,
        error: None,
        confirm_error: None,
    }
}

#[test]
fn owners_see_the_settings_tab_and_others_do_not() {
    let owner = org_tabs("acme", OrgSection::Models, true).into_string();
    assert!(owner.contains("href=\"/orgs/acme/settings\""));
    let plain = org_tabs("acme", OrgSection::Teams, false).into_string();
    assert!(!plain.contains("/settings"));
    assert!(plain.contains("href=\"/orgs/acme/teams\" aria-current=\"page\""));
}

#[test]
fn the_signing_keys_tab_is_for_owners_and_sits_before_settings() {
    let owner = org_tabs("acme", OrgSection::Keys, true).into_string();
    assert!(
        owner.contains("href=\"/orgs/acme/keys\" aria-current=\"page\""),
        "{owner}"
    );
    let keys_at = owner.find("Signing keys").expect("keys tab");
    assert!(keys_at < owner.find("Settings").expect("settings tab"));
    let plain = org_tabs("acme", OrgSection::Teams, false).into_string();
    assert!(!plain.contains("/keys"), "{plain}");
}

#[test]
fn the_require_signatures_checkbox_reflects_the_stored_policy() {
    let mut form = settings_form("Acme");
    form.require_signatures = true;
    let html = org_settings_page(&viewer(), &owner_header(), &form).into_string();
    assert!(html.contains("name=\"require_signatures\""), "{html}");
    assert!(
        html.contains("Require signatures on the default branch"),
        "{html}"
    );
    assert!(html.contains("checked"), "{html}");
    assert!(
        html.contains("Nobody is exempt, owners included."),
        "{html}"
    );
}

#[test]
fn the_tab_row_encodes_the_handle_in_every_link() {
    let html = org_tabs("a b/c", OrgSection::Members, true).into_string();
    assert!(html.contains("href=\"/models/a%20b%2Fc\""));
    assert!(!html.contains("a b/c"));
}

#[test]
fn the_settings_forms_carry_csrf_and_labelled_fields() {
    let html = org_settings_page(&viewer(), &owner_header(), &settings_form("Acme")).into_string();
    assert_forms_have_csrf(&html);
    assert_fields_labelled(&html);
    assert!(html.contains("action=\"/orgs/acme/settings\""));
    assert!(html.contains("action=\"/orgs/acme/settings/delete\""));
    assert_document_rules(&html);
}

#[test]
fn hostile_display_names_are_escaped_on_the_settings_page() {
    let html = org_settings_page(&viewer(), &owner_header(), &settings_form(HOSTILE)).into_string();
    assert!(!html.contains(HOSTILE));
    assert!(html.contains(HOSTILE_ESCAPED));
}

#[test]
fn the_danger_zone_asks_for_the_typed_handle() {
    let html = org_settings_page(&viewer(), &owner_header(), &settings_form("Acme")).into_string();
    assert!(html.contains("Type acme"));
    assert!(html.contains("btn-danger"));
}

#[test]
fn a_confirm_error_marks_the_confirm_field() {
    let form = OrgSettingsForm {
        confirm_error: Some("That is not the handle."),
        ..settings_form("Acme")
    };
    let html = org_settings_page(&viewer(), &owner_header(), &form).into_string();
    assert!(html.contains("aria-invalid=\"true\""));
    assert!(html.contains("That is not the handle."));
}

fn row<'a>(
    handle: &'a str,
    role: &'a str,
    choices: &'a [&'a str],
    can_remove: bool,
) -> MemberRow<'a> {
    MemberRow {
        handle,
        display_name: "Ada Lovelace",
        role,
        role_choices: choices,
        can_remove,
    }
}

fn members_view<'a>(members: Option<&'a [MemberRow<'a>]>) -> MembersView<'a> {
    MembersView {
        csrf: "csrf-abc",
        members,
        invitations: &[],
        invite_roles: &[],
        invite_typed: None,
        notice: None,
        error: None,
    }
}

fn render(view: &MembersView<'_>) -> String {
    members_page(Some(&viewer()), &owner_header(), view).into_string()
}

#[test]
fn a_hidden_member_list_leaves_its_section_out() {
    let html = render(&members_view(None));
    assert!(!html.contains("<table"));
    assert!(!html.contains("<h2 class=\"box-title\">Members</h2>"));
}

#[test]
fn role_and_remove_controls_appear_only_where_the_viewer_may_use_them() {
    let members = [
        row("ada", "member", &["maintainer", "member"], true),
        row("grace", "owner", &[], false),
    ];
    let view = MembersView {
        members: Some(&members),
        ..members_view(None)
    };
    let html = render(&view);
    assert!(html.contains("action=\"/orgs/acme/members/ada/role\""));
    assert!(html.contains("action=\"/orgs/acme/members/ada/remove\""));
    assert!(!html.contains("action=\"/orgs/acme/members/grace/role\""));
    assert!(!html.contains("action=\"/orgs/acme/members/grace/remove\""));
    assert!(!html.contains("<option value=\"owner\""));
    assert_forms_have_csrf(&html);
    assert_fields_labelled(&html);
}

#[test]
fn a_plain_member_sees_the_list_without_any_form() {
    let members = [
        row("ada", "owner", &[], false),
        row("grace", "member", &[], false),
    ];
    let view = MembersView {
        members: Some(&members),
        ..members_view(None)
    };
    let html = members_page(None, &member_header(), &view).into_string();
    assert!(html.contains("Ada Lovelace"));
    assert!(!html.contains("<form"));
    assert!(!html.contains("Remove "));
}

#[test]
fn the_invite_form_is_absent_without_invite_roles() {
    let html = render(&members_view(None));
    assert!(!html.contains("Send invitation"));
    assert!(!html.contains("action=\"/orgs/acme/invitations\""));
}

#[test]
fn the_invite_form_offers_only_the_roles_it_is_given() {
    let view = MembersView {
        invite_roles: &["member"],
        ..members_view(None)
    };
    let html = render(&view);
    assert!(html.contains("action=\"/orgs/acme/invitations\""));
    assert!(html.contains("<option value=\"member\" selected>Member</option>"));
    assert!(!html.contains("<option value=\"owner\""));
    assert_forms_have_csrf(&html);
    assert_fields_labelled(&html);
}

#[test]
fn withdraw_buttons_appear_only_with_the_right() {
    let invite = InvitationRow {
        org: "acme",
        handle: "grace",
        role: "member",
        invited_by: "ada",
        created_at: "2026-12-16T10:00:00Z",
        can_withdraw: true,
    };
    let owner_invite = InvitationRow {
        handle: "edsger",
        role: "owner",
        can_withdraw: false,
        ..invite
    };
    let invites = [invite, owner_invite];
    let view = MembersView {
        invitations: &invites,
        ..members_view(None)
    };
    let html = render(&view);
    assert!(html.contains("action=\"/orgs/acme/invitations/grace/withdraw\""));
    assert_forms_have_csrf(&html);

    assert!(html.contains("edsger"));
    assert!(!html.contains("/invitations/edsger/withdraw"));
}

#[test]
fn a_refused_invitation_keeps_what_was_typed() {
    let view = MembersView {
        invite_roles: &["member", "maintainer"],
        invite_typed: Some(("nobody", "maintainer")),
        ..members_view(None)
    };
    let html = render(&view);
    assert!(html.contains("value=\"nobody\""));
    assert!(html.contains("<option value=\"maintainer\" selected>"));
}

#[test]
fn hostile_member_names_and_handles_are_escaped() {
    let members = [MemberRow {
        handle: "ada",
        display_name: HOSTILE,
        role: "member",
        role_choices: &["member"],
        can_remove: true,
    }];
    let view = MembersView {
        members: Some(&members),
        ..members_view(None)
    };
    let html = render(&view);
    assert!(!html.contains(HOSTILE));
    assert!(html.contains(HOSTILE_ESCAPED));
}

#[test]
fn an_invitation_starts_with_the_weakest_role() {
    let view = MembersView {
        invite_roles: &["owner", "maintainer", "member"],
        ..members_view(None)
    };
    let html = render(&view);
    assert!(html.contains("<option value=\"member\" selected>"));
    assert!(!html.contains("<option value=\"owner\" selected>"));
}
