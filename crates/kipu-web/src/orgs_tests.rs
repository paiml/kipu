// SPDX-License-Identifier: Apache-2.0
//! Tests for the profile block, the organization list, invitations and the creation form, and
//! the helpers the other organization pages share for their tests.

use super::*;
use crate::layout::{assert_document_rules, Viewer};

/// Hostile text that every field must show escaped, never as markup.
pub(crate) const HOSTILE: &str = "<script>alert(1)</script>";
/// The escaped form of [`HOSTILE`].
pub(crate) const HOSTILE_ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";

/// Signed-in viewer used by every test page.
pub(crate) fn viewer() -> Viewer<'static> {
    Viewer {
        handle: "ada",
        instance_admin: false,
        csrf: "csrf-abc",
    }
}

/// Asserts that every `input`, `select` and `textarea` with an id has a label pointing at it.
pub(crate) fn assert_fields_labelled(html: &str) {
    for tag in html.split('<').filter(|part| {
        part.starts_with("input") || part.starts_with("select") || part.starts_with("textarea")
    }) {
        let tag = tag.split('>').next().unwrap_or_default();
        if let Some(id) = attribute(tag, "id") {
            assert!(
                html.contains(&format!("<label for=\"{id}\"")),
                "field {id} has no label"
            );
        }
    }
}

/// Asserts that every form on the page carries the CSRF value `csrf-abc`.
pub(crate) fn assert_forms_have_csrf(html: &str) {
    for form in html.split("<form").skip(1) {
        let form = form.split("</form>").next().unwrap_or_default();
        assert!(
            form.contains("name=\"csrf\" value=\"csrf-abc\""),
            "form without csrf: {form}"
        );
    }
}

/// Value of a quoted attribute inside one tag, if present.
fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let start = tag.find(&format!(" {name}=\""))? + name.len() + 3;
    tag[start..].split('"').next()
}

fn profile(name: Option<&'static str>, website: Option<&'static str>) -> OrgProfileView<'static> {
    OrgProfileView {
        handle: "acme",
        display_name: name,
        description: None,
        website,
        role: None,
    }
}

#[test]
fn absent_profile_fields_are_absent_not_placeholders() {
    let html = profile_block(&profile(None, None)).into_string();
    assert!(!html.contains("org-name"));
    assert!(!html.contains("org-website"));
    assert!(!html.contains("org-description"));
    assert!(!html.contains("Your role"));
    assert!(!html.contains("null") && !html.contains("None"));
}

#[test]
fn blank_profile_fields_count_as_absent() {
    let html = profile_block(&profile(Some("   "), Some(""))).into_string();
    assert!(!html.contains("org-name") && !html.contains("org-website"));
}

#[test]
fn hostile_profile_text_is_escaped() {
    let view = OrgProfileView {
        description: Some(HOSTILE),
        ..profile(Some(HOSTILE), None)
    };
    let html = profile_block(&view).into_string();
    assert!(!html.contains(HOSTILE));
    assert_eq!(html.matches(HOSTILE_ESCAPED).count(), 2);
}

#[test]
fn an_https_website_is_a_link_with_the_safe_rel_values() {
    let html = profile_block(&profile(None, Some("https://acme.example/x"))).into_string();
    assert!(
        html.contains("<a href=\"https://acme.example/x\" rel=\"nofollow noopener noreferrer\">")
    );
}

#[test]
fn an_http_website_is_linked_too() {
    let html = profile_block(&profile(None, Some("http://acme.example"))).into_string();
    assert!(html.contains("href=\"http://acme.example\""));
}

#[test]
fn other_schemes_are_shown_as_text_and_never_linked() {
    for url in [
        "javascript:alert(1)",
        "data:text/html,x",
        "ftp://acme.example",
        "//acme.example",
    ] {
        let html = profile_block(&profile(None, Some(url))).into_string();
        assert!(!html.contains("<a "), "{url} was linked");
        assert!(html.contains(&html_escape_text(url)), "{url} not shown");
    }
}

/// The text form of `url` after escaping, for the characters the tests use.
fn html_escape_text(url: &str) -> String {
    url.replace('&', "&amp;").replace('"', "&quot;")
}

#[test]
fn a_hostile_website_cannot_break_out_of_the_attribute() {
    let url = "https://x.example/\" onmouseover=\"alert(1)";
    let html = profile_block(&profile(None, Some(url))).into_string();
    assert!(!html.contains("onmouseover=\"alert"));
    assert!(html.contains("&quot; onmouseover"));
}

#[test]
fn the_role_line_is_shown_only_for_members() {
    let member = OrgProfileView {
        role: Some("maintainer"),
        ..profile(None, None)
    };
    assert!(profile_block(&member)
        .into_string()
        .contains("Your role: maintainer"));
}

#[test]
fn role_options_keep_the_order_and_drop_unknown_keywords() {
    let options = role_options(&["member", "owner", "nonsense"]);
    assert_eq!(options, vec![("owner", "Owner"), ("member", "Member")]);
}

/// The page of someone in no organization, who may not create one.
fn empty_view() -> OrgsView<'static> {
    OrgsView {
        csrf: "csrf-abc",
        orgs: &[],
        invitations: &[],
        can_create: false,
        notice: None,
        error: None,
    }
}

#[test]
fn the_list_links_each_organization_and_shows_its_role() {
    let cards = [OrgCard {
        handle: "acme",
        display_name: Some("Acme"),
        role: "owner",
    }];
    let view = OrgsView {
        orgs: &cards,
        ..empty_view()
    };
    let html = orgs_page(&viewer(), &view).into_string();
    assert!(html.contains("href=\"/models/acme\""));
    assert!(html.contains(">Acme</a>"));
    assert!(html.contains("owner"));
    assert_document_rules(&html);
}

#[test]
fn hostile_organization_names_are_escaped_in_the_list() {
    let cards = [OrgCard {
        handle: "acme",
        display_name: Some(HOSTILE),
        role: "member",
    }];
    let view = OrgsView {
        orgs: &cards,
        ..empty_view()
    };
    let html = orgs_page(&viewer(), &view).into_string();
    assert!(!html.contains(HOSTILE) && html.contains(HOSTILE_ESCAPED));
}

#[test]
fn the_create_link_is_absent_for_those_who_cannot_create() {
    let view = empty_view();
    let html = orgs_page(&viewer(), &view).into_string();
    assert!(!html.contains("/orgs/new"));
    assert!(html.contains("No organizations yet"));
}

#[test]
fn the_create_link_is_shown_when_allowed() {
    let view = OrgsView {
        can_create: true,
        ..empty_view()
    };
    assert!(orgs_page(&viewer(), &view)
        .into_string()
        .contains("href=\"/orgs/new\""));
}

#[test]
fn each_invitation_has_accept_and_decline_forms_with_csrf() {
    let invites = [InvitationRow {
        org: "acme",
        handle: "ada",
        role: "member",
        invited_by: "grace",
        created_at: "2026-12-16T10:00:00Z",
        can_withdraw: false,
    }];
    let view = OrgsView {
        invitations: &invites,
        ..empty_view()
    };
    let html = orgs_page(&viewer(), &view).into_string();
    assert!(html.contains("action=\"/invitations/acme/accept\""));
    assert!(html.contains("action=\"/invitations/acme/decline\""));
    assert_forms_have_csrf(&html);
}

#[test]
fn hostile_invitation_fields_are_escaped() {
    let invites = [InvitationRow {
        org: "acme",
        handle: HOSTILE,
        role: "member",
        invited_by: HOSTILE,
        created_at: HOSTILE,
        can_withdraw: false,
    }];
    let view = OrgsView {
        invitations: &invites,
        ..empty_view()
    };
    let html = orgs_page(&viewer(), &view).into_string();
    assert!(!html.contains(HOSTILE));
}

fn new_form(handle_error: Option<&'static str>) -> NewOrgForm<'static> {
    NewOrgForm {
        csrf: "csrf-abc",
        handle: HOSTILE,
        display_name: "",
        handle_error,
        form_error: None,
    }
}

#[test]
fn the_creation_form_posts_with_csrf_and_labelled_fields() {
    let html = new_org_page(&viewer(), &new_form(None)).into_string();
    assert!(html.contains("method=\"post\" action=\"/orgs\""));
    assert_forms_have_csrf(&html);
    assert_fields_labelled(&html);
    assert!(html.contains(HOSTILE_ESCAPED) && !html.contains(HOSTILE));
}

#[test]
fn a_refused_handle_marks_its_field_and_shows_the_message() {
    let html = new_org_page(&viewer(), &new_form(Some("Name already in use."))).into_string();
    assert!(html.contains("aria-invalid=\"true\""));
    assert!(html.contains("Name already in use."));
    assert_fields_labelled(&html);
}

#[test]
fn a_form_level_error_is_a_critical_banner() {
    let form = NewOrgForm {
        form_error: Some("Only administrators can create organizations."),
        ..new_form(None)
    };
    let html = new_org_page(&viewer(), &form).into_string();
    assert!(html.contains("role=\"alert\""));
}
