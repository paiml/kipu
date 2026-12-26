// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::admin_storage::storage_page;
use crate::layout::assert_document_rules;

pub(crate) const PAYLOAD: &str = "<script>alert(1)</script>";
pub(crate) const ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";

pub(crate) fn admin() -> Viewer<'static> {
    Viewer {
        handle: "ada",
        instance_admin: true,
        csrf: "csrf-abc",
    }
}

fn no_notice() -> FormNotice<'static> {
    FormNotice {
        success: None,
        errors: &[],
    }
}

fn stats() -> StatsView {
    StatsView {
        models: 12,
        deleted_models: 2,
        revisions: 40,
        files: 100,
        storage_bytes: 3 * 1024 * 1024,
        users: 5,
        admins: 2,
    }
}

fn user(handle: &str, admin: bool, is_self: bool) -> UserRow<'_> {
    UserRow {
        handle,
        display_name: "Grace Hopper",
        email: "grace@example.org",
        admin,
        created: "2026-12-01",
        is_self,
        standing: Standing::Active,
    }
}

fn access() -> AccessView {
    AccessView {
        anonymous: true,
        default_visibility: Visibility::Internal,
        saved: false,
    }
}

#[test]
fn the_access_form_shows_the_stored_settings_and_says_when_they_were_saved() {
    let retention = RetentionView::default();
    let shown =
        |view: AccessView| overview_page(&admin(), &stats(), view, &retention, None).into_string();
    let open = shown(access());
    assert!(open.contains("action=\"/admin/settings\"") && open.contains(" checked"));
    assert!(open.contains("<option value=\"internal\" selected>"));
    assert!(!open.contains("Access settings saved."));
    let closed = shown(AccessView {
        anonymous: false,
        saved: true,
        ..access()
    });
    assert!(!closed.contains(" checked"));
    assert!(closed.contains("Access settings saved."));
}

fn overview(retention: &RetentionView<'_>) -> String {
    overview_page(&admin(), &stats(), access(), retention, None).into_string()
}

#[test]
fn the_overview_shows_every_total() {
    let out = overview(&RetentionView::default());
    assert_document_rules(&out);
    assert!(out.contains("<title>Overview - Administration - Kipu</title>"));
    for (label, value) in [
        ("Models", ">12<"),
        ("Storage used", ">3.0 MB<"),
        ("Commits", ">40<"),
        ("Users", ">5<"),
        ("Deleted models", ">2<"),
    ] {
        assert!(out.contains(label), "{label}");
        assert!(out.contains(value), "{value}");
    }
    assert!(out.contains("100 stored files"));
    assert!(out.contains("2 administrators"));
}

#[test]
fn the_retention_panel_shows_the_configured_values_and_notice_links() {
    let retention = RetentionView {
        session_days: 30,
        audit_days: 365,
        privacy_url: Some("https://example.org/privacy"),
        terms_url: None,
        abuse_contact: Some("abuse@example.org"),
    };
    let out = overview(&retention);
    assert!(out.contains("Retention and notices"));
    assert!(out.contains("30 days"));
    assert!(out.contains("365 days"));
    assert!(out.contains("href=\"https://example.org/privacy\""));
    assert!(out.contains("href=\"mailto:abuse@example.org\""));
    assert!(out.contains("Not set"));
}

fn overview_with_sign_in(external: Option<&ExternalSignInView<'_>>) -> String {
    overview_page(
        &admin(),
        &stats(),
        access(),
        &RetentionView::default(),
        external,
    )
    .into_string()
}

#[test]
fn the_overview_says_when_external_sign_in_is_off() {
    let out = overview_with_sign_in(None);
    assert!(out.contains("External sign-in is off."));
    assert!(!out.contains("External sign-in is on"));
}

#[test]
fn the_overview_names_the_service_its_issuer_and_what_happens_to_new_people() {
    let sign_in = ExternalSignInView {
        name: "Acme SSO",
        issuer: "https://id.example.org",
        creates_accounts: true,
    };
    let out = overview_with_sign_in(Some(&sign_in));
    assert!(out.contains("External sign-in is on."));
    assert!(out.contains("Acme SSO"));
    assert!(out.contains("id.example.org"));
    assert!(out.contains("get one the first time they sign in"));
    assert!(
        !out.contains("https://"),
        "the issuer is shown without its scheme"
    );
}

#[test]
fn the_overview_says_that_new_people_are_refused_when_accounts_are_not_created() {
    let sign_in = ExternalSignInView {
        name: "Acme SSO",
        issuer: "https://id.example.org",
        creates_accounts: false,
    };
    let out = overview_with_sign_in(Some(&sign_in));
    assert!(out.contains("People without an account are refused"));
    assert!(!out.contains("get one the first time"));
}

#[test]
fn the_overview_escapes_a_hostile_service_name_and_issuer() {
    let sign_in = ExternalSignInView {
        name: "<script>alert(1)</script>",
        issuer: "https://\"x\"<b>",
        creates_accounts: false,
    };
    let out = overview_with_sign_in(Some(&sign_in));
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!out.contains("<b>"));
}

#[test]
fn audit_events_kept_for_good_and_a_single_day_are_worded_plainly() {
    let forever = overview(&RetentionView::default());
    assert!(forever.contains("Kept for good"));
    assert!(forever.contains("7 days"));
    let one_day = RetentionView {
        session_days: 1,
        audit_days: 1,
        ..RetentionView::default()
    };
    let out = overview(&one_day);
    assert!(out.contains("1 day"));
    assert!(!out.contains("1 days"));
}

#[test]
fn every_page_has_the_four_tabs_with_the_current_one_marked() {
    let pages = [
        (
            overview_page(
                &admin(),
                &stats(),
                access(),
                &RetentionView::default(),
                None,
            ),
            "/admin",
        ),
        (
            users_page(&admin(), &[], &NewUserValues::default(), &no_notice()),
            "/admin/users",
        ),
        (storage_page(&admin(), &[]), "/admin/storage"),
        (audit_page(&admin(), &[]), "/admin/audit"),
    ];
    for (page, current) in pages {
        let out = page.into_string();
        for href in ["/admin", "/admin/users", "/admin/storage", "/admin/audit"] {
            assert!(out.contains(&format!("href=\"{href}\"")), "{href}");
        }
        assert_eq!(out.matches("aria-current=\"page\"").count(), 1);
        assert!(out.contains(&format!("<a href=\"{current}\" aria-current=\"page\">")));
    }
}

#[test]
fn the_users_page_has_an_add_form_with_csrf_and_a_password_that_is_never_filled() {
    let values = NewUserValues {
        handle: "grace",
        display_name: "Grace",
        email: "g@example.org",
        admin: true,
    };
    let out = users_page(&admin(), &[], &values, &no_notice()).into_string();
    assert_document_rules(&out);
    assert!(out.contains("<form method=\"post\" action=\"/admin/users\">"));
    assert!(out.contains("name=\"csrf\" value=\"csrf-abc\""));
    assert!(out.contains("value=\"grace\"") && out.contains("value=\"g@example.org\""));
    assert!(out.contains("type=\"password\""));
    assert!(!out.contains("name=\"password\" value"));
    assert!(out.contains("name=\"admin\" type=\"checkbox\" value=\"on\" checked"));
    assert!(out.contains("autocomplete=\"new-password\""));
}

#[test]
fn field_errors_mark_the_inputs_and_other_errors_become_banners() {
    let errors = [("handle", "Taken."), ("form", "Could not save.")];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    let out = users_page(&admin(), &[], &NewUserValues::default(), &notice).into_string();
    assert!(out.contains("Taken."));
    assert!(out.contains("Could not save."));
    assert!(out.contains("Correct the fields marked below."));
    let success = FormNotice {
        success: Some("User grace was added."),
        errors: &[],
    };
    let out = users_page(&admin(), &[], &NewUserValues::default(), &success).into_string();
    assert!(out.contains("User grace was added."));
}

#[test]
fn a_member_can_be_promoted_and_an_administrator_demoted_but_not_oneself() {
    let rows = [
        user("grace", false, false),
        user("linus", true, false),
        user("ada", true, true),
    ];
    let out = users_page(&admin(), &rows, &NewUserValues::default(), &no_notice()).into_string();
    assert!(out.contains("action=\"/admin/users/grace/admin\""));
    assert!(out.contains("name=\"admin\" value=\"1\""));
    assert!(out.contains("Make admin</button>"));
    assert!(out.contains("action=\"/admin/users/linus/admin\""));
    assert!(out.contains("name=\"admin\" value=\"0\""));
    assert!(out.contains("Remove admin</button>"));
    assert!(
        !out.contains("/admin/users/ada/admin"),
        "no button on your own row"
    );
    assert!(out.contains(">You<"));
    assert_eq!(out.matches("badge-admin").count(), 2);
    assert!(out.contains(">Member<"));
    // The add form, the role and suspend buttons of two people, and the log out form of the account menu.
    assert_eq!(out.matches("name=\"csrf\" value=\"csrf-abc\"").count(), 6);
}

#[test]
fn every_account_links_to_its_data_page_and_an_erased_one_has_no_actions() {
    let erased = UserRow {
        standing: Standing::Erased,
        ..user("deleted-user-7", false, false)
    };
    let rows = [user("grace", false, false), erased];
    let out = users_page(&admin(), &rows, &NewUserValues::default(), &no_notice()).into_string();
    assert!(out.contains("href=\"/admin/users/grace/data\""));
    assert!(!out.contains("href=\"/admin/users/deleted-user-7/data\""));
    assert!(!out.contains("action=\"/admin/users/deleted-user-7/admin\""));
    assert_eq!(out.matches("class=\"muted\">Erased<").count(), 1);
}

#[test]
fn an_erased_account_row_has_no_role_form_even_when_it_is_an_administrator() {
    let erased = UserRow {
        standing: Standing::Erased,
        ..user("deleted-user-8", true, false)
    };
    let out =
        users_page(&admin(), &[erased], &NewUserValues::default(), &no_notice()).into_string();
    assert!(out.contains(">Erased<"));
    assert!(!out.contains("Remove admin</button>"));
    assert!(!out.contains("/admin/users/deleted-user-8/"));
}

#[test]
fn the_audit_log_is_a_captioned_table_with_scoped_headers() {
    let events = [AuditRow {
        at: "2026-12-16 09:00",
        actor: "ada",
        action: "token.create",
        target: "tok_1",
        detail: "scopes=models:read",
        ip: Some("10.0.0.5"),
    }];
    let out = audit_page(&admin(), &events).into_string();
    assert!(out.contains("<title>Audit log - Administration - Kipu</title>"));
    assert_document_rules(&out);
    assert!(out.contains("<caption>Audit events</caption>"));
    assert_eq!(out.matches("<th scope=\"col\">").count(), 6);
    assert_eq!(out.matches("<th scope=\"row\">").count(), 1);
    assert!(out.contains("10.0.0.5") && out.contains("token.create"));
}

#[test]
fn an_audit_row_without_an_address_shows_a_dash_and_an_empty_log_a_blank_slate() {
    let events = [AuditRow {
        at: "t",
        actor: "system",
        action: "boot",
        target: "-",
        detail: "",
        ip: None,
    }];
    assert!(audit_page(&admin(), &events)
        .into_string()
        .contains("<td class=\"mono\">-</td>"));
    let empty = audit_page(&admin(), &[]).into_string();
    assert!(empty.contains("No events yet") && !empty.contains("<table"));
}

#[test]
fn everything_a_person_typed_is_escaped() {
    let events = [AuditRow {
        at: PAYLOAD,
        actor: PAYLOAD,
        action: PAYLOAD,
        target: PAYLOAD,
        detail: PAYLOAD,
        ip: Some(PAYLOAD),
    }];
    let rows = [UserRow {
        handle: PAYLOAD,
        display_name: PAYLOAD,
        email: PAYLOAD,
        ..user("x", false, false)
    }];
    let values = NewUserValues {
        handle: PAYLOAD,
        display_name: PAYLOAD,
        email: PAYLOAD,
        admin: false,
    };
    for out in [
        audit_page(&admin(), &events).into_string(),
        users_page(&admin(), &rows, &values, &no_notice()).into_string(),
    ] {
        assert!(!out.contains("<script>alert(1)"), "raw payload");
        assert!(out.contains(ESCAPED));
    }
}

#[test]
fn an_account_can_be_suspended_and_let_in_again_but_not_ones_own() {
    let suspended = UserRow {
        standing: Standing::Suspended,
        ..user("grace", false, false)
    };
    let rows = [
        suspended,
        user("linus", false, false),
        user("ada", true, true),
    ];
    let out = users_page(&admin(), &rows, &NewUserValues::default(), &no_notice()).into_string();
    assert!(out.contains("Suspended"));
    assert!(out.contains("aria-label=\"Let in again: grace\""));
    assert!(out.contains("aria-label=\"Suspend: linus\""));
    assert!(!out.contains("/admin/users/ada/access"));
}
