// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::account::tests::{member, no_notice};
use crate::account::{login_page, LoginForm};
use crate::layout::{assert_bare_document_rules, assert_document_rules};

const PAYLOAD: &str = "<script>alert(1)</script>";
const ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
const SERVICE: &str = "Acme SSO";

fn login(external: Option<&str>, next: Option<&str>, error: Option<&str>) -> String {
    login_page(&LoginForm {
        error,
        handle: "",
        csrf: "csrf-abc",
        next,
        external,
    })
    .into_string()
}

fn linked() -> LinkedIdentity<'static> {
    LinkedIdentity {
        label: "ada@example.org",
        linked_at: "2026-12-01",
        last_used_at: None,
    }
}

fn identity(linked: Option<LinkedIdentity<'static>>, has_password: bool) -> IdentityView<'static> {
    IdentityView {
        service: SERVICE,
        linked,
        has_password,
    }
}

/// Number of `<form` tags that carry the CSRF hidden field with `value`.
fn forms_with_csrf(out: &str, value: &str) -> (usize, usize) {
    let forms = out.matches("<form").count();
    let with = out
        .matches(&format!("name=\"csrf\" value=\"{value}\""))
        .count();
    (forms, with)
}

#[test]
fn the_login_page_has_no_external_button_unless_a_service_is_configured() {
    let out = login(None, None, None);
    assert!(!out.contains("Log in with"));
    assert!(!out.contains("/login/oidc"));
    assert_bare_document_rules(&out);
}

#[test]
fn the_login_page_shows_the_button_below_the_form_with_a_separator() {
    let out = login(Some(SERVICE), None, None);
    assert!(out.contains(
        "<a class=\"btn btn-default glass-submit\" href=\"/login/oidc\">Log in with Acme SSO</a>"
    ));
    assert!(out.contains("glass-separator"));
    let form_end = out.find("</form>").expect("the form");
    let button = out.find("Log in with").expect("the button");
    assert!(button > form_end, "the button follows the form");
    assert_bare_document_rules(&out);
}

#[test]
fn the_external_button_stays_after_a_wrong_password() {
    let out = login(
        Some(SERVICE),
        None,
        Some("Handle or password is incorrect."),
    );
    assert_eq!(out.matches("role=\"alert\"").count(), 1);
    assert!(out.contains("Log in with Acme SSO"));
}

#[test]
fn the_external_button_keeps_next_and_escapes_it() {
    let out = login(Some(SERVICE), Some("/m?a=1&b=<x>\"y"), None);
    assert!(out.contains("href=\"/login/oidc?next=%2Fm%3Fa%3D1%26b%3D%3Cx%3E%22y\""));
    assert!(!out.contains("<x>"));
    assert!(!out.contains("\"y\""));
}

#[test]
fn the_external_button_without_next_has_no_query() {
    let out = login(Some(SERVICE), None, None);
    assert!(out.contains("href=\"/login/oidc\""));
    assert!(!out.contains("next="));
}

#[test]
fn a_hostile_service_name_is_escaped_on_the_login_page() {
    let out = login(Some(PAYLOAD), None, None);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(&format!("Log in with {ESCAPED}")));
}

#[test]
fn the_login_form_keeps_its_csrf_value_with_the_button() {
    let out = login(Some(SERVICE), Some("/settings/tokens"), None);
    let (forms, with) = forms_with_csrf(&out, "csrf-abc");
    assert_eq!(forms, 1);
    assert_eq!(with, forms);
}

#[test]
fn the_settings_page_of_a_linked_account_offers_unlink_with_the_password() {
    let out = identity_page(&member(), &identity(Some(linked()), true), &no_notice()).into_string();
    assert_document_rules(&out);
    assert!(out.contains("Your account is linked to Acme SSO."));
    assert!(out.contains("ada@example.org"));
    assert!(out.contains("action=\"/settings/identity/unlink\""));
    assert!(!out.contains("action=\"/settings/identity/link\""));
    assert!(out.contains("name=\"current_password\""));
    let (forms, with) = forms_with_csrf(&out, "csrf-abc");
    assert_eq!(forms, with);
}

#[test]
fn the_settings_page_of_an_unlinked_account_offers_link() {
    let out = identity_page(&member(), &identity(None, true), &no_notice()).into_string();
    assert_document_rules(&out);
    assert!(out.contains("action=\"/settings/identity/link\""));
    assert!(!out.contains("action=\"/settings/identity/unlink\""));
    assert!(out.contains("Your password keeps working."));
}

#[test]
fn a_linked_account_without_a_password_is_not_offered_unlink() {
    let out =
        identity_page(&member(), &identity(Some(linked()), false), &no_notice()).into_string();
    assert!(!out.contains("action=\"/settings/identity/unlink\""));
    assert!(out.contains("This account has no password, so the link stays in place."));
    assert!(!out.contains("type=\"password\""));
}

#[test]
fn an_account_without_a_password_links_without_a_password_field() {
    let out = identity_page(&member(), &identity(None, false), &no_notice()).into_string();
    assert!(out.contains("action=\"/settings/identity/link\""));
    assert!(!out.contains("type=\"password\""));
    assert!(!out.contains("current_password"));
}

#[test]
fn the_settings_page_shows_a_refusal_next_to_the_password_field() {
    let errors = [("current_password", "Check your password and try again.")];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    let out = identity_page(&member(), &identity(Some(linked()), true), &notice).into_string();
    assert!(out.contains("Check your password and try again."));
}

#[test]
fn the_settings_page_escapes_the_label_and_the_service_name() {
    let hostile = IdentityView {
        service: PAYLOAD,
        linked: Some(LinkedIdentity {
            label: PAYLOAD,
            linked_at: PAYLOAD,
            last_used_at: Some(PAYLOAD),
        }),
        has_password: true,
    };
    let out = identity_page(&member(), &hostile, &no_notice()).into_string();
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn the_continue_page_has_one_link_to_the_service_and_no_form() {
    let href = "https://id.example.org/authorize?client_id=kipu";
    let out = continue_page(&member(), SERVICE, href).into_string();
    assert!(out.contains(&format!(
        "<a class=\"btn btn-primary\" href=\"{href}\">Continue to Acme SSO</a>"
    )));
    // The only form is the log out form of the account menu.
    assert_eq!(out.matches("<form").count(), 1);
    assert!(out.contains("action=\"/logout\""));
    assert_eq!(out.matches("https://").count(), 1, "only the continue link");
}

#[test]
fn the_continue_page_escapes_the_service_name_and_the_address() {
    let out = continue_page(&member(), PAYLOAD, "https://id.example.org/?a=\"b\"").into_string();
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
    assert!(!out.contains("\"b\""));
}

#[test]
fn the_problem_page_has_its_title_sentence_and_a_way_back() {
    let out = sign_in_problem_page(
        "Sign-in refused",
        "No account here is linked to this sign-in.",
    )
    .into_string();
    assert_bare_document_rules(&out);
    assert!(out.contains("<title>Sign-in refused - Kipu</title>"));
    assert!(out.contains("No account here is linked to this sign-in."));
    assert!(out.contains("href=\"/login\""));
    assert!(!out.contains("<form"));
}

#[test]
fn the_problem_page_escapes_its_sentence() {
    let out = sign_in_problem_page("Refused", PAYLOAD).into_string();
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn the_no_password_note_names_the_service_only_when_configured() {
    assert!(no_password_note(Some(SERVICE))
        .into_string()
        .contains("Your account has no password. You sign in with Acme SSO."));
    let plain = no_password_note(None).into_string();
    assert!(plain.contains("Your account has no password."));
    assert!(!plain.contains("You sign in with"));
}
