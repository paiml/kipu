// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::layout::{assert_bare_document_rules, assert_document_rules};

const PAYLOAD: &str = "<script>alert(1)</script>";
const ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
const SELF_ERASE: &str = "/settings/privacy/erase";
const ADMIN_ERASE: &str = "/admin/users/grace/data/erase";

fn viewer() -> Viewer<'static> {
    Viewer {
        handle: "ada",
        instance_admin: false,
        csrf: "csrf-abc",
    }
}

fn admin() -> Viewer<'static> {
    Viewer {
        handle: "root",
        instance_admin: true,
        csrf: "csrf-root",
    }
}

fn no_notice() -> FormNotice<'static> {
    FormNotice {
        success: None,
        errors: &[],
    }
}

fn form<'a>(blockers: &'a [Blocker<'a>], notice: &FormNotice<'a>) -> EraseForm<'a> {
    EraseForm {
        blockers,
        notice: *notice,
        ..EraseForm::default()
    }
}

#[test]
fn a_refused_form_keeps_the_typed_handle() {
    let refused = EraseForm {
        typed: "gracie",
        ..EraseForm::default()
    };
    let out = account_data_page(&admin(), "grace", &refused).into_string();
    assert!(input_named(&out, "confirm_handle").contains("value=\"gracie\""));
}

/// The text from the form posting to `action` up to its closing tag. Empty when there is none.
fn form_at<'a>(out: &'a str, action: &str) -> &'a str {
    let Some(start) = out.find(&format!("action=\"{action}\"")) else {
        return "";
    };
    let end = out[start..]
        .find("</form>")
        .map_or(out.len(), |offset| start + offset);
    &out[start..end]
}

/// The `<input>` element that carries `name`. Empty when there is none.
fn input_named<'a>(out: &'a str, name: &str) -> &'a str {
    let Some(at) = out.find(&format!("name=\"{name}\"")) else {
        return "";
    };
    let start = out[..at].rfind("<input").unwrap_or(at);
    let end = out[at..]
        .find('>')
        .map_or(out.len(), |offset| at + offset + 1);
    &out[start..end]
}

fn owned(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn with_nothing_in_the_way_the_erase_form_posts_the_password_and_the_typed_handle() {
    let out = privacy_page(&viewer(), &form(&[], &no_notice())).into_string();
    assert_document_rules(&out);
    assert!(out.contains("<title>Your data - Kipu</title>"));
    assert!(out.contains("<form method=\"post\" action=\"/settings/privacy/erase\">"));
    let form = form_at(&out, SELF_ERASE);
    assert!(form.contains("name=\"current_password\""));
    assert!(form.contains("name=\"confirm_handle\""));
    assert!(form.contains("Delete this account"));
    assert!(!out.contains("Settle these first"));
}

#[test]
fn no_erase_form_is_rendered_while_any_blocker_exists() {
    let models = owned(&["ada/notes"]);
    let owners = owned(&["acme"]);
    let blockers = [
        Blocker::OwnsModels(&models),
        Blocker::LastOwner(&owners),
        Blocker::LastAdmin,
    ];
    let out = privacy_page(&viewer(), &form(&blockers, &no_notice())).into_string();
    assert!(!out.contains(SELF_ERASE));
    assert!(!out.contains("name=\"current_password\""));
    assert!(!out.contains("name=\"confirm_handle\""));
    assert!(!out.contains("Delete this account"));
    assert!(out.contains("Settle these first"));
}

#[test]
fn each_blocker_links_to_the_page_that_settles_it() {
    let models = owned(&["ada/notes"]);
    let owners = owned(&["acme"]);
    let blockers = [
        Blocker::OwnsModels(&models),
        Blocker::LastOwner(&owners),
        Blocker::LastAdmin,
    ];
    let out = privacy_page(&viewer(), &form(&blockers, &no_notice())).into_string();
    assert!(out.contains("href=\"/models/ada/notes/settings\""));
    assert!(out.contains("href=\"/orgs/acme/members\""));
    assert!(out.contains("href=\"/admin/users\""));
}

#[test]
fn a_model_name_is_split_and_each_part_encoded_and_a_name_without_a_slash_is_plain_text() {
    let models = owned(&["ada/my model", "loose"]);
    let blockers = [Blocker::OwnsModels(&models)];
    let out = privacy_page(&viewer(), &form(&blockers, &no_notice())).into_string();
    assert!(out.contains("href=\"/models/ada/my%20model/settings\""));
    assert!(!out.contains("href=\"/models/loose"));
    assert!(out.contains(">loose<"));
}

#[test]
fn the_erase_form_carries_the_csrf_value() {
    let out = privacy_page(&viewer(), &form(&[], &no_notice())).into_string();
    assert!(form_at(&out, SELF_ERASE).contains("name=\"csrf\" value=\"csrf-abc\""));
}

#[test]
fn the_admin_erase_form_carries_the_csrf_value_and_asks_for_no_password() {
    let out = account_data_page(&admin(), "grace", &form(&[], &no_notice())).into_string();
    assert_document_rules(&out);
    let form = form_at(&out, ADMIN_ERASE);
    assert!(form.contains("name=\"csrf\" value=\"csrf-root\""));
    assert!(form.contains("name=\"confirm_handle\""));
    assert!(!out.contains("name=\"current_password\""));
}

#[test]
fn the_password_field_is_never_prefilled_even_after_a_failed_submit() {
    let errors = [("current_password", "That password is wrong.")];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    let out = privacy_page(&viewer(), &form(&[], &notice)).into_string();
    assert!(out.contains("That password is wrong."));
    let input = input_named(&out, "current_password");
    assert!(input.contains("type=\"password\""));
    assert!(input.contains("autocomplete=\"current-password\""));
    assert!(!input.contains("value="), "{input}");
}

#[test]
fn the_fields_have_visible_labels_tied_to_their_inputs() {
    let out = privacy_page(&viewer(), &form(&[], &no_notice())).into_string();
    assert!(out.contains("<label for=\"current_password\">Current password</label>"));
    assert!(out.contains("<label for=\"confirm_handle\">Type ada to confirm</label>"));
    assert!(out.contains("id=\"confirm_handle\""));
    assert!(out.contains("aria-describedby=\"confirm_handle-hint\""));
}

#[test]
fn a_field_error_is_shown_next_to_its_field_and_marks_it_invalid() {
    let errors = [("confirm_handle", "The handle does not match.")];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    let out = privacy_page(&viewer(), &form(&[], &notice)).into_string();
    assert!(out.contains("The handle does not match."));
    assert!(out.contains("Correct the fields marked below."));
    assert!(input_named(&out, "confirm_handle").contains("aria-invalid=\"true\""));
}

#[test]
fn a_form_level_error_is_a_banner_and_not_a_field_message() {
    let errors = [("form", "The account could not be erased.")];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    let out = privacy_page(&viewer(), &form(&[], &notice)).into_string();
    assert!(out.contains("The account could not be erased."));
    assert!(!out.contains("Correct the fields marked below."));
}

#[test]
fn the_download_is_a_plain_link_to_the_export() {
    let out = privacy_page(&viewer(), &form(&[], &no_notice())).into_string();
    assert!(out.contains("href=\"/settings/privacy/export\""));
    assert!(out.contains(">Download your data</a>"));
    let admin_out = account_data_page(&admin(), "grace", &form(&[], &no_notice())).into_string();
    assert!(admin_out.contains("href=\"/admin/users/grace/data/export\""));
}

#[test]
fn the_admin_page_names_the_account_and_hides_the_form_while_blocked() {
    let models = owned(&["grace/tools"]);
    let blockers = [Blocker::OwnsModels(&models)];
    let out = account_data_page(&admin(), "grace", &form(&blockers, &no_notice())).into_string();
    assert!(out.contains("Data of grace"));
    assert!(out.contains("href=\"/models/grace/tools/settings\""));
    assert!(!out.contains(ADMIN_ERASE));
    assert!(!out.contains("name=\"confirm_handle\""));
}

#[test]
fn everything_a_person_typed_or_named_is_escaped() {
    let models = owned(&[PAYLOAD]);
    let owners = owned(&[PAYLOAD]);
    let blockers = [Blocker::OwnsModels(&models), Blocker::LastOwner(&owners)];
    let errors = [("form", PAYLOAD)];
    let notice = FormNotice {
        success: None,
        errors: &errors,
    };
    let hostile = Viewer {
        handle: PAYLOAD,
        instance_admin: false,
        csrf: "csrf-abc",
    };
    let pages = [
        privacy_page(&hostile, &form(&blockers, &notice)).into_string(),
        account_data_page(&admin(), PAYLOAD, &form(&blockers, &notice)).into_string(),
    ];
    for out in pages {
        assert!(!out.contains("<script>alert(1)"), "raw payload");
        assert!(out.contains(ESCAPED));
    }
}

#[test]
fn an_account_without_a_password_erases_with_the_typed_handle_only() {
    let no_password = EraseForm {
        no_password: true,
        ..EraseForm::default()
    };
    let out = privacy_page(&viewer(), &no_password).into_string();
    assert_document_rules(&out);
    let form = form_at(&out, SELF_ERASE);
    assert!(!form.contains("type=\"password\""), "{form}");
    assert!(!form.contains("name=\"current_password\""), "{form}");
    assert!(form.contains("name=\"confirm_handle\""));
    assert!(form.contains("Delete this account"));
    assert!(!out.contains("current-password"));
}

#[test]
fn the_stored_list_names_the_external_sign_in() {
    let out = privacy_page(&viewer(), &form(&[], &no_notice())).into_string();
    assert!(out.contains("<li>The external sign-in linked to your account.</li>"));
}

#[test]
fn the_erased_page_says_so_links_home_and_has_no_form() {
    let out = erased_page().into_string();
    assert_bare_document_rules(&out);
    assert!(out.contains("has been erased"));
    assert!(out.contains("href=\"/\""));
    assert!(!out.contains("<form"));
}
