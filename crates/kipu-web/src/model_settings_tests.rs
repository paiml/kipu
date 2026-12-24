// SPDX-License-Identifier: Apache-2.0
//! Tests for the settings page and the deleted-models list.

use super::*;
use crate::layout::assert_document_rules;
use crate::models::models_tests::{
    assert_csrf_in_every_form, assert_every_field_labelled, header, viewer, ESCAPED, PAYLOAD,
};

fn form() -> SettingsForm<'static> {
    SettingsForm {
        csrf: "csrf-abc",
        visibility: "view_only",
        storage: "default",
        restore_days: 30,
        notice: None,
        error: None,
        confirm_error: None,
    }
}

fn admin_header() -> ModelHeader<'static> {
    ModelHeader {
        can_admin: true,
        ..header()
    }
}

fn render(form: &SettingsForm<'_>) -> String {
    model_settings_page(&viewer(), &admin_header(), form).into_string()
}

#[test]
fn the_page_has_a_visibility_form_with_the_current_choice_selected() {
    let html = render(&form());
    assert!(html.contains("action=\"/models/ada/weights/settings/visibility\""));
    assert!(html.contains("<option value=\"view_only\" selected>View-only</option>"));
    for value in ["public", "internal", "private"] {
        assert!(
            html.contains(&format!("<option value=\"{value}\">")),
            "{value}"
        );
    }
    assert!(html.contains("name=\"csrf\" value=\"csrf-abc\""));
}

#[test]
fn the_storage_backend_is_shown_read_only_and_escaped() {
    let html = render(&SettingsForm {
        storage: PAYLOAD,
        ..form()
    });
    assert!(html.contains("id=\"storage\" type=\"text\""));
    assert!(html.contains("readonly"));
    assert!(html.contains(ESCAPED) && !html.contains(PAYLOAD));
    assert!(!html.contains("name=\"storage\""), "not a submitted field");
}

#[test]
fn the_danger_zone_asks_for_the_full_name_and_states_the_restore_window() {
    let html = render(&form());
    assert!(html.contains("action=\"/models/ada/weights/settings/delete\""));
    assert!(html.contains("Type ada/weights"));
    assert!(html.contains("within 30 days"));
    assert!(html.contains("btn-danger"));
}

#[test]
fn the_settings_tab_is_open_and_only_offered_to_those_who_may_use_it() {
    let html = render(&form());
    assert!(html.contains("href=\"/models/ada/weights/settings\" aria-current=\"page\""));
    let plain = crate::models::model_files_page(Some(&viewer()), &header(), &[]).into_string();
    assert!(!plain.contains("/models/ada/weights/settings"));
}

#[test]
fn notices_and_errors_are_banners_and_a_confirm_error_marks_its_field() {
    let notes = SettingsForm {
        notice: Some("Visibility saved."),
        error: Some("Something failed."),
        confirm_error: Some("That is not the name of this model."),
        ..form()
    };
    let html = render(&notes);
    assert!(html.contains("Visibility saved.") && html.contains("Something failed."));
    assert!(html.contains("aria-invalid=\"true\"") && html.contains("That is not the name"));
}

#[test]
fn the_page_follows_the_shared_document_rules() {
    assert_document_rules(&render(&form()).replace(crate::models::models_tests::BASE_URL, ""));
}

#[test]
fn the_deleted_list_escapes_names_and_offers_a_restore_form_per_row() {
    let rows = [DeletedRow {
        namespace: "ada",
        name: PAYLOAD,
        deleted_at: "2026-12-16T10:00:00Z",
        restorable_until: "2027-01-15T10:00:00Z",
    }];
    let html = deleted_models_page(&viewer(), &rows, Some("Deleted ada/x.")).into_string();
    assert!(html.contains(ESCAPED) && !html.contains(PAYLOAD));
    assert!(html.contains("Restore") && html.contains("Deleted ada/x."));
    assert_document_rules(&html);
}

#[test]
fn an_empty_deleted_list_says_so() {
    let html = deleted_models_page(&viewer(), &[], None).into_string();
    assert!(html.contains("You have no deleted models."));
    assert!(!html.contains("<table"));
}

#[test]
fn the_settings_page_links_to_the_access_page_under_its_sub_tabs() {
    let html = render(&form());
    assert!(html.contains("aria-label=\"Settings sections\""));
    assert!(html.contains("href=\"/models/ada/weights/settings\" aria-current=\"page\""));
    assert!(html.contains("href=\"/models/ada/weights/settings/access\""));
    assert!(html.contains(">Access</a>"));
}

#[test]
fn the_settings_page_has_csrf_in_every_form_and_labels_on_every_field() {
    let html = render(&form());
    assert_csrf_in_every_form(&html, "csrf-abc");
    assert_every_field_labelled(&html);
}

#[test]
fn the_settings_page_escapes_its_messages() {
    let hostile = SettingsForm {
        notice: Some(PAYLOAD),
        error: Some(PAYLOAD),
        confirm_error: Some(PAYLOAD),
        ..form()
    };
    let html = render(&hostile);
    assert!(!html.contains("<script>alert(1)"));
    assert!(html.contains(ESCAPED));
}

const MOVE_TARGETS: [&str; 2] = ["archive", "cold"];

fn move_form<'a>(targets: &'a [&'a str]) -> MoveForm<'a> {
    MoveForm {
        action: "/models/ada/weights/settings/move",
        csrf: "csrf-abc",
        current: "default",
        targets,
    }
}

fn render_with_move(move_to: Option<&MoveForm<'_>>) -> String {
    model_settings_page_with_move(&viewer(), &admin_header(), &form(), move_to).into_string()
}

#[test]
fn the_move_panel_is_absent_when_there_is_no_view() {
    let html = render_with_move(None);
    assert!(!html.contains("Move to other storage"));
    assert!(!html.contains("/settings/move"));
    assert_eq!(html, render(&form()));
}

#[test]
fn the_move_panel_says_the_model_keeps_working_and_that_collection_removes_the_old_files() {
    let html = render_with_move(Some(&move_form(&MOVE_TARGETS)));
    assert!(html.contains("Move to other storage"));
    assert!(html.contains("The model keeps working during the move."));
    assert!(html.contains("The old files on default are removed later by garbage collection."));
}

#[test]
fn the_move_panel_offers_each_target_and_posts_with_csrf() {
    let html = render_with_move(Some(&move_form(&MOVE_TARGETS)));
    assert!(html.contains("action=\"/models/ada/weights/settings/move\""));
    assert!(html.contains("<option value=\"archive\">archive</option>"));
    assert!(html.contains("<option value=\"cold\">cold</option>"));
    assert_csrf_in_every_form(&html, "csrf-abc");
    assert_every_field_labelled(&html);
}

#[test]
fn the_move_panel_escapes_backend_names() {
    let targets = [PAYLOAD];
    let html = render_with_move(Some(&MoveForm {
        current: PAYLOAD,
        ..move_form(&targets)
    }));
    assert!(!html.contains("<script>alert(1)"));
    assert!(html.contains(ESCAPED));
}
