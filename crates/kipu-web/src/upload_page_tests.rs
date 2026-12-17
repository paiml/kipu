// SPDX-License-Identifier: Apache-2.0
//! Tests for the upload page.

use super::*;
use crate::models::models_tests::{assert_model_rules, header, viewer};

#[test]
fn the_page_carries_everything_the_script_needs_as_data_attributes() {
    let out = upload_page(&viewer(), &header(), "main").into_string();
    assert_model_rules(&out);
    assert!(out.contains("data-api=\"/api/v1/models/ada/weights\""));
    assert!(out.contains("data-csrf=\"csrf-abc\""));
    assert!(out.contains("data-wasm=\"/static/uploader.wasm\""));
    assert!(out.contains("data-files=\"/models/ada/weights/files\""));
    assert!(out.contains("data-default-branch=\"main\""));
    assert!(out.contains("<script src=\"/static/uploader.js\" defer></script>"));
    assert!(!out.contains("<script>"), "no inline script");
}

#[test]
fn the_form_starts_with_a_message_and_a_disabled_commit_button() {
    let out = upload_page(&viewer(), &header(), "main").into_string();
    assert!(out.contains("Add files via upload"));
    assert!(out.contains("id=\"commit-button\" class=\"btn btn-primary\" disabled"));
    assert!(out.contains("for=\"commit-message\"") && out.contains("for=\"commit-branch\""));
}

#[test]
fn the_pickers_exist_and_the_folder_picker_asks_for_directories() {
    let out = upload_page(&viewer(), &header(), "main").into_string();
    assert!(out.contains("id=\"pick-files\"") && out.contains("id=\"pick-folder\""));
    assert!(out.contains("webkitdirectory"));
    assert!(out.contains("Drag files or a folder here"));
    assert!(out.contains("The uploader needs JavaScript"));
}

#[test]
fn the_branch_and_names_are_escaped() {
    let out = upload_page(&viewer(), &header(), "\"><b>x").into_string();
    assert!(!out.contains("<b>x"));
    assert!(out.contains("&quot;&gt;&lt;b&gt;x"));
}
