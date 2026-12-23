// SPDX-License-Identifier: Apache-2.0
//! Tests of the card editor page: both modes, escaping, problems at their fields, the leading
//! newline of the text areas, and the preview and save that work without a script.

use super::*;
use crate::models::models_tests::{
    assert_csrf_in_every_form, assert_every_field_labelled, assert_model_rules, header, viewer,
    ESCAPED, PAYLOAD, REVISION,
};
use kipu_core::wire_card::{CardFields, CardPreview, CardProblem};

/// The editor path of the test model.
const EDIT: &str = "/models/ada/weights/edit";

/// A form-mode draft with a licence, a task, one tag and a body.
fn draft() -> CardDraft {
    CardDraft {
        mode: DraftMode::Form,
        expected_head: Some(REVISION.to_owned()),
        fields: CardFields {
            license: "mit".to_owned(),
            pipeline_tag: "text-generation".to_owned(),
            tags: vec!["chat".to_owned()],
            ..CardFields::default()
        },
        body: "# Title".to_owned(),
        text: String::new(),
    }
}

/// A text-mode draft holding the whole file.
fn source_draft() -> CardDraft {
    CardDraft {
        mode: DraftMode::Source,
        text: "---\nlicense: mit\n---\n# Title".to_owned(),
        ..draft()
    }
}

/// A problem at `field`.
fn problem(field: &str, message: &str) -> CardProblem {
    CardProblem {
        field: field.to_owned(),
        message: message.to_owned(),
    }
}

/// Renders the editor for the test model with the given problems and preview.
fn render(draft: &CardDraft, problems: &[CardProblem], preview: Option<&CardPreview>) -> String {
    let view = CardEditorView {
        draft,
        is_new: false,
        message: "Update README.md",
        csrf: "csrf-abc",
        notice: None,
        problems,
        preview,
        api: "/api/v1/models/ada/weights/card/preview",
    };
    card_editor_page(&viewer(), &header(), &view).into_string()
}

/// Asserts the rules every page shares, with every field labelled and the CSRF token in each form.
fn assert_editor_rules(out: &str) {
    assert_model_rules(out);
    assert_every_field_labelled(out);
    assert_csrf_in_every_form(out, "csrf-abc");
}

#[test]
fn form_mode_shows_every_field_with_a_label_and_a_hint() {
    let out = render(&draft(), &[], None);
    assert_editor_rules(&out);
    for field in FORM_FIELDS.iter().filter(|name| **name != "message") {
        assert!(out.contains(&format!("<label for=\"{field}\">")), "{field}");
        assert!(out.contains(&format!("id=\"{field}-hint\"")), "{field}");
    }
    assert!(!out.contains("id=\"text\""), "{out}");
    assert!(out.contains("Edit README.md · ada/weights"), "{out}");
}

#[test]
fn text_mode_shows_the_file_and_no_form_fields() {
    let out = render(&source_draft(), &[], None);
    assert_editor_rules(&out);
    assert!(out.contains("<label for=\"text\">"), "{out}");
    assert!(!out.contains("id=\"license\""), "{out}");
    assert!(!out.contains("id=\"body\""), "{out}");
}

#[test]
fn each_mode_links_to_the_other_and_says_what_switching_costs() {
    let form = render(&draft(), &[], None);
    assert!(
        form.contains(&format!("href=\"{EDIT}?mode=source\"")),
        "{form}"
    );
    assert!(form.contains("Edit as text"), "{form}");
    let text = render(&source_draft(), &[], None);
    assert!(text.contains(&format!("href=\"{EDIT}\"")), "{text}");
    assert!(text.contains("Edit with the form"), "{text}");
    for out in [&form, &text] {
        assert!(
            out.contains("Switching modes loses unsaved changes."),
            "{out}"
        );
    }
}

#[test]
fn draft_values_are_escaped_in_fields_lists_and_body() {
    let hostile = CardDraft {
        fields: CardFields {
            license: PAYLOAD.to_owned(),
            tags: vec![PAYLOAD.to_owned()],
            ..CardFields::default()
        },
        body: PAYLOAD.to_owned(),
        ..draft()
    };
    let out = render(&hostile, &[], None);
    assert!(!out.contains(PAYLOAD), "{out}");
    assert!(out.contains(ESCAPED), "{out}");
    let text = render(
        &CardDraft {
            text: PAYLOAD.to_owned(),
            ..source_draft()
        },
        &[],
        None,
    );
    assert!(!text.contains(PAYLOAD), "{text}");
}

#[test]
fn text_areas_keep_a_leading_newline_so_the_first_line_survives() {
    let out = render(&draft(), &[], None);
    assert!(out.contains(">\n# Title</textarea>"), "{out}");
    assert!(out.contains(">\nchat</textarea>"), "{out}");
    let text = render(&source_draft(), &[], None);
    assert!(text.contains(">\n---\nlicense: mit"), "{text}");
}

#[test]
fn list_fields_hold_one_entry_per_line() {
    let many = CardDraft {
        fields: CardFields {
            datasets: vec!["a".to_owned(), "b".to_owned()],
            ..CardFields::default()
        },
        ..draft()
    };
    let out = render(&many, &[], None);
    assert!(out.contains(">\na\nb</textarea>"), "{out}");
}

#[test]
fn problems_sit_at_their_fields_with_aria_and_a_visible_message() {
    let problems = [problem("pipeline_tag", "Choose a task from the list.")];
    let out = render(&draft(), &problems, None);
    assert_editor_rules(&out);
    assert_eq!(out.matches("aria-invalid=\"true\"").count(), 1, "{out}");
    assert!(
        out.contains("aria-describedby=\"pipeline_tag-hint pipeline_tag-error\""),
        "{out}"
    );
    assert!(
        out.contains(
            "<p class=\"field-error\" id=\"pipeline_tag-error\">Choose a task from the list.</p>"
        ),
        "{out}"
    );
    assert!(
        out.contains("<p class=\"field-error\" id=\"license-error\" hidden></p>"),
        "{out}"
    );
}

#[test]
fn a_problem_without_a_field_here_is_listed_above_the_form() {
    let problems = [problem(
        "front_matter",
        "This front matter cannot be edited.",
    )];
    let out = render(&draft(), &problems, None);
    let banner = out.find("This front matter cannot be edited.");
    let form = out.find("<form method=\"post\" id=\"card-form\"");
    assert!(banner.is_some() && form.is_some(), "{out}");
    assert!(banner < form, "{out}");
}

#[test]
fn a_problem_of_another_mode_is_listed_above_the_form_not_lost() {
    let problems = [problem("text", "The front matter is not valid YAML.")];
    let out = render(&draft(), &problems, None);
    assert!(out.contains("The front matter is not valid YAML."), "{out}");
    assert!(!out.contains("id=\"text-error\""), "{out}");
}

#[test]
fn a_notice_is_shown_above_the_form() {
    let view = CardEditorView {
        draft: &draft(),
        is_new: false,
        message: "Update README.md",
        csrf: "csrf-abc",
        notice: Some("Someone else changed this model while you were editing. Copy your text, then reload the page."),
        problems: &[],
        preview: None,
        api: "/api/v1/models/ada/weights/card/preview",
    };
    let out = card_editor_page(&viewer(), &header(), &view).into_string();
    assert!(out.contains("Someone else changed this model"), "{out}");
}

#[test]
fn a_new_card_says_create_and_the_form_posts_the_mode_and_revision() {
    let view = CardEditorView {
        draft: &draft(),
        is_new: true,
        message: "Create README.md",
        csrf: "csrf-abc",
        notice: None,
        problems: &[],
        preview: None,
        api: "/api/v1/models/ada/weights/card/preview",
    };
    let out = card_editor_page(&viewer(), &header(), &view).into_string();
    assert!(out.contains("Create README.md"), "{out}");
    assert!(out.contains("value=\"Create README.md\""), "{out}");
    assert!(out.contains(&format!("action=\"{EDIT}\"")), "{out}");
    assert!(out.contains("name=\"mode\" value=\"form\""), "{out}");
    assert!(
        out.contains(&format!("name=\"expected_head\" value=\"{REVISION}\"")),
        "{out}"
    );
}

#[test]
fn a_null_revision_posts_an_empty_expected_head() {
    let empty = CardDraft {
        expected_head: None,
        ..draft()
    };
    let out = render(&empty, &[], None);
    assert!(out.contains("name=\"expected_head\" value=\"\""), "{out}");
}

#[test]
fn the_script_hooks_carry_the_api_and_the_csrf_value() {
    let out = render(&draft(), &[], None);
    assert!(
        out.contains("id=\"card-editor\" class=\"card-editor\" data-api=\"/api/v1/models/ada/weights/card/preview\" data-csrf=\"csrf-abc\""),
        "{out}"
    );
    assert!(out.contains("<script src=\"/static/card-editor.js\" defer></script>"));
    assert!(out.contains("id=\"card-preview-button\""), "{out}");
    assert!(out.contains("id=\"card-preview\""), "{out}");
    assert!(out.contains("id=\"card-preview-empty\""), "{out}");
    assert!(out.contains("id=\"card-warnings\""), "{out}");
}

#[test]
fn preview_and_save_are_plain_submit_buttons_that_need_no_script() {
    let out = render(&draft(), &[], None);
    assert!(out.contains("name=\"action\" value=\"preview\""), "{out}");
    assert!(out.contains("name=\"action\" value=\"save\""), "{out}");
    assert!(out.contains("The preview appears here."), "{out}");
}

#[test]
fn preview_fills_the_pane_and_lists_warnings_and_field_errors() {
    let preview = CardPreview {
        html: "<h2>Shown</h2>".to_owned(),
        warnings: vec!["Missing license.".to_owned()],
        errors: vec![problem("body", "The card is too large.")],
    };
    let out = render(&draft(), &[], Some(&preview));
    assert_editor_rules(&out);
    assert!(
        out.contains("<div id=\"card-preview\" class=\"card-body card-preview\" aria-live=\"polite\"><h2>Shown</h2></div>"),
        "{out}"
    );
    assert!(out.contains("<li>Missing license.</li>"), "{out}");
    assert!(out.contains("The card is too large."), "{out}");
    assert!(
        out.contains("aria-describedby=\"body-hint body-error\""),
        "{out}"
    );
}

#[test]
fn preview_warnings_are_escaped() {
    let preview = CardPreview {
        html: String::new(),
        warnings: vec![PAYLOAD.to_owned()],
        errors: Vec::new(),
    };
    let out = render(&draft(), &[], Some(&preview));
    assert!(!out.contains(PAYLOAD), "{out}");
    assert!(out.contains(&format!("<li>{ESCAPED}</li>")), "{out}");
}

#[test]
fn suggestions_for_task_and_library_are_datalists() {
    let out = render(&draft(), &[], None);
    assert!(out.contains("<datalist id=\"pipeline-tags\">"), "{out}");
    assert!(out.contains("<datalist id=\"library-names\">"), "{out}");
    assert!(out.contains("list=\"pipeline-tags\""), "{out}");
    assert!(out.contains("list=\"library-names\""), "{out}");
    assert!(out.contains("<option value=\"text-generation\">"), "{out}");
    assert!(out.contains("<option value=\"transformers\">"), "{out}");
}

#[test]
fn the_message_field_shows_the_default_commit_message() {
    let out = render(&draft(), &[], None);
    assert!(out.contains("id=\"message\""), "{out}");
    assert!(out.contains("value=\"Update README.md\""), "{out}");
}
