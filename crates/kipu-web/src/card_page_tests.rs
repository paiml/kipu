// SPDX-License-Identifier: Apache-2.0
//! Tests for the model card page: every card state, escaping of metadata, the rail rows and
//! `human_count`.

use super::*;
use crate::models::models_tests::{assert_model_rules, header, viewer, ESCAPED, PAYLOAD};
use crate::models::ModelHeader;
use crate::trust::trust_tests::{bare_apr, empty_provenance};
use crate::trust::ProvenanceView;

/// A card with the given state and no warnings.
fn card(state: CardState) -> CardView<'static> {
    CardView {
        html: "<h2>Title</h2><p>Body text.</p>",
        warnings: &[],
        state,
    }
}

/// A metadata panel with nothing in it.
fn empty_meta() -> MetaPanel<'static> {
    MetaPanel {
        signature: None,
        provenance: None,
        apr: &[],
        license: None,
        license_name: None,
        license_link: None,
        pipeline_tag: None,
        library_name: None,
        language: &[],
        tags: &[],
        datasets: &[],
        metrics: &[],
        base_models: &[],
        results: &[],
        total_size: 0,
        file_count: 0,
        revision_count: 0,
        last_update: "",
        formats: &[],
        parameters: None,
        dtypes: &[],
    }
}

/// Renders the page with the given card and metadata, for a signed-in viewer.
fn page(header: &ModelHeader<'_>, card: &CardView<'_>, meta: &MetaPanel<'_>) -> String {
    model_card_page(Some(&viewer()), header, card, meta).into_string()
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn rendered_card_is_inserted_once_and_unescaped() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert_model_rules(&out);
    assert_eq!(out.matches("class=\"card-body\"").count(), 1, "{out}");
    assert!(out.contains("<div class=\"card-body\"><h2>Title</h2><p>Body text.</p></div>"));
    assert!(out.contains("model-layout") && out.contains("model-rail"));
}

#[test]
fn missing_card_shows_the_blank_slate_and_the_push_command_for_writers() {
    let out = page(&header(), &card(CardState::Missing), &empty_meta());
    assert!(out.contains("No model card yet"), "{out}");
    assert!(
        out.contains("Add a README.md at the top of the repository."),
        "{out}"
    );
    assert!(
        out.contains("kipu push ./my-model --to ada/weights"),
        "{out}"
    );
    assert_eq!(out.matches("class=\"card-body\"").count(), 0, "{out}");
}

#[test]
fn missing_card_hides_the_push_command_from_readers() {
    let reader = ModelHeader {
        can_push: false,
        can_admin: false,
        ..header()
    };
    let out = page(&reader, &card(CardState::Missing), &empty_meta());
    assert!(out.contains("No model card yet"), "{out}");
    assert!(!out.contains("kipu push"), "{out}");
}

#[test]
fn too_large_card_shows_the_download_banner_and_no_body() {
    let out = page(&header(), &card(CardState::TooLarge), &empty_meta());
    assert!(
        out.contains(
            "The model card is too large to show here. Download README.md from the Files tab."
        ),
        "{out}"
    );
    assert_eq!(out.matches("class=\"card-body\"").count(), 0, "{out}");
}

#[test]
fn empty_repository_shows_the_empty_model_slate_instead_of_the_card() {
    let empty = ModelHeader {
        head: None,
        ..header()
    };
    let out = page(&empty, &card(CardState::Rendered), &empty_meta());
    assert!(out.contains("This model is empty"), "{out}");
    assert_eq!(out.matches("class=\"card-body\"").count(), 0, "{out}");
}

#[test]
fn card_tab_is_the_current_page_with_the_pinned_revision() {
    let pinned = ModelHeader {
        branch: "feature/x",
        pinned: true,
        ..header()
    };
    let out = page(&pinned, &card(CardState::Rendered), &empty_meta());
    assert!(
        out.contains(
            "<a href=\"/models/ada/weights?revision=feature%2Fx\" aria-current=\"page\">Model card</a>"
        ),
        "{out}"
    );
}

#[test]
fn unpinned_tab_links_are_plain_and_the_card_tab_is_marked() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(!out.contains("?revision="), "{out}");
    assert!(
        out.contains("<a href=\"/models/ada/weights\" aria-current=\"page\">Model card</a>"),
        "{out}"
    );
    assert!(
        out.contains("<a href=\"/models/ada/weights/files\">Files</a>"),
        "{out}"
    );
}

#[test]
fn warnings_are_listed_escaped_above_the_card() {
    let warnings = strings(&["field \"tags\" could not be read", PAYLOAD]);
    let with = CardView {
        warnings: &warnings,
        ..card(CardState::Rendered)
    };
    let out = page(&header(), &with, &empty_meta());
    assert!(
        out.contains("Some card metadata could not be read"),
        "{out}"
    );
    assert!(out.contains("<ul>"), "{out}");
    assert!(out.contains(ESCAPED), "{out}");
    assert!(!out.contains("<script>alert(1)"), "{out}");
}

#[test]
fn no_warnings_means_no_warning_banner() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(!out.contains("could not be read"), "{out}");
}

#[test]
fn results_box_shows_the_table_only_when_there_are_results() {
    let rows = [ResultRow {
        task: "text-classification",
        dataset: "glue",
        metric: "accuracy",
        value: "0.91",
    }];
    let meta = MetaPanel {
        results: &rows,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("Evaluation results"), "{out}");
    assert!(out.contains("<td class=\"num\">0.91</td>"), "{out}");
    let plain = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(!plain.contains("Evaluation results"), "{plain}");
}

#[test]
fn every_metadata_string_is_escaped() {
    let tags = strings(&[PAYLOAD]);
    let languages = strings(&[PAYLOAD]);
    let datasets = strings(&[PAYLOAD]);
    let metrics = strings(&[PAYLOAD]);
    let dtypes = strings(&[PAYLOAD]);
    let bases = [BaseModel {
        text: PAYLOAD,
        href: None,
    }];
    let results = [ResultRow {
        task: PAYLOAD,
        dataset: PAYLOAD,
        metric: PAYLOAD,
        value: PAYLOAD,
    }];
    let formats = [FormatRow {
        label: PAYLOAD,
        files: 1,
        unsafe_on_load: false,
    }];
    let meta = MetaPanel {
        license: Some(PAYLOAD),
        license_name: Some(PAYLOAD),
        pipeline_tag: Some(PAYLOAD),
        library_name: Some(PAYLOAD),
        language: &languages,
        tags: &tags,
        datasets: &datasets,
        metrics: &metrics,
        base_models: &bases,
        results: &results,
        last_update: PAYLOAD,
        formats: &formats,
        parameters: Some(1),
        dtypes: &dtypes,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(!out.contains("<script>alert(1)"), "{out}");
    assert!(out.contains(ESCAPED), "{out}");
    assert_eq!(out.matches("<script>").count(), 0, "{out}");
}

#[test]
fn tags_appear_as_escaped_pills() {
    let tags = strings(&[PAYLOAD, "text-generation"]);
    let meta = MetaPanel {
        tags: &tags,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("<span class=\"pill\">&lt;script&gt;"), "{out}");
    assert!(
        out.contains("<span class=\"pill\">text-generation</span>"),
        "{out}"
    );
}

#[test]
fn unsafe_format_shows_the_runs_code_badge_and_a_safe_one_does_not() {
    let unsafe_format = [FormatRow {
        label: "PyTorch checkpoint",
        files: 2,
        unsafe_on_load: true,
    }];
    let meta = MetaPanel {
        formats: &unsafe_format,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("Runs code when loaded"), "{out}");
    assert!(out.contains("badge-gated"), "{out}");
    assert!(out.contains("2 files"), "{out}");

    let safe = [FormatRow {
        label: "safetensors",
        files: 1,
        unsafe_on_load: false,
    }];
    let meta = MetaPanel {
        formats: &safe,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(!out.contains("Runs code when loaded"), "{out}");
    assert!(out.contains("1 file<"), "{out}");
}

#[test]
fn parameters_and_types_rows_appear_only_when_known() {
    let dtypes = strings(&["BF16", "F32"]);
    let meta = MetaPanel {
        parameters: Some(7_241_732_096),
        dtypes: &dtypes,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("Parameters 7.2B"), "{out}");
    assert!(out.contains("Types BF16, F32"), "{out}");
    let unknown = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(!unknown.contains("Parameters"), "{unknown}");
    assert!(!unknown.contains(">Formats<"), "{unknown}");
}

#[test]
fn about_rows_leave_out_the_empty_values() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(out.contains("<dt>Size</dt>"), "{out}");
    assert!(out.contains("<dt>Files</dt>"), "{out}");
    assert!(out.contains("<dt>Revisions</dt>"), "{out}");
    assert!(!out.contains("<dt>License</dt>"), "{out}");
    assert!(!out.contains("<dt>Task</dt>"), "{out}");
    assert!(!out.contains("<dt>Last updated</dt>"), "{out}");
    assert!(!out.contains("<dt>Languages</dt>"), "{out}");
}

#[test]
fn partial_panel_shows_only_its_present_rows() {
    let languages = strings(&["en", "fr"]);
    let meta = MetaPanel {
        license: Some("mit"),
        pipeline_tag: Some("text-generation"),
        language: &languages,
        total_size: 1536,
        file_count: 3,
        revision_count: 2,
        last_update: "2026-12-01T10:00:00Z",
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("<dd>mit</dd>"), "{out}");
    assert!(out.contains("<dd>text-generation</dd>"), "{out}");
    assert!(out.contains("<dd>en, fr</dd>"), "{out}");
    assert!(out.contains("<dd>1.5 KB</dd>"), "{out}");
    assert!(out.contains("2026-12-01T10:00:00Z"), "{out}");
}

#[test]
fn other_license_is_linked_only_to_a_usable_address() {
    let linked = MetaPanel {
        license: Some("other"),
        license_name: Some("Acme Community License"),
        license_link: Some("/LICENSE"),
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &linked);
    assert!(
        out.contains(
            "<a href=\"/LICENSE\" rel=\"noopener noreferrer nofollow\">Acme Community License</a>"
        ),
        "{out}"
    );

    let hostile = MetaPanel {
        license: Some("other"),
        license_name: Some("Acme"),
        license_link: Some("javascript:alert(1)"),
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &hostile);
    assert!(!out.contains("javascript:"), "{out}");
    assert!(out.contains("Acme"), "{out}");
}

#[test]
fn other_license_without_a_name_says_other() {
    let meta = MetaPanel {
        license: Some("other"),
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("<dd>other</dd>"), "{out}");
}

#[test]
fn lineage_links_only_usable_addresses() {
    let bases = [
        BaseModel {
            text: "ada/base",
            href: Some("/models/ada/base"),
        },
        BaseModel {
            text: "external/model",
            href: None,
        },
        BaseModel {
            text: "evil/model",
            href: Some("javascript:alert(1)"),
        },
    ];
    let meta = MetaPanel {
        base_models: &bases,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(
        out.contains("<a href=\"/models/ada/base\">ada/base</a>"),
        "{out}"
    );
    assert!(out.contains("<li>external/model</li>"), "{out}");
    assert!(out.contains("<li>evil/model</li>"), "{out}");
    assert!(!out.contains("javascript:"), "{out}");
}

#[test]
fn rail_lists_appear_only_when_they_have_items() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(!out.contains(">Tags<"), "{out}");
    assert!(!out.contains(">Lineage<"), "{out}");
    assert!(!out.contains(">Datasets<"), "{out}");
    assert!(!out.contains(">Metrics<"), "{out}");
    assert!(out.contains(">About<"), "{out}");
}

#[test]
fn human_count_table() {
    let table = [
        (0, "0"),
        (999, "999"),
        (1_000, "1.0K"),
        (1_200, "1.2K"),
        (999_999, "999.9K"),
        (1_000_000, "1.0M"),
        (1_999_999_999, "1.9B"),
        (7_200_000_000, "7.2B"),
        (1_500_000_000_000, "1.5T"),
        (u64::MAX, "18.4E"),
    ];
    for (value, expected) in table {
        assert_eq!(human_count(value), expected, "value {value}");
    }
}

#[test]
fn the_card_html_is_the_only_unescaped_card_data() {
    let hostile_card = CardView {
        html: "<em>safe</em>",
        warnings: &[],
        state: CardState::Rendered,
    };
    let tags = strings(&["<em>not raw</em>"]);
    let meta = MetaPanel {
        tags: &tags,
        ..empty_meta()
    };
    let out = page(&header(), &hostile_card, &meta);
    assert!(out.contains("<em>safe</em>"), "{out}");
    assert!(out.contains("&lt;em&gt;not raw&lt;/em&gt;"), "{out}");
}

/// Address of the card editor of the test model.
const EDIT_HREF: &str = "href=\"/models/ada/weights/edit\"";

/// The header of a viewer who may not push.
fn reader() -> ModelHeader<'static> {
    ModelHeader {
        can_push: false,
        can_admin: false,
        ..header()
    }
}

#[test]
fn writers_on_the_default_branch_get_the_edit_card_button() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(
        out.contains(EDIT_HREF) && out.contains(">Edit card</a>"),
        "{out}"
    );
}

#[test]
fn readers_get_no_edit_card_button() {
    let out = page(&reader(), &card(CardState::Rendered), &empty_meta());
    assert!(!out.contains("/edit"), "{out}");
    assert!(!out.contains("Edit card"), "{out}");
}

#[test]
fn a_pinned_revision_gets_no_edit_card_button() {
    let pinned = ModelHeader {
        pinned: true,
        ..header()
    };
    let out = page(&pinned, &card(CardState::Rendered), &empty_meta());
    assert!(!out.contains("Edit card"), "{out}");
    assert!(!out.contains("/edit"), "{out}");
}

#[test]
fn a_missing_card_offers_create_to_writers_and_not_edit() {
    let out = page(&header(), &card(CardState::Missing), &empty_meta());
    assert!(
        out.contains(EDIT_HREF) && out.contains(">Create a model card</a>"),
        "{out}"
    );
    assert!(!out.contains("Edit card"), "{out}");
}

#[test]
fn a_missing_card_offers_no_create_button_to_readers() {
    let out = page(&reader(), &card(CardState::Missing), &empty_meta());
    assert!(!out.contains("Create a model card"), "{out}");
    assert!(!out.contains("/edit"), "{out}");
}

#[test]
fn a_missing_card_on_a_pinned_revision_offers_no_create_button() {
    let pinned = ModelHeader {
        pinned: true,
        ..header()
    };
    let out = page(&pinned, &card(CardState::Missing), &empty_meta());
    assert!(!out.contains("Create a model card"), "{out}");
}

#[test]
fn rail_shows_the_signature_state_as_text_and_unsigned_by_default() {
    let out = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(
        out.contains("<h2 class=\"rail-title\">Signature</h2>"),
        "{out}"
    );
    assert!(out.contains("<span>Unsigned</span>"), "{out}");
    let signed = MetaPanel {
        signature: Some(kipu_core::signing::SignatureState::Verified),
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &signed);
    assert!(out.contains("<span>Verified</span>"), "{out}");
}

#[test]
fn rail_shows_provenance_and_apr_panels_only_when_present() {
    let empty = page(&header(), &card(CardState::Rendered), &empty_meta());
    assert!(!empty.contains("Provenance"), "{empty}");
    assert!(!empty.contains("APR files"), "{empty}");
    let provenance = ProvenanceView {
        builder: Some(PAYLOAD),
        ..empty_provenance()
    };
    let apr = [bare_apr("weights.apr")];
    let meta = MetaPanel {
        provenance: Some(&provenance),
        apr: &apr,
        ..empty_meta()
    };
    let out = page(&header(), &card(CardState::Rendered), &meta);
    assert!(out.contains("Provenance"), "{out}");
    assert!(out.contains("APR files"), "{out}");
    assert!(out.contains("weights.apr"), "{out}");
    assert!(!out.contains(PAYLOAD), "{out}");
}
