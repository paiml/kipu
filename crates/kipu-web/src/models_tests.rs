// SPDX-License-Identifier: Apache-2.0
//! Tests for the model pages, the file and revision helpers and `human_size`.

use kipu_core::Visibility;

use super::*;
use crate::layout::assert_document_rules;

/// A hostile string that must reach the page escaped and never raw.
pub(crate) const PAYLOAD: &str = "<script>alert(1)</script>";
/// The same payload after escaping.
pub(crate) const ESCAPED: &str = "&lt;script&gt;alert(1)&lt;/script&gt;";
/// No signatures and no provenance, for revision pages that show neither.
const NO_TRUST: RevisionTrust<'static> = RevisionTrust {
    signatures: &[],
    provenance: None,
};
/// A BLAKE3 digest as bare hex.
const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// A prefixed revision id built from `DIGEST`.
pub(crate) const REVISION: &str =
    "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// The short form of `REVISION`.
const SHORT: &str = "blake3:0123456789ab";
/// Download address used by the default file row.
const DOWNLOAD: &str = "/models/ada/weights/resolve/main/data.bin";

/// The instance address the test header uses. It appears in download commands as text.
pub(crate) const BASE_URL: &str = "https://kipu.example";

/// Asserts the shared page rules with the instance address removed. Download commands name that
/// address on purpose as text; any other http or https string still fails.
pub(crate) fn assert_model_rules(html: &str) {
    assert_document_rules(&html.replace(BASE_URL, ""));
}

/// Forms in the page body: every `<form` except the sign-out form that the shared header adds for
/// a signed-in viewer.
pub(crate) fn content_forms(html: &str) -> usize {
    html.matches("<form")
        .count()
        .saturating_sub(html.matches("action=\"/logout\"").count())
}

/// Every form on the page is a POST and carries the CSRF token as a hidden field.
pub(crate) fn assert_csrf_in_every_form(html: &str, csrf: &str) {
    let forms = html.matches("<form ").count();
    let posts = html.matches("<form method=\"post\"").count();
    let tokens = html
        .matches(&format!("name=\"csrf\" value=\"{csrf}\""))
        .count();
    assert_eq!(posts, forms, "every form must be a POST");
    assert_eq!(tokens, forms, "every form must carry the csrf token");
}

/// Every text input and select that is not hidden has an id, a `<label for>` points at that id,
/// and no id appears twice on the page.
pub(crate) fn assert_every_field_labelled(html: &str) {
    for tag in html
        .split('<')
        .filter(|t| t.starts_with("input") || t.starts_with("select"))
    {
        let tag = tag.split('>').next().unwrap_or_default();
        if tag.contains("type=\"hidden\"") {
            continue;
        }
        let id = tag
            .split(" id=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| panic!("field without an id: {tag}"));
        assert!(
            html.contains(&format!("for=\"{id}\"")),
            "no label for field {id}"
        );
        assert_eq!(
            html.matches(&format!(" id=\"{id}\"")).count(),
            1,
            "id {id} is not unique"
        );
    }
}

pub(crate) fn viewer() -> Viewer<'static> {
    Viewer {
        handle: "ada",
        instance_admin: false,
        csrf: "csrf-abc",
    }
}

pub(crate) fn header() -> ModelHeader<'static> {
    ModelHeader {
        namespace: "ada",
        name: "weights",
        visibility: Visibility::Public,
        branch: "main",
        head: Some(REVISION),
        base_url: BASE_URL,
        can_push: true,
        can_admin: false,
        pinned: false,
        refs: &[],
        file_count: None,
        revision_count: None,
    }
}

fn blank_form() -> NewModelForm<'static> {
    NewModelForm {
        namespace: "ada",
        owners: &[],
        owner: "ada",
        name: "",
        visibility: "public",
        storages: &[],
        storage: "default",
        csrf: "csrf-abc",
        name_error: None,
        form_error: None,
    }
}

/// A file of 1536 bytes with the default digest, message and time.
fn row<'a>(path: &'a str, download: Option<&'a str>) -> FileRow<'a> {
    FileRow {
        path,
        size: 1536,
        executable: false,
        blake3: DIGEST,
        last_message: "first commit",
        updated: "2026-12-01T10:00:00Z",
        download_href: download,
        purged: false,
    }
}

/// A commit whose revision is `REVISION`, by `ada`, at a fixed time.
fn commit<'a>(message: &'a str, href: &'a str) -> CommitRow<'a> {
    CommitRow {
        signature: None,
        revision: REVISION,
        message,
        author: "ada",
        at: "2026-12-16T09:00:00Z",
        href,
    }
}

/// Every model page shape, rendered for a signed-in viewer, to check the shared rules.
fn all_pages() -> Vec<(&'static str, String)> {
    let files = [row("data.bin", Some(DOWNLOAD))];
    let commits = [commit("first commit", "/models/ada/weights/revisions/x")];
    let view_only = ModelHeader {
        visibility: Visibility::ViewOnly,
        ..header()
    };
    vec![
        (
            "new model",
            new_model_page(&viewer(), &blank_form()).into_string(),
        ),
        (
            "files",
            model_files_page(Some(&viewer()), &header(), &files).into_string(),
        ),
        (
            "empty files",
            model_files_page(
                Some(&viewer()),
                &ModelHeader {
                    head: None,
                    ..header()
                },
                &[],
            )
            .into_string(),
        ),
        (
            "commits",
            model_commits_page(
                Some(&viewer()),
                &header(),
                &commits,
                Some("/models/ada/weights/commits?cursor=c"),
            )
            .into_string(),
        ),
        (
            "revision",
            revision_page(Some(&viewer()), &header(), &commits[0], &files, &NO_TRUST).into_string(),
        ),
        (
            "view-only files",
            model_files_page(None, &view_only, &files).into_string(),
        ),
    ]
}

#[test]
fn every_model_page_is_a_full_document_with_the_shared_rules() {
    for (name, out) in all_pages() {
        assert!(out.contains("<title>"), "{name}: no title");
        assert_model_rules(&out);
    }
}

#[test]
fn new_model_form_posts_to_new_with_csrf_and_a_read_only_namespace() {
    let out = new_model_page(&viewer(), &blank_form()).into_string();
    assert!(out.contains("<title>New model - Kipu</title>"));
    assert!(out.contains("<form method=\"post\" action=\"/models/new\">"));
    assert!(out.contains("name=\"csrf\" value=\"csrf-abc\""));
    assert!(out.contains("id=\"namespace\" type=\"text\" value=\"ada\" readonly"));
    assert!(
        !out.contains("name=\"namespace\""),
        "namespace must not be submitted"
    );
    assert!(out.contains("autocomplete=\"off\""));
    assert!(out.contains("Create model"));
    assert!(!out.contains("aria-invalid"));
}

#[test]
fn new_model_form_refills_the_name_and_selects_the_visibility() {
    let form = NewModelForm {
        name: "weights",
        visibility: "internal",
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(out.contains("value=\"weights\""));
    assert_eq!(out.matches("<option").count(), 4);
    assert!(out.contains("<option value=\"public\">Public</option>"));
    assert!(out.contains("<option value=\"view_only\">View-only</option>"));
    assert!(out.contains("<option value=\"internal\" selected>Internal</option>"));
    assert!(out.contains("<option value=\"private\">Private</option>"));
}

#[test]
fn new_model_has_no_storage_select_with_one_backend_or_none() {
    for storages in [&[][..], &["default"][..]] {
        let form = NewModelForm {
            storages,
            ..blank_form()
        };
        let out = new_model_page(&viewer(), &form).into_string();
        assert!(!out.contains("name=\"storage\""), "{storages:?}");
        assert!(!out.contains("id=\"storage\""), "{storages:?}");
    }
}

#[test]
fn new_model_storage_select_lists_every_backend_and_selects_the_chosen_one() {
    let form = NewModelForm {
        storages: &["default", "archive"],
        storage: "archive",
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(out.contains("<select class=\"input\" id=\"storage\" name=\"storage\""));
    assert!(out.contains("<option value=\"default\">default</option>"));
    assert!(out.contains("<option value=\"archive\" selected>archive</option>"));
    assert!(out.contains("Where the files of this model are kept."));
    assert_model_rules(&out);
}

#[test]
fn new_model_storage_names_are_escaped_in_the_options() {
    let form = NewModelForm {
        storages: &[PAYLOAD, "default"],
        storage: "default",
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(!out.contains("<script>alert(1)"), "raw payload");
    assert!(out.contains(&format!("<option value=\"{ESCAPED}\">{ESCAPED}</option>")));
}

#[test]
fn new_model_name_error_is_wired_to_its_field_like_the_other_forms() {
    let form = NewModelForm {
        name_error: Some("Name is already taken."),
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(out.contains("aria-invalid=\"true\""));
    assert!(out.contains("aria-describedby=\"name-error\""));
    assert!(out.contains("id=\"name-error\""));
    assert!(out.contains("Name is already taken."));
    assert!(out.contains("Correct the fields marked below."));
}

#[test]
fn new_model_form_error_is_a_critical_banner_without_the_summary() {
    let form = NewModelForm {
        form_error: Some("Your session expired. Reload the page."),
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(out.contains("role=\"alert\""));
    assert!(out.contains("Your session expired. Reload the page."));
    assert!(!out.contains("Correct the fields marked below."));
}

#[test]
fn new_model_escapes_every_user_supplied_value() {
    let form = NewModelForm {
        namespace: PAYLOAD,
        owners: &[],
        owner: PAYLOAD,
        name: PAYLOAD,
        visibility: "public",
        storages: &[PAYLOAD, "archive"],
        storage: PAYLOAD,
        csrf: "c",
        name_error: Some(PAYLOAD),
        form_error: Some(PAYLOAD),
    };
    let hostile = Viewer {
        handle: PAYLOAD,
        ..viewer()
    };
    let out = new_model_page(&hostile, &form).into_string();
    assert_model_rules(&out);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn owner_select_escapes_every_namespace_it_lists() {
    let form = NewModelForm {
        owners: &[PAYLOAD, "ada"],
        owner: PAYLOAD,
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert_model_rules(&out);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(&format!(
        "<option value=\"{ESCAPED}\" selected>{ESCAPED}</option>"
    )));
}

#[test]
fn owner_select_offers_every_namespace_with_the_chosen_one_selected() {
    let form = NewModelForm {
        owners: &["ada", "research"],
        owner: "research",
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(out.contains("<select class=\"input\" id=\"owner\" name=\"owner\""));
    assert!(out.contains("<label for=\"owner\">Namespace</label>"));
    assert!(out.contains("<option value=\"ada\">ada</option>"));
    assert!(out.contains("<option value=\"research\" selected>research</option>"));
    assert!(!out.contains("id=\"namespace\""));
}

#[test]
fn a_single_owner_stays_the_read_only_namespace() {
    let form = NewModelForm {
        owners: &["ada"],
        owner: "ada",
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert!(out.contains("id=\"namespace\" type=\"text\" value=\"ada\" readonly"));
    assert!(!out.contains("name=\"owner\""));
}

#[test]
fn the_new_model_form_has_csrf_and_labels_on_every_field() {
    let form = NewModelForm {
        owners: &["ada", "research"],
        name_error: Some("Name is already taken."),
        ..blank_form()
    };
    let out = new_model_page(&viewer(), &form).into_string();
    assert_csrf_in_every_form(&out, "csrf-abc");
    assert_every_field_labelled(&out);
}

#[test]
fn empty_model_shows_a_blank_slate_with_the_push_command_when_pushable() {
    let empty = ModelHeader {
        head: None,
        ..header()
    };
    let out = model_files_page(Some(&viewer()), &empty, &[]).into_string();
    assert!(out.contains("This model is empty"));
    assert!(out.contains("kipu push ./my-model --to ada/weights"));
    assert!(!out.contains("<table"));
    assert!(!out.contains("Use this model"));
}

#[test]
fn empty_model_without_push_rights_has_no_command() {
    let empty = ModelHeader {
        head: None,
        can_push: false,
        can_admin: false,
        ..header()
    };
    let out = model_files_page(None, &empty, &[]).into_string();
    assert!(out.contains("This model is empty"));
    assert!(out.contains("Nothing has been pushed to this model yet."));
    assert!(!out.contains("kipu push"));
}

#[test]
fn one_file_shows_its_row_download_and_both_commands() {
    let files = [row("data.bin", Some(DOWNLOAD))];
    let out = model_files_page(Some(&viewer()), &header(), &files).into_string();
    assert!(out.contains("data.bin"));
    assert!(out.contains(&format!("title=\"blake3:{DIGEST}\"")));
    assert!(out.contains("1.5 KB"));
    assert!(out.contains("aria-label=\"Download data.bin\""));
    assert!(out.contains(&format!("href=\"{DOWNLOAD}\"")));
    assert!(out.contains("Download</span></th>"));
    assert!(out.contains("kipu pull ada/weights"));
    assert!(out.contains("export KIPU_ENDPOINT=https://kipu.example"));
}

#[test]
fn head_revision_is_linked_by_its_short_id() {
    let files = [row("data.bin", Some(DOWNLOAD))];
    let out = model_files_page(Some(&viewer()), &header(), &files).into_string();
    assert!(out.contains(&format!(
        "href=\"/models/ada/weights/revisions/{REVISION}\""
    )));
    assert!(out.contains(&format!("<code>{SHORT}</code>")));
    assert!(!out.contains(&format!("<code>{REVISION}</code>")));
}

#[test]
fn many_files_each_get_a_row_and_a_named_download() {
    let files = [
        row("a.bin", Some("/d/a")),
        row("dir/b.bin", Some("/d/b")),
        FileRow {
            size: 3 * 1024 * 1024 * 1024,
            ..row("c.bin", Some("/d/c"))
        },
    ];
    let out = model_files_page(Some(&viewer()), &header(), &files).into_string();
    assert_eq!(out.matches("<th scope=\"row\" title=\"blake3:").count(), 3);
    assert_eq!(out.matches("aria-label=\"Download ").count(), 3);
    assert!(out.contains("3.0 GB"));
    assert!(out.contains("dir/b.bin"));
}

#[test]
fn executable_files_are_marked_as_such() {
    let files = [FileRow {
        executable: true,
        ..row("run.sh", Some("/d/run"))
    }];
    let out = model_files_page(Some(&viewer()), &header(), &files).into_string();
    assert!(out.contains("(executable)"));
}

#[test]
fn view_only_rows_show_no_download_link_and_no_curl_line() {
    let view_only = ModelHeader {
        visibility: Visibility::ViewOnly,
        ..header()
    };
    let files = [row("a.bin", None), row("b.bin", None)];
    let out = model_files_page(Some(&viewer()), &view_only, &files).into_string();
    assert!(!out.contains("aria-label=\"Download"));
    assert!(!out.contains("Download</span></th>"));
    assert!(!out.contains("class=\"btn btn-default btn-icon\""));
    assert!(!out.contains("curl"));
    assert!(out.contains("File downloads are disabled for this model"));
    assert!(out.contains("a.bin") && out.contains("b.bin"));
}

#[test]
fn view_only_note_is_absent_for_other_visibilities() {
    let files = [row("a.bin", Some(DOWNLOAD))];
    let out = model_files_page(Some(&viewer()), &header(), &files).into_string();
    assert!(!out.contains("File downloads are disabled"));
}

#[test]
fn a_pinned_revision_is_carried_by_the_pull_command_and_the_tab_links() {
    let pinned = ModelHeader {
        branch: "feature/x",
        pinned: true,
        ..header()
    };
    let out = model_files_page(Some(&viewer()), &pinned, &[row("a.bin", None)]).into_string();
    assert!(out.contains("kipu pull ada/weights@feature/x"));
    assert!(out.contains("href=\"/models/ada/weights/files?revision=feature%2Fx\""));
}

#[test]
fn the_revision_menu_lists_branches_and_tags_and_marks_the_current_one() {
    let refs = [
        RefLink {
            name: "main",
            is_tag: false,
        },
        RefLink {
            name: "dev",
            is_tag: false,
        },
        RefLink {
            name: "v1",
            is_tag: true,
        },
    ];
    let with_refs = ModelHeader {
        refs: &refs,
        ..header()
    };
    let out = model_files_page(None, &with_refs, &[row("a.bin", None)]).into_string();
    assert!(out.contains("Branches") && out.contains("Tags"));
    assert!(out.contains("href=\"/models/ada/weights/files?revision=dev\""));
    assert!(out.contains("href=\"/models/ada/weights/files?revision=v1\""));
    assert!(out.contains("aria-current=\"true\">main"));
    let plain = model_files_page(None, &header(), &[row("a.bin", None)]).into_string();
    assert!(plain.contains("menu-static") && !plain.contains("Branches"));
}

#[test]
fn tab_counters_show_when_the_counts_are_known() {
    let counted = ModelHeader {
        file_count: Some(12),
        revision_count: Some(3),
        ..header()
    };
    let out = model_files_page(None, &counted, &[row("a.bin", None)]).into_string();
    assert!(out.contains("<span class=\"counter\">12</span>"));
    assert!(out.contains("<span class=\"counter\">3</span>"));
    assert!(!model_files_page(None, &header(), &[])
        .into_string()
        .contains("counter"));
}

#[test]
fn files_page_escapes_paths_messages_and_download_addresses() {
    let hostile = FileRow {
        last_message: PAYLOAD,
        ..row(PAYLOAD, Some("/a\"><b>x"))
    };
    let out = model_files_page(Some(&viewer()), &header(), &[hostile]).into_string();
    assert_model_rules(&out);
    assert!(!out.contains("<script>alert(1)"));
    assert!(!out.contains("<b>x"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn revision_with_no_files_says_so_instead_of_an_empty_table() {
    let out = model_files_page(Some(&viewer()), &header(), &[]).into_string();
    assert!(out.contains("This revision has no files."));
    assert!(!out.contains("This model is empty"));
    assert!(!out.contains("<table"));
}

#[test]
fn files_tab_is_marked_on_the_files_page_and_history_is_not() {
    let out = model_files_page(Some(&viewer()), &header(), &[row("a", None)]).into_string();
    assert!(out.contains("<a href=\"/models/ada/weights/files\" aria-current=\"page\">Files</a>"));
    assert!(out.contains("<a href=\"/models/ada/weights/commits\">History</a>"));
    assert!(out.contains("<a href=\"/models/ada/weights\">Model card</a>"));
}

#[test]
fn pinned_header_carries_the_revision_on_card_and_files_tabs_only() {
    let pinned = ModelHeader {
        branch: "feature/x",
        pinned: true,
        ..header()
    };
    let out = model_files_page(Some(&viewer()), &pinned, &[row("a", None)]).into_string();
    assert!(
        out.contains("href=\"/models/ada/weights?revision=feature%2Fx\""),
        "{out}"
    );
    assert!(
        out.contains("href=\"/models/ada/weights/files?revision=feature%2Fx\""),
        "{out}"
    );
    assert!(
        out.contains("<a href=\"/models/ada/weights/commits\">History</a>"),
        "{out}"
    );
}

#[test]
fn unpinned_header_has_plain_tab_links() {
    let out = model_files_page(Some(&viewer()), &header(), &[row("a", None)]).into_string();
    assert!(!out.contains("?revision="), "{out}");
}

#[test]
fn model_card_tab_is_marked_only_on_its_own_page() {
    let out = model_commits_page(Some(&viewer()), &header(), &[], None).into_string();
    assert!(
        out.contains("<a href=\"/models/ada/weights\">Model card</a>"),
        "{out}"
    );
    assert!(!out.contains("aria-current=\"page\">Model card"), "{out}");
}

#[test]
fn model_header_shows_breadcrumb_title_and_visibility_badge() {
    let out = model_files_page(Some(&viewer()), &header(), &[row("a", None)]).into_string();
    assert!(out.contains("<a href=\"/models/ada\">ada</a>"));
    assert!(out.contains("<span aria-current=\"page\">weights</span>"));
    assert!(out.contains("<h1 class=\"page-title\">weights</h1>"));
    assert!(out.contains("badge-public"));
    assert!(out.contains("aria-label=\"Model sections\""));
}

#[test]
fn anonymous_model_pages_offer_sign_in_and_no_account_links() {
    let out = model_files_page(None, &header(), &[row("a", None)]).into_string();
    assert!(out.contains("href=\"/login\""));
    assert!(!out.contains("action=\"/logout\""));
}

#[test]
fn signed_in_model_pages_offer_sign_out() {
    let out = model_files_page(Some(&viewer()), &header(), &[row("a", None)]).into_string();
    assert!(out.contains("action=\"/logout\""));
    assert!(!out.contains("href=\"/login\""));
}

#[test]
fn commits_page_lists_each_commit_with_a_short_id_link() {
    let commits = [
        commit("first commit", "/models/ada/weights/revisions/one"),
        commit("second commit", "/models/ada/weights/revisions/two"),
    ];
    let out = model_commits_page(Some(&viewer()), &header(), &commits, None).into_string();
    assert_eq!(out.matches("class=\"model-row\"").count(), 2);
    assert!(out.contains("first commit"));
    assert!(out.contains("second commit"));
    assert!(out.contains("<a class=\"mono\" href=\"/models/ada/weights/revisions/one\">"));
    assert!(out.contains(SHORT));
    assert!(out.contains("16 Dec 2026") && out.contains("datetime=\"2026-12-16T09:00:00Z\""));
}

#[test]
fn commits_page_offers_older_commits_only_when_there_is_a_next_page() {
    let commits = [commit("first commit", "/r")];
    let with = model_commits_page(
        Some(&viewer()),
        &header(),
        &commits,
        Some("/models/ada/weights/commits?cursor=abc"),
    )
    .into_string();
    assert!(with.contains("<a href=\"/models/ada/weights/commits?cursor=abc\">Older commits</a>"));
    let without = model_commits_page(Some(&viewer()), &header(), &commits, None).into_string();
    assert!(!without.contains("Older commits"));
}

#[test]
fn commits_page_is_a_blank_slate_when_empty_and_marks_history() {
    let out = model_commits_page(Some(&viewer()), &header(), &[], None).into_string();
    assert!(out.contains("No commits yet"));
    assert!(!out.contains("model-list"));
    assert!(
        out.contains("<a href=\"/models/ada/weights/commits\" aria-current=\"page\">History</a>")
    );
    assert!(out.contains("<a href=\"/models/ada/weights/files\">Files</a>"));
}

#[test]
fn commit_summary_is_the_first_line_of_the_message() {
    let commits = [commit("Subject line\n\nBody text here", "/r")];
    let out = model_commits_page(Some(&viewer()), &header(), &commits, None).into_string();
    assert!(out.contains("Subject line"));
    assert!(!out.contains("Body text here"));
}

#[test]
fn commits_page_escapes_messages_and_authors() {
    let hostile = CommitRow {
        author: PAYLOAD,
        ..commit(PAYLOAD, "/r")
    };
    let out =
        model_commits_page(Some(&viewer()), &header(), &[hostile], Some(PAYLOAD)).into_string();
    assert_model_rules(&out);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn revision_page_titles_with_the_message_and_shows_meta_and_files() {
    let files = [row("data.bin", Some(DOWNLOAD))];
    let out = revision_page(
        Some(&viewer()),
        &header(),
        &commit("Add weights", "/r"),
        &files,
        &NO_TRUST,
    )
    .into_string();
    assert!(out.contains("<h1 class=\"page-title\">Add weights</h1>"));
    assert!(out.contains("<dt>Author</dt>"));
    assert!(out.contains("<dd>ada</dd>"));
    assert!(out.contains("<dt>Time</dt>"));
    assert!(out.contains(&format!("<dd><code>{REVISION}</code></dd>")));
    assert!(out.contains("data.bin"));
    assert!(
        out.contains("<a href=\"/models/ada/weights/commits\" aria-current=\"page\">History</a>")
    );
    assert!(out.contains("<a href=\"/models/ada/weights/files\">Files</a>"));
}

#[test]
fn revision_page_with_no_message_titles_with_a_dash() {
    let out = revision_page(
        Some(&viewer()),
        &header(),
        &commit("", "/r"),
        &[],
        &NO_TRUST,
    )
    .into_string();
    assert!(out.contains("<h1 class=\"page-title\">-</h1>"));
    assert!(out.contains("This revision has no files."));
}

#[test]
fn revision_page_shows_the_view_only_note_and_no_downloads() {
    let view_only = ModelHeader {
        visibility: Visibility::ViewOnly,
        ..header()
    };
    let files = [row("data.bin", None)];
    let out = revision_page(None, &view_only, &commit("m", "/r"), &files, &NO_TRUST).into_string();
    assert!(out.contains("File downloads are disabled for this model"));
    assert!(!out.contains("aria-label=\"Download"));
}

#[test]
fn revision_page_escapes_its_commit_and_files() {
    let hostile = CommitRow {
        author: PAYLOAD,
        at: PAYLOAD,
        ..commit(PAYLOAD, "/r")
    };
    let files = [row(PAYLOAD, Some("/d"))];
    let out = revision_page(Some(&viewer()), &header(), &hostile, &files, &NO_TRUST).into_string();
    assert_model_rules(&out);
    assert!(!out.contains("<script>alert(1)"));
    assert!(out.contains(ESCAPED));
}

#[test]
fn human_size_covers_the_boundaries_and_large_values() {
    let cases: [(u64, &str); 12] = [
        (0, "0 B"),
        (1, "1 B"),
        (1023, "1023 B"),
        (1024, "1.0 KB"),
        (1536, "1.5 KB"),
        (1_048_575, "1023.9 KB"),
        (1_048_576, "1.0 MB"),
        (4_831_838_208, "4.5 GB"),
        (1 << 40, "1.0 TB"),
        ((1 << 40) + (1 << 39), "1.5 TB"),
        (1 << 50, "1.0 PB"),
        (u64::MAX, "15.9 EB"),
    ];
    for (bytes, expected) in cases {
        assert_eq!(human_size(bytes), expected, "bytes = {bytes}");
    }
}

#[test]
fn short_revision_keeps_the_algorithm_and_twelve_hex_characters() {
    assert_eq!(short_revision(REVISION), SHORT);
    assert_eq!(short_revision("sha256:ff"), "sha256:ff");
    assert_eq!(short_revision("abcdefghijklmnop"), "abcdefghijkl");
    assert_eq!(short_revision(""), "");
}

#[test]
fn encode_segment_keeps_unreserved_characters_and_escapes_the_rest() {
    assert_eq!(encode_segment("a-b_c.d~9"), "a-b_c.d~9");
    assert_eq!(encode_segment("a b/c"), "a%20b%2Fc");
    assert_eq!(encode_segment("é"), "%C3%A9");
    assert_eq!(encode_segment("%"), "%25");
}

#[test]
fn dash_stands_for_unknown_text() {
    assert_eq!(dash_if_empty(""), "-");
    assert_eq!(dash_if_empty("x"), "x");
    assert_eq!(summary_line("\n\nbody"), "-");
    assert_eq!(summary_line("subject\nbody"), "subject");
}

#[test]
fn the_model_head_carries_an_owner_path_only_on_the_name_title() {
    let out = model_files_page(None, &header(), &[row("a.bin", None)]).into_string();
    assert!(out.contains("class=\"model-path\""));
    assert!(out.contains("<a href=\"/models/ada\">ada</a>"));
    let revision = revision_page(
        None,
        &header(),
        &commit("A commit message", "/r"),
        &[],
        &NO_TRUST,
    )
    .into_string();
    assert!(
        !revision.contains("model-path"),
        "a commit title is not the model name"
    );
}

#[test]
fn a_purged_file_says_so_instead_of_offering_a_download() {
    let files = [FileRow {
        purged: true,
        ..row("gone.bin", Some("/d/gone"))
    }];
    let out = model_files_page(Some(&viewer()), &header(), &files).into_string();
    assert!(out.contains("Purged"));
    assert!(!out.contains("aria-label=\"Download gone.bin\""));
}

#[test]
fn commit_list_and_revision_show_the_signature_state() {
    let signed = CommitRow {
        signature: Some(kipu_core::signing::SignatureState::Invalid),
        ..commit("Add weights", "/r")
    };
    let out = model_commits_page(Some(&viewer()), &header(), &[signed], None).into_string();
    assert!(out.contains("<span>Invalid signature</span>"), "{out}");
    let out = revision_page(
        Some(&viewer()),
        &header(),
        &commit("A", "/r"),
        &[],
        &NO_TRUST,
    )
    .into_string();
    assert!(out.contains("<dt>Signature</dt>"), "{out}");
    assert!(out.contains("<span>Unsigned</span>"), "{out}");
}
