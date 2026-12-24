// SPDX-License-Identifier: Apache-2.0
//! Model pages: the new-model form and the files, history and revision views of one model
//! repository. Each page is a pure function over plain view structs, so this crate never reads
//! repository data itself.

use kipu_core::signing::SignatureState;
use kipu_core::{urls, Visibility};
use maud::{html, Markup};

use crate::components::{
    banner, blank_slate, box_panel, command_snippet, hidden_input, page_title, select_field,
    submit_button, text_field, BannerKind, ButtonVariant, Field, SelectField,
};
use crate::dates::time_text;
use crate::icons;
use crate::layout::{page_for, Viewer};
use crate::model_chrome::{model_header, Section};
use crate::trust::{revision_trust, signature_badge, RevisionTrust};

/// Visibility choices of the new-model form, as `(keyword, label)` pairs.
const CREATE_CHOICES: [(&str, &str); 3] = [
    ("public", "Public"),
    ("internal", "Internal"),
    ("private", "Private"),
];

/// Byte size of each unit `human_size` can print, smallest first, with its label.
const SIZE_UNITS: [(u64, &str); 6] = [
    (1 << 10, "KB"),
    (1 << 20, "MB"),
    (1 << 30, "GB"),
    (1 << 40, "TB"),
    (1 << 50, "PB"),
    (1 << 60, "EB"),
];

/// Hex characters kept from a revision id in its short form.
const SHORT_HEX_LEN: usize = 12;

/// Upper-case hexadecimal digits, used to percent-encode bytes.
const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

/// Values and messages for the new-model form.
#[derive(Debug, Clone, Copy)]
pub struct NewModelForm<'a> {
    /// The signed-in handle. Shown as the namespace when `owner` is empty.
    pub namespace: &'a str,
    /// Namespaces the person may create in, their own first. With more than one, the form shows
    /// a select named `owner`.
    pub owners: &'a [&'a str],
    /// Namespace the model is created in, selected in the form.
    pub owner: &'a str,
    /// Model name to put back in the field.
    pub name: &'a str,
    /// Selected visibility keyword: `public`, `internal` or `private`.
    pub visibility: &'a str,
    /// Storage backends the viewer may choose from. The storage select appears only when there
    /// is more than one.
    pub storages: &'a [&'a str],
    /// Selected storage backend name, one of `storages`.
    pub storage: &'a str,
    /// CSRF value for the hidden field.
    pub csrf: &'a str,
    /// Message for the name field, when the name was refused.
    pub name_error: Option<&'a str>,
    /// Form-level message, shown as a banner.
    pub form_error: Option<&'a str>,
}

/// The model a page is about, with what its header and setup block need.
#[derive(Debug, Clone, Copy)]
pub struct ModelHeader<'a> {
    /// Owning namespace.
    pub namespace: &'a str,
    /// Repository name.
    pub name: &'a str,
    /// Visibility, shown as a badge and used for the view-only note.
    pub visibility: Visibility,
    /// Branch or revision being shown.
    pub branch: &'a str,
    /// Prefixed revision id of what is shown; `None` for an empty model.
    pub head: Option<&'a str>,
    /// Public address of the server, used in the download command.
    pub base_url: &'a str,
    /// Whether the viewer may push, which decides if the empty state shows a push command.
    pub can_push: bool,
    /// Whether the viewer may change settings, which adds the Settings tab.
    pub can_admin: bool,
    /// Whether the page shows a pinned revision, which the card and files tabs then carry along.
    pub pinned: bool,
    /// Branches and tags offered by the revision menu, branches first.
    pub refs: &'a [RefLink<'a>],
    /// Number of files at the revision shown, for the Files tab counter.
    pub file_count: Option<usize>,
    /// Number of revisions in the repository, for the History tab counter.
    pub revision_count: Option<u64>,
}

/// A branch or tag that the revision menu links to.
#[derive(Debug, Clone, Copy)]
pub struct RefLink<'a> {
    /// Short name, without `refs/heads/` or `refs/tags/`.
    pub name: &'a str,
    /// Whether it is a tag rather than a branch.
    pub is_tag: bool,
}

/// One file of a revision.
#[derive(Debug, Clone, Copy)]
pub struct FileRow<'a> {
    /// Repository path of the file.
    pub path: &'a str,
    /// Size in bytes.
    pub size: u64,
    /// Whether the file carries an execute bit.
    pub executable: bool,
    /// BLAKE3 digest as bare hex.
    pub blake3: &'a str,
    /// Message of the last commit that touched the file; empty when unknown.
    pub last_message: &'a str,
    /// RFC 3339 time of that commit; empty when unknown.
    pub updated: &'a str,
    /// Download address; `None` hides the download button.
    pub download_href: Option<&'a str>,
    /// Whether an administrator purged the bytes; the row says so instead of offering a download.
    pub purged: bool,
}

/// One commit of a branch, or the revision a revision page shows.
#[derive(Debug, Clone, Copy)]
pub struct CommitRow<'a> {
    /// Prefixed revision id.
    pub revision: &'a str,
    /// Commit message.
    pub message: &'a str,
    /// Author handle or account id.
    pub author: &'a str,
    /// RFC 3339 time of the commit.
    pub at: &'a str,
    /// Address of the revision page.
    pub href: &'a str,
    /// Summary of the signatures of the revision; `None` when it is unsigned.
    pub signature: Option<SignatureState>,
}

/// New-model page: the read-only namespace, the name and visibility fields, and a submit
/// button. Posts to `/new`.
#[must_use]
pub fn new_model_page(viewer: &Viewer<'_>, form: &NewModelForm<'_>) -> Markup {
    page_for(
        Some(viewer),
        "New model",
        html! {
            (page_title("New model"))
            (new_model_notices(form))
            (box_panel("Details", &new_model_form(form)))
        },
    )
}

/// Summary and form-level banners for the new-model form. A name error gets the same summary
/// banner the account forms show.
fn new_model_notices(form: &NewModelForm<'_>) -> Markup {
    html! {
        @if form.name_error.is_some() {
            (banner(BannerKind::Critical, "Correct the fields marked below."))
        }
        @if let Some(message) = form.form_error {
            (banner(BannerKind::Critical, message))
        }
    }
}

/// The new-model form: hidden CSRF, the namespace, the name, the visibility and the button.
fn new_model_form(form: &NewModelForm<'_>) -> Markup {
    html! {
        form method="post" action="/models/new" {
            (hidden_input("csrf", form.csrf))
            (owner_field(form))
            (text_field(&name_field(form)))
            (visibility_field(form))
            @if form.storages.len() > 1 {
                (storage_field(form))
            }
            div class="form-actions" {
                (submit_button(ButtonVariant::Primary, "Create model"))
            }
        }
    }
}

/// The namespace choice: a select when the person may create in several namespaces, otherwise the
/// one namespace as read-only text.
fn owner_field(form: &NewModelForm<'_>) -> Markup {
    if form.owners.len() > 1 {
        let choices: Vec<(&str, &str)> = form.owners.iter().map(|owner| (*owner, *owner)).collect();
        select_field(&SelectField {
            id: "owner",
            label: "Namespace",
            name: "owner",
            options: &choices,
            selected: Some(form.owner),
            hint: Some("The model is created in the namespace you choose."),
            error: None,
        })
    } else {
        let shown = if form.owner.is_empty() {
            form.namespace
        } else {
            form.owner
        };
        namespace_field(shown)
    }
}

/// The namespace as a read-only input, labelled like the editable fields.
fn namespace_field(namespace: &str) -> Markup {
    html! {
        div class="field" {
            label for="namespace" { "Namespace" }
            input class="input" id="namespace" type="text" value=(namespace) readonly
                aria-describedby="namespace-hint";
            p class="field-hint" id="namespace-hint" {
                "Read-only. Models are created in your namespace."
            }
        }
    }
}

/// The name input, refilled with the submitted value and carrying its error.
fn name_field<'a>(form: &NewModelForm<'a>) -> Field<'a> {
    Field {
        value: Some(form.name),
        error: form.name_error,
        ..Field::new("name", "Name", "text", "off")
    }
}

/// The storage select, one option per backend, with the choice from the form selected.
fn storage_field(form: &NewModelForm<'_>) -> Markup {
    let options: Vec<(&str, &str)> = form.storages.iter().map(|name| (*name, *name)).collect();
    select_field(&SelectField {
        id: "storage",
        label: "Storage",
        name: "storage",
        options: &options,
        selected: Some(form.storage),
        hint: Some("Where the files of this model are kept. It cannot be changed later."),
        error: None,
    })
}

/// The visibility select, with the choice from the form selected.
fn visibility_field(form: &NewModelForm<'_>) -> Markup {
    select_field(&SelectField {
        id: "visibility",
        label: "Visibility",
        name: "visibility",
        options: &CREATE_CHOICES,
        selected: Some(form.visibility),
        hint: None,
        error: None,
    })
}

/// Files page: the head revision, the file table and the pull and download commands. A model
/// with no revision shows a blank slate instead.
#[must_use]
pub fn model_files_page(
    viewer: Option<&Viewer<'_>>,
    header: &ModelHeader<'_>,
    files: &[FileRow<'_>],
) -> Markup {
    page_for(
        viewer,
        &full_name(header),
        html! {
            (model_header(header, header.name, Section::Files))
            @if files.is_empty() && header.head.is_none() {
                (empty_model(header))
            } @else {
                (files_box(header, files))
            }
        },
    )
}

/// Blank slate for a model with no revision, with the push command when the viewer may push.
pub(crate) fn empty_model(header: &ModelHeader<'_>) -> Markup {
    let (text, action) = if header.can_push {
        (
            "Upload files in the browser or push them from the command line.",
            html! {
                a class="btn btn-primary" href=(format!("{}/upload", model_path(header))) { "Upload files" }
                (command_snippet(&format!("kipu push ./my-model --to {}", full_name(header))))
            },
        )
    } else {
        ("Nothing has been pushed to this model yet.", html! {})
    };
    blank_slate(&icons::info(), "This model is empty", text, &action)
}

/// The files box: a header strip with the head revision and totals, then the table.
fn files_box(header: &ModelHeader<'_>, files: &[FileRow<'_>]) -> Markup {
    let total: u64 = files.iter().map(|f| f.size).sum();
    html! {
        section class="box box-flush" aria-label="Files" {
            header class="box-header box-header-split" {
                (head_line(header))
                span class="box-header-end" {
                    span class="muted" {
                        (files.len()) " " (if files.len() == 1 { "file" } else { "files" })
                        " · " (human_size(total))
                    }
                    @if header.can_push {
                        a class="btn btn-default" href=(format!("{}/upload", model_path(header))) {
                            "Upload files"
                        }
                    }
                }
            }
            (files_body(header, files))
        }
    }
}

/// The view-only note, then the file table, or a line saying the revision has no files.
fn files_body(header: &ModelHeader<'_>, files: &[FileRow<'_>]) -> Markup {
    html! {
        @if header.visibility == Visibility::ViewOnly {
            div class="box-note" { (banner(BannerKind::Info, "File downloads are disabled for this model")) }
        }
        @if files.is_empty() {
            p class="muted box-note" { "This revision has no files." }
        } @else {
            (files_table(files))
        }
    }
}

/// Line naming the head revision by its short id, linked to its revision page.
fn head_line(header: &ModelHeader<'_>) -> Markup {
    html! {
        span {
            @if let Some(head) = header.head {
                span class="muted" { "Revision " }
                a href=(revision_href(header, head)) { code { (short_revision(head)) } }
            }
        }
    }
}

/// Table of files: name, last message, size and update date, and a download button per row. The
/// download column appears only when some row has a download address. A file's digest is its
/// row's tooltip rather than a line of its own.
fn files_table(files: &[FileRow<'_>]) -> Markup {
    let downloads = files
        .iter()
        .any(|file| file.download_href.is_some() || file.purged);
    html! {
        div class="table-wrap" {
            table class="file-table" aria-label="Files" {
                thead {
                    tr {
                        th scope="col" { "Name" }
                        th scope="col" class="col-secondary" { "Last commit message" }
                        th scope="col" class="num" { "Size" }
                        th scope="col" class="col-secondary num" { "Updated" }
                        @if downloads {
                            th scope="col" class="col-action" { span class="visually-hidden" { "Download" } }
                        }
                    }
                }
                tbody {
                    @for file in files {
                        (file_row(file, downloads))
                    }
                }
            }
        }
    }
}

/// One table row for a file. `downloads` says whether the table has a download column.
fn file_row(file: &FileRow<'_>, downloads: bool) -> Markup {
    let digest = format!("blake3:{}", file.blake3);
    html! {
        tr {
            th scope="row" title=(digest) {
                span class="file-name" {
                    (icons::file())
                    (file.path)
                    @if file.executable {
                        span class="muted" { " (executable)" }
                    }
                }
            }
            td class="col-secondary" { (dash_if_empty(file.last_message)) }
            td class="mono num" { (human_size(file.size)) }
            td class="col-secondary num" { (time_text(file.updated)) }
            @if downloads {
                td class="col-action" { (download_button(file)) }
            }
        }
    }
}

/// Download button for a file, named after the file. Empty when the file has no download.
fn download_button(file: &FileRow<'_>) -> Markup {
    let label = format!("Download {}", file.path);
    html! {
        @if file.purged {
            span class="muted" title="The bytes of this file were permanently removed." { "Purged" }
        } @else if let Some(href) = file.download_href {
            a class="btn btn-default btn-icon" href=(href) aria-label=(label) title="Download" {
                (icons::download())
            }
        }
    }
}

/// Commits page: the commit list, a blank slate when empty, and an older-commits link when
/// there is one.
#[must_use]
pub fn model_commits_page(
    viewer: Option<&Viewer<'_>>,
    header: &ModelHeader<'_>,
    commits: &[CommitRow<'_>],
    next_href: Option<&str>,
) -> Markup {
    page_for(
        viewer,
        &full_name(header),
        html! {
            (model_header(header, header.name, Section::History))
            @if commits.is_empty() {
                (blank_slate(
                    &icons::info(),
                    "No commits yet",
                    "Commits to this branch will be listed here.",
                    &html! {},
                ))
            } @else {
                (commit_list(commits))
            }
            @if let Some(next) = next_href {
                p { a href=(next) { "Older commits" } }
            }
        },
    )
}

/// Bordered list of commits, newest first as the server returns them.
fn commit_list(commits: &[CommitRow<'_>]) -> Markup {
    html! {
        ul class="model-list" {
            @for commit in commits {
                (commit_row(commit))
            }
        }
    }
}

/// One commit: its summary line, short id linked to the revision page, and author and time.
fn commit_row(commit: &CommitRow<'_>) -> Markup {
    html! {
        li class="model-row" {
            span class="model-name" { (summary_line(commit.message)) }
            a class="mono" href=(commit.href) { (short_revision(commit.revision)) }
            p class="model-summary" {
                (commit.author) " · " (time_text(commit.at))
            }
            p { (signature_badge(commit.signature)) }
        }
    }
}

/// Revision page: the commit message as the title, the author, time and full id, the signatures
/// and provenance, and the files of that revision.
#[must_use]
pub fn revision_page(
    viewer: Option<&Viewer<'_>>,
    header: &ModelHeader<'_>,
    commit: &CommitRow<'_>,
    files: &[FileRow<'_>],
    trust: &RevisionTrust<'_>,
) -> Markup {
    page_for(
        viewer,
        &full_name(header),
        html! {
            (model_header(header, summary_line(commit.message), Section::History))
            (revision_meta(commit))
            (revision_trust(trust))
            (files_box(header, files))
        },
    )
}

/// Author, time and full revision id of a commit.
fn revision_meta(commit: &CommitRow<'_>) -> Markup {
    html! {
        dl class="revision-meta" {
            dt { "Author" }
            dd { (commit.author) }
            dt { "Time" }
            dd { (time_text(commit.at)) }
            dt { "Revision" }
            dd { code { (commit.revision) } }
            dt { "Signature" }
            dd { (signature_badge(commit.signature)) }
        }
    }
}

/// `namespace/name`, the full name of a model.
pub(crate) fn full_name(header: &ModelHeader<'_>) -> String {
    format!("{}/{}", header.namespace, header.name)
}

/// Path of a model's page, `/models/{namespace}/{name}`.
pub(crate) fn model_path(header: &ModelHeader<'_>) -> String {
    urls::model_path(header.namespace, header.name)
}

/// Path of a revision page under a model.
fn revision_href(header: &ModelHeader<'_>, revision: &str) -> String {
    format!("{}/revisions/{revision}", model_path(header))
}

/// Short form of a prefixed revision id: its algorithm and the first twelve hex characters.
pub(crate) fn short_revision(revision: &str) -> String {
    match revision.split_once(':') {
        Some((algorithm, hex)) => format!("{algorithm}:{}", first_chars(hex, SHORT_HEX_LEN)),
        None => first_chars(revision, SHORT_HEX_LEN),
    }
}

/// The first `count` characters of `text`.
fn first_chars(text: &str, count: usize) -> String {
    text.chars().take(count).collect()
}

/// The first line of a commit message, or a dash when there is none.
fn summary_line(message: &str) -> &str {
    dash_if_empty(message.lines().next().unwrap_or_default())
}

/// The text, or a dash when it is empty and therefore unknown.
pub(crate) fn dash_if_empty(text: &str) -> &str {
    if text.is_empty() {
        "-"
    } else {
        text
    }
}

/// Size in binary units with one decimal above bytes, such as `1.5 KB`. Values below 1024 are
/// whole bytes. The decimal is truncated, so a value never rounds up into the next unit.
#[must_use]
pub fn human_size(bytes: u64) -> String {
    match SIZE_UNITS.iter().rev().find(|(unit, _)| bytes >= *unit) {
        None => format!("{bytes} B"),
        Some((unit, label)) => {
            let tenths = u128::from(bytes) * 10 / u128::from(*unit);
            format!("{}.{} {label}", tenths / 10, tenths % 10)
        }
    }
}

/// Percent-encodes one URL path segment or query value. Unreserved characters are kept as they are.
pub(crate) fn encode_segment(segment: &str) -> String {
    let mut encoded = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            encoded.push('%');
            encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
            encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0x0F)]));
        }
    }
    encoded
}

#[cfg(test)]
#[path = "models_tests.rs"]
pub(crate) mod models_tests;
