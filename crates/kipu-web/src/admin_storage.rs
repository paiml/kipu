// SPDX-License-Identifier: Apache-2.0
//! The Storage tab of the administration pages: one row per storage backend with its state,
//! its totals and the models that use it. The page is a pure function over plain view structs,
//! so this crate never contacts a backend itself.

use maud::{html, Markup};

use crate::admin::{admin_page, AdminTab};
use crate::components::blank_slate;
use crate::icons;
use crate::layout::Viewer;
use crate::models::human_size;

/// What the server found out about one backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendState<'a> {
    /// The backend answered and this server can read it.
    Available,
    /// The backend did not answer; the reason is a short sentence for the operator.
    Unavailable(&'a str),
    /// The database knows the backend but the configuration does not name it.
    NotConfigured,
}

/// One storage backend as the Storage tab lists it.
#[derive(Debug, Clone, Copy)]
pub struct BackendRow<'a> {
    /// Name used in the configuration and by repositories.
    pub name: &'a str,
    /// Kind of backend, such as `local` or `s3`.
    pub kind: &'a str,
    /// Where the bytes live: an endpoint and bucket, or a directory. Never credentials.
    pub location: &'a str,
    /// Probe result, or that the backend is not in the configuration.
    pub state: BackendState<'a>,
    /// Stored files on this backend.
    pub files: u64,
    /// Bytes stored on this backend.
    pub bytes: u64,
    /// Repositories that store their files here.
    pub models: u64,
}

/// The Storage tab: a captioned table of backends, or a blank slate when there are none.
#[must_use]
pub fn storage_page(viewer: &Viewer<'_>, rows: &[BackendRow<'_>]) -> Markup {
    let body = html! {
        p class="muted" { "Where the files of each model are kept. Status is checked when the page loads." }
        @if rows.is_empty() {
            (blank_slate(
                &icons::info(),
                "No storage backends",
                "Backends named in the server configuration will be listed here.",
                &html! {},
            ))
        } @else {
            (backend_table(rows))
        }
    };
    admin_page(viewer, AdminTab::Storage, "Storage", &body)
}

/// The backend table in a scrollable wrapper that can take keyboard focus.
fn backend_table(rows: &[BackendRow<'_>]) -> Markup {
    html! {
        div class="table-wrap" role="region" aria-label="Storage backends" tabindex="0" {
            table class="storage-table" {
                caption { "Storage backends" }
                thead {
                    tr {
                        th scope="col" { "Name" }
                        th scope="col" { "Kind" }
                        th scope="col" { "Location" }
                        th scope="col" { "Status" }
                        th scope="col" class="num" { "Files" }
                        th scope="col" class="num" { "Size" }
                        th scope="col" class="num" { "Models" }
                    }
                }
                tbody {
                    @for row in rows {
                        (backend_row(row))
                    }
                }
            }
        }
    }
}

/// One backend row. The status is text with an icon, so it never relies on colour alone.
fn backend_row(row: &BackendRow<'_>) -> Markup {
    html! {
        tr {
            th scope="row" { (row.name) }
            td { (row.kind) }
            td class="mono" { (row.location) }
            td { (status_badge(&row.state)) }
            td class="num" { (row.files) }
            td class="num" { (human_size(row.bytes)) }
            td class="num" { (row.models) }
        }
    }
}

/// Icon and text for a backend state.
fn status_badge(state: &BackendState<'_>) -> Markup {
    let (icon, text) = match state {
        BackendState::Available => (icons::check(), "Available".to_owned()),
        BackendState::Unavailable(reason) => (icons::warning(), format!("Unavailable: {reason}")),
        BackendState::NotConfigured => (icons::info(), "Not configured".to_owned()),
    };
    html! {
        span class="badge" {
            (icon)
            span { (text) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::tests::{admin, ESCAPED, PAYLOAD};
    use crate::layout::assert_document_rules;

    fn local(state: BackendState<'static>) -> BackendRow<'static> {
        BackendRow {
            name: "default",
            kind: "local",
            location: "/var/lib/kipu/blobs",
            state,
            files: 7,
            bytes: 3 * 1024,
            models: 2,
        }
    }

    /// Removes the scheme of the endpoint so the shared rules, which refuse any http or https
    /// text, can run on a page that prints a location.
    fn without_scheme(html: &str) -> String {
        html.replace("https://", "").replace("http://", "")
    }

    #[test]
    fn the_storage_tab_is_open_and_the_page_follows_the_shared_rules() {
        let out = storage_page(&admin(), &[local(BackendState::Available)]).into_string();
        assert!(out.contains("<title>Storage - Administration - Kipu</title>"));
        assert!(out.contains("href=\"/admin/storage\" aria-current=\"page\""));
        assert_document_rules(&out);
    }

    #[test]
    fn each_backend_shows_its_kind_location_totals_and_models() {
        let out = storage_page(&admin(), &[local(BackendState::Available)]).into_string();
        assert!(out.contains("<caption>Storage backends</caption>"));
        assert!(out.contains("/var/lib/kipu/blobs"));
        assert!(out.contains("<td class=\"num\">3.0 KB</td>"), "size");
        assert!(out.contains("<td class=\"num\">7</td>"), "files");
        assert!(out.contains("<td class=\"num\">2</td>"), "models");
        assert!(out.contains("<td class=\"mono\">/var/lib/kipu/blobs</td>"));
    }

    #[test]
    fn every_state_is_shown_as_text_and_not_by_colour_alone() {
        let available = storage_page(&admin(), &[local(BackendState::Available)]).into_string();
        assert!(available.contains("<span>Available</span>"));
        let down = storage_page(
            &admin(),
            &[local(BackendState::Unavailable("connection refused"))],
        )
        .into_string();
        assert!(down.contains("<span>Unavailable: connection refused</span>"));
        let orphan = storage_page(&admin(), &[local(BackendState::NotConfigured)]).into_string();
        assert!(orphan.contains("<span>Not configured</span>"));
        for out in [available, down, orphan] {
            assert!(out.contains("<svg"), "each status carries an icon");
        }
    }

    #[test]
    fn an_empty_list_shows_a_blank_slate_and_no_table() {
        let out = storage_page(&admin(), &[]).into_string();
        assert!(out.contains("No storage backends"));
        assert!(!out.contains("<table"));
    }

    #[test]
    fn names_locations_and_reasons_are_escaped() {
        let row = BackendRow {
            name: PAYLOAD,
            kind: PAYLOAD,
            location: PAYLOAD,
            state: BackendState::Unavailable(PAYLOAD),
            files: 0,
            bytes: 0,
            models: 0,
        };
        let out = storage_page(&admin(), &[row]).into_string();
        assert!(!out.contains("<script>alert(1)"), "raw payload");
        assert!(out.contains(ESCAPED));
    }

    #[test]
    fn an_s3_location_is_printed_without_any_credential_field() {
        let row = BackendRow {
            name: "archive",
            kind: "s3",
            location: "https://s3.example.internal/models/prefix/",
            state: BackendState::Available,
            files: 1,
            bytes: 1,
            models: 1,
        };
        let out = storage_page(&admin(), &[row]).into_string();
        assert!(out.contains("s3.example.internal/models/prefix/"));
        assert!(!out.contains("secret"));
        assert!(!out.contains("access_key"));
        assert_document_rules(&without_scheme(&out));
    }
}
