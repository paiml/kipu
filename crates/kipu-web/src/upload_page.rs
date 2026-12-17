// SPDX-License-Identifier: Apache-2.0
//! The browser uploader page: a drop zone, the list of files with their progress, and the commit
//! form. The page itself only holds the markup and the data the script needs; `uploader.js` and
//! the WebAssembly module do the work. Everything the script reads comes from `data-` attributes
//! written here, so the page needs no inline script.

use maud::{html, Markup};

use crate::components::{banner, BannerKind};
use crate::layout::{page_for, Viewer};
use crate::model_chrome::{model_header, Section};
use crate::models::{full_name, model_path, ModelHeader};

/// Default commit message offered in the form.
const DEFAULT_MESSAGE: &str = "Add files via upload";

/// The upload page of a model. `viewer` must be signed in: its CSRF value goes to the script.
#[must_use]
pub fn upload_page(viewer: &Viewer<'_>, header: &ModelHeader<'_>, default_branch: &str) -> Markup {
    let base = model_path(header);
    let api = format!("/api/v1/models/{}", full_name(header));
    let files = format!("{base}/files");
    page_for(
        Some(viewer),
        &format!("Upload to {}", full_name(header)),
        html! {
            (model_header(header, header.name, Section::Files))
            div id="uploader" class="uploader" data-api=(api) data-csrf=(viewer.csrf)
                data-wasm="/static/uploader.wasm" data-files=(files) data-default-branch=(default_branch) {
                noscript {
                    (banner(
                        BannerKind::Warning,
                        "The uploader needs JavaScript. Use kipu push from the command line instead.",
                    ))
                }
                (dropzone())
                ul id="upload-list" class="upload-list" aria-live="polite" {}
                (commit_form(default_branch))
                p id="upload-status" class="upload-status" role="status" {}
            }
            script src="/static/uploader.js" defer {}
        },
    )
}

/// The drop target, with buttons that open the file and folder pickers.
fn dropzone() -> Markup {
    html! {
        div id="dropzone" class="dropzone" tabindex="0" role="group"
            aria-label="Drop files or a folder here" {
            p class="dropzone-title" { "Drag files or a folder here" }
            p class="muted" { "or" }
            div class="dropzone-actions" {
                button type="button" id="pick-files" class="btn btn-default" { "Choose files" }
                button type="button" id="pick-folder" class="btn btn-default" { "Choose a folder" }
            }
            input type="file" id="file-input" class="visually-hidden" multiple tabindex="-1" aria-hidden="true";
            input type="file" id="dir-input" class="visually-hidden" webkitdirectory tabindex="-1" aria-hidden="true";
        }
    }
}

/// The commit message and branch, and the button that stays disabled until every file is uploaded.
fn commit_form(default_branch: &str) -> Markup {
    html! {
        form id="commit-form" class="commit-form" novalidate {
            div class="field" {
                label for="commit-message" { "Commit message" }
                textarea id="commit-message" name="message" rows="3" maxlength="2000" { (DEFAULT_MESSAGE) }
            }
            div class="field" {
                label for="commit-branch" { "Branch" }
                input type="text" id="commit-branch" name="branch" value=(default_branch)
                    autocomplete="off" spellcheck="false";
            }
            button type="submit" id="commit-button" class="btn btn-primary" disabled { "Commit changes" }
        }
    }
}

#[cfg(test)]
#[path = "upload_page_tests.rs"]
mod upload_page_tests;
