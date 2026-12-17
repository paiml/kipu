// SPDX-License-Identifier: Apache-2.0
//! The head of every model page: the breadcrumb, the title with its visibility badge, the
//! revision menu and "Use this model" menu on the right, and the tabs with their counters.

use kipu_core::urls;
use maud::{html, Markup};

use crate::components::{breadcrumb, command_snippet, page_title, tabs, visibility_badge, Tab};
use crate::icons;
use crate::models::{encode_segment, full_name, model_path, short_revision, ModelHeader};

/// Marks which tab is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Section {
    /// The model card.
    Card,
    /// The file table.
    Files,
    /// The commit list and revision pages.
    History,
    /// Visibility and the danger zone.
    Settings,
}

impl Section {
    fn index(self) -> usize {
        match self {
            Self::Card => 0,
            Self::Files => 1,
            Self::History => 2,
            Self::Settings => 3,
        }
    }

    /// Whether the revision menu applies: history lists every revision, so it has no choice to make.
    fn has_revision_menu(self) -> bool {
        !matches!(self, Self::History | Self::Settings)
    }
}

/// Breadcrumb, title, actions and tabs. `section` is the open tab.
pub(crate) fn model_header(header: &ModelHeader<'_>, title: &str, section: Section) -> Markup {
    let namespace = urls::namespace_path(header.namespace);
    html! {
        (breadcrumb(&[(header.namespace, Some(namespace.as_str())), (header.name, None)]))
        div class="model-head" {
            div class="model-title" {
                @if title == header.name {
                    span class="model-path" {
                        a href=(namespace) { (header.namespace) }
                        span class="path-sep" aria-hidden="true" { "/" }
                    }
                }
                (page_title(title))
                (visibility_badge(header.visibility))
            }
            div class="model-actions" {
                @if section.has_revision_menu() && header.head.is_some() {
                    (revision_menu(header, section))
                }
                @if header.head.is_some() {
                    (use_menu(header))
                }
            }
        }
        (section_tabs(header, section))
    }
}

/// The `?revision=` query that keeps a pinned branch on the card and files tabs, or nothing.
fn pinned_query(header: &ModelHeader<'_>) -> String {
    if header.pinned {
        format!("?revision={}", encode_segment(header.branch))
    } else {
        String::new()
    }
}

/// The Model card, Files and History tabs, with counters when the counts are known.
fn section_tabs(header: &ModelHeader<'_>, section: Section) -> Markup {
    let base = model_path(header);
    let card = format!("{base}{}", pinned_query(header));
    let files = format!("{base}/files{}", pinned_query(header));
    let history = format!("{base}/commits");
    let settings = format!("{base}/settings");
    let mut items = vec![
        Tab {
            label: "Model card",
            href: &card,
            count: None,
        },
        Tab {
            label: "Files",
            href: &files,
            count: header
                .file_count
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
        },
        Tab {
            label: "History",
            href: &history,
            count: header
                .revision_count
                .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
        },
    ];
    if header.can_admin {
        items.push(Tab {
            label: "Settings",
            href: &settings,
            count: None,
        });
    }
    tabs("Model sections", &items, section.index())
}

/// What the revision button shows: a branch or tag name as is, a revision id shortened.
fn revision_label(header: &ModelHeader<'_>) -> String {
    if header.branch.starts_with("blake3:") {
        short_revision(header.branch)
    } else {
        header.branch.to_owned()
    }
}

/// A drop-down of branches and tags that opens the same tab at another revision. Without any
/// reference to choose from it is a plain label.
fn revision_menu(header: &ModelHeader<'_>, section: Section) -> Markup {
    let label = revision_label(header);
    html! {
        @if header.refs.is_empty() {
            span class="btn btn-default menu-static" { (icons::branch()) (label) }
        } @else {
            details class="menu" {
                summary class="btn btn-default" aria-label="Switch branch or tag" {
                    (icons::branch())
                    span class="menu-label" { (label) }
                    (icons::chevron_down())
                }
                div class="menu-panel" {
                    (ref_group(header, section, false, "Branches"))
                    (ref_group(header, section, true, "Tags"))
                }
            }
        }
    }
}

/// The links of one kind of reference, with a heading, or nothing when there are none.
fn ref_group(header: &ModelHeader<'_>, section: Section, tags: bool, heading: &str) -> Markup {
    let path = match section {
        Section::Files => format!("{}/files", model_path(header)),
        _ => model_path(header),
    };
    let chosen: Vec<_> = header.refs.iter().filter(|r| r.is_tag == tags).collect();
    html! {
        @if !chosen.is_empty() {
            h3 class="menu-heading" { (heading) }
            ul class="menu-list" {
                @for reference in chosen {
                    li {
                        a href=(format!("{path}?revision={}", encode_segment(reference.name)))
                            aria-current=[(reference.name == header.branch).then_some("true")] {
                            (reference.name)
                        }
                    }
                }
            }
        }
    }
}

/// The primary button: how to get this model with the command-line client.
fn use_menu(header: &ModelHeader<'_>) -> Markup {
    let name = full_name(header);
    let pull = if header.pinned {
        format!("kipu pull {name}@{}", header.branch)
    } else {
        format!("kipu pull {name}")
    };
    let endpoint = format!("export KIPU_ENDPOINT={}", header.base_url);
    html! {
        details class="menu menu-right" {
            summary class="btn btn-primary" {
                "Use this model"
                (icons::chevron_down())
            }
            div class="menu-panel menu-panel-wide" {
                h3 class="menu-heading" { "Download with the command line" }
                (command_snippet(&endpoint))
                (command_snippet(&pull))
                p class="menu-note" {
                    "Private models also need " code { "KIPU_TOKEN" } "."
                }
            }
        }
    }
}
