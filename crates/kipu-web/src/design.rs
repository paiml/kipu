// SPDX-License-Identifier: Apache-2.0
//! The `/_design` gallery: every component, every visibility badge and every banner,
//! rendered in whichever theme the visitor has selected.

use kipu_core::signing::SignatureState;
use kipu_core::Visibility;
use maud::{html, Markup};

use crate::catalog::pager;
use crate::components::{
    banner, blank_slate, breadcrumb, button, checkbox_field, command_snippet, file_table,
    model_list, page_title, select_field, submit_button, tabs, text_field, visibility_badge,
    BannerKind, ButtonVariant, CheckboxField, Field, FileEntry, ModelRow, SelectField, Tab,
    VISIBILITIES,
};
use crate::trust::signature_badge;
use crate::{icons, layout};

/// Design system page listing every component.
#[must_use]
pub fn design_gallery() -> Markup {
    layout::page(
        "Design system",
        html! {
            (page_title("Design system"))
            p class="muted" {
                "Every component, in the light and dark themes. Use the theme toggle in the header to switch."
            }
            (section("Buttons", &buttons()))
            (section("Visibility badges", &badges()))
            (section("Signature badges", &signature_badges()))
            (section("Banners", &banners()))
            (section("Tabs", &tab_demo()))
            (section("Boxes and model rows", &boxes()))
            (section("File table", &files()))
            (section("Command snippet", &snippets()))
            (section("Blank slate", &blank()))
            (section("Breadcrumb", &crumbs()))
            (section("Pager", &pagers()))
            (section("Forms", &forms()))
        },
    )
}

/// One titled block of the gallery.
fn section(title: &str, body: &Markup) -> Markup {
    html! {
        section class="gallery-section" {
            h2 { (title) }
            (body)
        }
    }
}

/// Primary, default, danger and disabled buttons.
fn buttons() -> Markup {
    html! {
        div class="gallery-row" {
            (button(ButtonVariant::Primary, "New model"))
            (button(ButtonVariant::Default, "Settings"))
            (button(ButtonVariant::Danger, "Delete repository"))
            button type="button" class="btn btn-default" disabled { "Disabled" }
        }
    }
}

/// One badge per visibility level.
fn badges() -> Markup {
    html! {
        div class="gallery-row" {
            @for visibility in VISIBILITIES {
                (visibility_badge(visibility))
            }
        }
    }
}

/// One signature badge per state, and the unsigned badge.
fn signature_badges() -> Markup {
    html! {
        div class="gallery-row" {
            (signature_badge(Some(SignatureState::Verified)))
            (signature_badge(Some(SignatureState::RevokedKey)))
            (signature_badge(Some(SignatureState::UnknownKey)))
            (signature_badge(Some(SignatureState::Invalid)))
            (signature_badge(None))
        }
    }
}

/// One banner per kind.
fn banners() -> Markup {
    html! {
        (banner(BannerKind::Info, "Models are synced every hour."))
        (banner(BannerKind::Success, "The model was pushed and committed."))
        (banner(BannerKind::Warning, "This file format is unsafe to load."))
        (banner(BannerKind::Critical, "This action cannot be undone."))
    }
}

/// Underline tabs with a counter and an active tab.
fn tab_demo() -> Markup {
    let items = [
        Tab {
            label: "Model card",
            href: "#card",
            count: None,
        },
        Tab {
            label: "Files",
            href: "#files",
            count: Some(12),
        },
        Tab {
            label: "History",
            href: "#history",
            count: None,
        },
        Tab {
            label: "Settings",
            href: "#settings",
            count: None,
        },
    ];
    tabs("Model sections", &items, 1)
}

/// Model cards.
fn boxes() -> Markup {
    let rows = [
        ModelRow {
            name: "acme/classifier",
            href: "#classifier",
            visibility: Visibility::Public,
            summary: "Image classifier, 42 MB.",
            topic: Some("image-classification"),
        },
        ModelRow {
            name: "acme/embedder",
            href: "#embedder",
            visibility: Visibility::Internal,
            summary: "Sentence embeddings for search.",
            topic: None,
        },
    ];
    html! {
        (model_list(&rows))
    }
}

/// A file table with a digest under each name.
fn files() -> Markup {
    let rows = [
        FileEntry {
            name: "model.safetensors",
            digest: "blake3:3f9a2c7d1e8b4a6f0c2d9e5b7a1f3c8d",
            message: "Retrain with new data",
            size: "1.8 GiB",
            updated: "2 days ago",
        },
        FileEntry {
            name: "config.json",
            digest: "sha256:91ab04ce7f2d8e15a3b6c9d0e4f7a2b1",
            message: "Initial commit",
            size: "2.1 KB",
            updated: "5 days ago",
        },
    ];
    file_table(&rows)
}

/// A command snippet with its copy button.
fn snippets() -> Markup {
    command_snippet("kipu push ./my-model")
}

/// Empty-state block with an icon and one primary action.
fn blank() -> Markup {
    blank_slate(
        &icons::globe(),
        "No models yet",
        "Models you can see will be listed here.",
        &button(ButtonVariant::Primary, "New model"),
    )
}

/// Breadcrumb with a visibility badge, as on a model page.
fn crumbs() -> Markup {
    html! {
        (breadcrumb(&[("acme", Some("#acme")), ("classifier", None)]))
        (visibility_badge(Visibility::Gated))
    }
}

/// The pager of a list of several pages, halfway through.
fn pagers() -> Markup {
    pager(2, 7, Some("/models?page=1"), Some("/models?page=3"))
}

/// Labelled inputs with a hint, an error state and a submit button.
fn forms() -> Markup {
    let plain = Field {
        id: "handle",
        label: "Handle",
        name: "handle",
        input_type: "text",
        autocomplete: "username",
        hint: Some("Lowercase letters, digits and dashes."),
        error: None,
        value: None,
    };
    let invalid = Field {
        id: "email",
        label: "Email",
        name: "email",
        input_type: "email",
        autocomplete: "email",
        hint: None,
        error: Some("Enter a valid email address."),
        value: Some("ada@example"),
    };
    html! {
        (text_field(&plain))
        (text_field(&invalid))
        (select_field(&SelectField {
            id: "visibility",
            label: "Default visibility",
            name: "visibility",
            options: &[("private", "Private"), ("internal", "Internal"), ("public", "Public")],
            selected: Some("private"),
            hint: Some("Applies to new repositories."),
            error: None,
        }))
        (checkbox_field(&CheckboxField {
            id: "anonymous",
            label: "Allow anonymous access",
            name: "anonymous",
            checked: false,
            hint: Some("Off by default."),
        }))
        (submit_button(ButtonVariant::Primary, "Save"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::assert_document_rules;

    #[test]
    fn gallery_is_a_full_document() {
        let out = design_gallery().into_string();
        assert!(out.contains("<title>Design system - Kipu</title>"));
        assert_document_rules(&out);
    }

    #[test]
    fn gallery_shows_every_visibility_badge_with_text_and_icon() {
        let out = design_gallery().into_string();
        for label in ["Public", "View-only", "Internal", "Gated", "Private"] {
            assert!(
                out.contains(&format!("<span>{label}</span>")),
                "missing {label}"
            );
        }
        assert!(out.matches("class=\"badge ").count() >= 5);
    }

    #[test]
    fn gallery_shows_every_banner_kind() {
        let out = design_gallery().into_string();
        for class in [
            "banner-info",
            "banner-success",
            "banner-warning",
            "banner-critical",
        ] {
            assert!(out.contains(class), "missing {class}");
        }
    }

    #[test]
    fn gallery_shows_every_button_variant() {
        let out = design_gallery().into_string();
        for class in ["btn-primary", "btn-default", "btn-danger"] {
            assert!(out.contains(class), "missing {class}");
        }
    }
}
