// SPDX-License-Identifier: Apache-2.0
//! Full pages for the states that do not depend on repository data: not found, errors,
//! the locked setup state, the unlock form and the models of one namespace.

use maud::{html, Markup};

use crate::components::{
    banner, blank_slate, hidden_input, model_list, page_title, submit_button, text_field,
    BannerKind, ButtonVariant, Field, ModelRow,
};
use crate::icons;
use crate::layout::{self, Viewer};
use crate::org_settings::{org_tabs, OrgSection};
use crate::orgs::{profile_block, OrgProfileView};

/// Page shown for an unknown route.
#[must_use]
pub fn not_found_page() -> Markup {
    layout::page(
        "Not found",
        blank_slate(
            &icons::info(),
            "Nothing here",
            "The page you asked for does not exist, or you cannot see it.",
            &home_link(),
        ),
    )
}

/// Error page for any HTTP status. The detail is escaped like all other text.
#[must_use]
pub fn error_page(status: u16, title: &str, detail: &str) -> Markup {
    layout::page(
        title,
        html! {
            p class="muted mono" { "HTTP " (status) }
            (blank_slate(&icons::warning(), title, detail, &home_link()))
        },
    )
}

/// Page served with 503 until first-run setup has finished.
#[must_use]
pub fn locked_page() -> Markup {
    layout::page(
        "Setup required",
        blank_slate(
            &icons::lock(),
            "Setup required",
            "This instance has not been set up yet. Enter the one-time setup token from the \
             server's startup log on the unlock page.",
            &html! {
                a class="btn btn-primary" href="/unlock" { "Open the unlock page" }
            },
        ),
    )
}

/// Token form for first-run unlock. `csrf` fills the hidden CSRF field, and `error`, when
/// present, is shown as a critical banner.
#[must_use]
pub fn unlock_page(error: Option<&str>, csrf: &str) -> Markup {
    layout::page(
        "Unlock",
        html! {
            (page_title("Unlock this instance"))
            p class="muted" { "Enter the one-time token to start first-run setup." }
            @if let Some(message) = error {
                (banner(BannerKind::Critical, message))
            }
            section class="box" {
                header class="box-header" { h2 class="box-title" { "Setup token" } }
                div class="box-body" {
                    form method="post" action="/unlock" {
                        (hidden_input("csrf", csrf))
                        (text_field(&token_field()))
                        div class="form-actions" {
                            (submit_button(ButtonVariant::Primary, "Unlock"))
                        }
                    }
                }
            }
        },
    )
}

/// The setup token input, with a hint about where the token is printed.
fn token_field() -> Field<'static> {
    Field {
        id: "token",
        label: "Token",
        name: "token",
        input_type: "password",
        autocomplete: "off",
        hint: Some("Printed once in the server's startup log."),
        error: None,
        value: None,
    }
}

/// The models of one namespace, or a blank slate when the viewer can see none. `profile` is the
/// organization's profile block, shown above the models; it is `None` for a person's namespace.
#[must_use]
pub fn namespace_page(
    viewer: Option<&Viewer<'_>>,
    namespace: &str,
    models: &[ModelRow<'_>],
    profile: Option<&OrgProfileView<'_>>,
) -> Markup {
    layout::page_for(
        viewer,
        namespace,
        html! {
            (page_title(namespace))
            @if let Some(profile) = profile {
                (org_tabs(profile.handle, OrgSection::Models, runs_org(viewer, profile)))
                (profile_block(profile))
            }
            @if models.is_empty() {
                (blank_slate(
                    &icons::globe(),
                    "No models to show",
                    "This namespace has no models that you can see.",
                    &html! {},
                ))
            } @else {
                (model_list(models))
            }
        },
    )
}

/// Whether the viewer may open the settings of an organization: an owner or an instance
/// administrator.
fn runs_org(viewer: Option<&Viewer<'_>>, profile: &OrgProfileView<'_>) -> bool {
    profile.role == Some("owner") || viewer.is_some_and(|viewer| viewer.instance_admin)
}

/// Primary action that returns to the front page.
fn home_link() -> Markup {
    html! {
        a class="btn btn-default" href="/" { "Go to the front page" }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::assert_document_rules;

    fn all_pages() -> Vec<(&'static str, String)> {
        vec![
            ("not_found", not_found_page().into_string()),
            (
                "error",
                error_page(500, "Server error", "Try again later.").into_string(),
            ),
            ("locked", locked_page().into_string()),
            ("unlock", unlock_page(None, "csrf-value").into_string()),
            (
                "unlock with error",
                unlock_page(Some("Wrong token"), "csrf-value").into_string(),
            ),
        ]
    }

    #[test]
    fn every_page_is_a_full_document_with_the_shared_rules() {
        for (name, html) in all_pages() {
            assert!(html.contains("<title>"), "{name}: no title");
            assert_document_rules(&html);
        }
    }

    #[test]
    fn not_found_page_has_a_title_and_a_way_home() {
        let out = not_found_page().into_string();
        assert!(out.contains("<title>Not found - Kipu</title>"));
        assert!(out.contains("href=\"/\""));
    }

    #[test]
    fn error_page_shows_status_title_and_detail() {
        let out = error_page(404, "Gone", "It was moved.").into_string();
        assert!(out.contains("HTTP 404"));
        assert!(out.contains("Gone"));
        assert!(out.contains("It was moved."));
    }

    #[test]
    fn error_page_escapes_detail_text() {
        let out = error_page(400, "Bad", "<img src=x onerror=alert(1)>").into_string();
        assert!(!out.contains("<img src=x"));
        assert!(out.contains("&lt;img src=x"));
    }

    #[test]
    fn a_person_namespace_has_no_profile_block() {
        let out = namespace_page(None, "ada", &[], None).into_string();
        assert!(!out.contains("org-profile"));
        assert!(out.contains("No models to show"));
    }

    #[test]
    fn an_organization_profile_sits_above_its_models() {
        let profile = OrgProfileView {
            handle: "acme",
            display_name: Some("Acme"),
            description: None,
            website: None,
            role: None,
        };
        let out = namespace_page(None, "acme", &[], Some(&profile)).into_string();
        let block = out.find("org-profile").expect("profile block");
        let empty = out.find("No models to show").expect("blank slate");
        assert!(block < empty);
        assert!(out.contains(">Acme<") || out.contains("Acme</strong>"));
        assert!(out.contains("href=\"/orgs/acme/members\""));
        assert!(!out.contains("/orgs/acme/settings"));
        let owner = OrgProfileView {
            role: Some("owner"),
            ..profile
        };
        let out = namespace_page(None, "acme", &[], Some(&owner)).into_string();
        assert!(out.contains("href=\"/orgs/acme/settings\""));
    }

    #[test]
    fn locked_page_is_setup_required_and_points_to_unlock() {
        let out = locked_page().into_string();
        assert!(out.contains("Setup required"));
        assert!(out.contains("href=\"/unlock\""));
    }

    #[test]
    fn unlock_form_posts_with_a_hidden_csrf_field_and_password_token() {
        let out = unlock_page(None, "tok-123").into_string();
        assert!(out.contains("method=\"post\""));
        assert!(out.contains("action=\"/unlock\""));
        assert!(out.contains("name=\"csrf\""));
        assert!(out.contains("value=\"tok-123\""));
        assert!(out.contains("name=\"token\""));
        assert!(out.contains("type=\"password\""));
        assert!(!out.contains("role=\"alert\""));
    }

    #[test]
    fn unlock_error_is_shown_as_an_alert() {
        let out = unlock_page(Some("Token rejected"), "c").into_string();
        assert!(out.contains("role=\"alert\""));
        assert!(out.contains("Token rejected"));
    }

    #[test]
    fn unlock_error_text_is_escaped_not_injected() {
        let out = unlock_page(Some("<script>alert(1)</script>"), "c").into_string();
        assert!(!out.contains("<script>alert(1)</script>"));
        assert!(out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}
