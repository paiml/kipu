// SPDX-License-Identifier: Apache-2.0
//! The document shell shared by every page: head, header, navigation, main and footer.

use maud::{html, Markup, PreEscaped, DOCTYPE};

use crate::components::hidden_input;
use crate::icons;
use crate::notices::{notice_links, sign_in_service};

/// The signed-in person whose account controls appear in the header.
#[derive(Debug, Clone, Copy)]
pub struct Viewer<'a> {
    /// Account handle, shown on the account menu button.
    pub handle: &'a str,
    /// Whether the administration link is shown.
    pub instance_admin: bool,
    /// CSRF value for the log out form.
    pub csrf: &'a str,
}

/// What the far right of the header offers.
#[derive(Debug, Clone, Copy)]
enum Account<'a, 'v> {
    /// Nothing: the page runs before or outside accounts.
    Hidden,
    /// A link to the log in page.
    Anonymous,
    /// The account menu of a signed-in person.
    Signed(&'a Viewer<'v>),
}

/// How the content of a page is framed.
enum Frame<'a> {
    /// Header, a centered container and the footer.
    Standard,
    /// Like `Standard`, with the dust background behind the whole page and a hero above the
    /// container.
    Hero(&'a Markup),
}

/// Full HTML document with the site header, navigation, theme toggle and footer, and no
/// account controls. Used by pages that run before or outside accounts, such as the locked and
/// unlock pages. Contains no inline script and no inline style; assets come from `/static`.
#[must_use]
pub fn page(title: &str, body: Markup) -> Markup {
    shell(title, Account::Hidden, &Frame::Standard, body)
}

/// Full HTML document whose header depends on the viewer. Anonymous visitors get a log in link
/// at the far right; signed-in viewers get an account menu there, with the account pages, the
/// administration pages for instance admins only, and the log out button.
#[must_use]
pub fn page_for(viewer: Option<&Viewer<'_>>, title: &str, body: Markup) -> Markup {
    shell(title, account_of(viewer), &Frame::Standard, body)
}

/// Like [`page_for`], with `hero` across the full width under the header, and the dust
/// background fixed behind the page and started by a script. The hero is decoration plus a heading and a search form.
#[must_use]
pub fn page_with_hero(
    viewer: Option<&Viewer<'_>>,
    title: &str,
    hero: &Markup,
    body: Markup,
) -> Markup {
    shell(title, account_of(viewer), &Frame::Hero(hero), body)
}

/// A document with no header, navigation or footer: only `body`, centered in the window. Used
/// by the log in page, which is a card of its own.
#[must_use]
pub fn page_bare(title: &str, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(title, false))
            body class="bare" {
                main id="main" class="bare-main" { (PreEscaped(body.0)) }
            }
        }
    }
}

fn account_of<'a, 'v>(viewer: Option<&'a Viewer<'v>>) -> Account<'a, 'v> {
    viewer.map_or(Account::Anonymous, Account::Signed)
}

/// The document around a body.
fn shell(title: &str, account: Account<'_, '_>, frame: &Frame<'_>, body: Markup) -> Markup {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(title, matches!(frame, Frame::Hero(_))))
            body {
                @if matches!(frame, Frame::Hero(_)) {
                    canvas class="void-dust" data-void-dust aria-hidden="true" {}
                }
                a class="skip-link" href="#main" { "Skip to main content" }
                (site_header(account))
                main id="main" tabindex="-1" class=[matches!(frame, Frame::Hero(_)).then_some("has-hero")] {
                    @if let Frame::Hero(hero) = frame {
                        (PreEscaped(hero.0.as_str()))
                    }
                    div class="container" { (PreEscaped(body.0)) }
                }
                (site_footer())
            }
        }
    }
}

/// The far right of the header: the log in link, the account menu, or nothing.
fn account_control(account: Account<'_, '_>) -> Markup {
    match account {
        Account::Hidden => html! {},
        Account::Anonymous => html! {
            a class="btn btn-default login-link" href="/login" { "Log in" }
        },
        Account::Signed(viewer) => account_menu(viewer),
    }
}

/// The dropdown behind the viewer's handle: account, settings, deleted models, administration
/// for instance admins, and log out. A `<details>` element, so it opens without script.
fn account_menu(viewer: &Viewer<'_>) -> Markup {
    html! {
        details class="menu menu-right user-menu" {
            summary class="btn btn-default" {
                (icons::user())
                span class="menu-label nav-handle" { (viewer.handle) }
                (icons::chevron_down())
            }
            div class="menu-panel" {
                p class="menu-heading" { "Signed in as " strong { (viewer.handle) } }
                ul class="menu-list" {
                    li { a href="/settings/profile" { "Account" } }
                    li { a href="/settings/tokens" { "Settings" } }
                    li { a href="/settings/deleted" { "Deleted models" } }
                    li { a href="/settings/privacy" { "Your data" } }
                    li { a href="/settings/keys" { "Signing keys" } }
                    @if sign_in_service().is_some() {
                        li { a href="/settings/identity" { "Linked sign-in" } }
                    }
                    li { a href="/orgs" { "Organizations" } }
                    @if viewer.instance_admin {
                        li { a href="/admin" { "Administration" } }
                    }
                }
                form method="post" action="/logout" class="menu-form" {
                    (hidden_input("csrf", viewer.csrf))
                    button type="submit" class="menu-button" { "Log out" }
                }
            }
        }
    }
}

/// Document head: metadata, stylesheet, scripts and icons. The background script is only loaded
/// for pages that have a hero; the live search script does nothing on pages without a search form.
fn head(title: &str, background: bool) -> Markup {
    html! {
        head {
            meta charset="utf-8";
            meta name="viewport" content="width=device-width, initial-scale=1";
            title { (title) " - Kipu" }
            link rel="stylesheet" href="/static/style.css";
            // Loaded synchronously so a stored theme applies before the first paint.
            script src="/static/theme.js" {}
            script src="/static/search.js" defer {}
            @if background {
                // A module is deferred by itself; it imports `void-dust.js` from the same folder.
                script type="module" src="/static/landing.js" {}
            }
            link rel="icon" href="/static/favicon.svg" type="image/svg+xml";
            link rel="icon" href="/static/favicon.ico" sizes="any";
            link rel="apple-touch-icon" href="/static/apple-touch-icon.png";
        }
    }
}

/// Banner with the logo and the primary navigation on the left, and the theme toggle and the
/// account control on the right.
fn site_header(account: Account<'_, '_>) -> Markup {
    html! {
        header class="site-header" {
            div class="container header-inner" {
                a class="brand" href="/" {
                    (logo("logo", 28))
                    span class="brand-name" { "Kipu" }
                }
                nav class="site-nav" aria-label="Primary" {
                    ul {
                        li { a href="/models" { "Models" } }
                    }
                }
                div class="header-tools" {
                    button type="button" class="theme-toggle" data-theme-toggle aria-label="Toggle color theme" {
                        (icons::theme())
                    }
                    (account_control(account))
                }
            }
        }
    }
}

/// The mark in both inks: dark ink for light pages and white ink for dark ones, of which the
/// stylesheet shows one. `stem` is `logo` for the still mark and `logo-animated` for the
/// one-shot animation, which the log in page and the landing page use.
#[must_use]
pub fn logo(stem: &str, size: u32) -> Markup {
    let dark = stem.replacen("logo", "logo-dark", 1);
    html! {
        img class="logo logo-light" src=(format!("/static/{stem}.svg")) width=(size) height=(size) alt="";
        img class="logo logo-dark" src=(format!("/static/{dark}.svg")) width=(size) height=(size) alt="";
    }
}

/// Footer with the product line and the operator's notice links; the interface makes no
/// third-party requests. The links are empty unless the page runs inside a notices scope.
fn site_footer() -> Markup {
    html! {
        footer class="site-footer" {
            div class="container" {
                p { "Kipu, a self-hosted model registry." }
                (notice_links())
            }
        }
    }
}

/// The only URL that may appear in rendered markup: the SVG namespace.
#[cfg(test)]
pub(crate) const SVG_NAMESPACE: &str = r#"xmlns="http://www.w3.org/2000/svg""#;

/// Asserts the rules every rendered page must satisfy: document shape, landmarks,
/// skip link, no third-party URLs, and no script or inline style.
#[cfg(test)]
pub(crate) fn assert_document_rules(rendered: &str) {
    assert!(rendered.starts_with("<!DOCTYPE html>"), "missing doctype");
    assert!(rendered.contains(r#"<html lang="en">"#), "missing lang=en");
    assert!(rendered.contains("<main"), "missing main landmark");
    assert!(rendered.contains("<header"), "missing header landmark");
    assert!(rendered.contains("<nav"), "missing nav landmark");
    assert!(rendered.contains("<footer"), "missing footer landmark");
    assert!(rendered.contains(r##"href="#main""##), "missing skip link");
    assert!(rendered.contains("<title>"), "missing title");
    assert_no_external_urls(rendered);
    assert_only_external_scripts(rendered);
    assert!(
        !rendered.contains(" style=\""),
        "inline style attribute found"
    );
    assert!(
        !rendered.contains(" onclick="),
        "inline event handler found"
    );
}

/// The rules for a page without header, navigation or footer: document shape, a main landmark,
/// a title, no third-party URLs, no inline script or style.
#[cfg(test)]
pub(crate) fn assert_bare_document_rules(rendered: &str) {
    assert!(rendered.starts_with("<!DOCTYPE html>"), "missing doctype");
    assert!(rendered.contains(r#"<html lang="en">"#), "missing lang=en");
    assert!(rendered.contains("<main"), "missing main landmark");
    assert!(rendered.contains("<title>"), "missing title");
    assert_no_external_urls(rendered);
    assert_only_external_scripts(rendered);
    assert!(
        !rendered.contains(" style=\""),
        "inline style attribute found"
    );
}

/// Fails if any `http://` or `https://` string remains after the SVG namespace is removed.
#[cfg(test)]
fn assert_no_external_urls(rendered: &str) {
    let stripped = rendered.replace(SVG_NAMESPACE, "");
    assert!(!stripped.contains("http://"), "http:// URL found");
    assert!(!stripped.contains("https://"), "https:// URL found");
}

/// Fails if any `<script` tag lacks a `src` attribute.
#[cfg(test)]
fn assert_only_external_scripts(rendered: &str) {
    for (start, _) in rendered.match_indices("<script") {
        let tag = rendered[start..].split('>').next().unwrap_or_default();
        assert!(tag.contains(" src=\""), "inline script found: {tag}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_wraps_body_in_full_document() {
        let out = page("Hello", html! { p { "Body text" } }).into_string();
        assert_document_rules(&out);
        assert!(out.contains("<title>Hello - Kipu</title>"));
        assert!(out.contains("Body text"));
    }

    #[test]
    fn page_links_assets_from_static_and_no_inline_script() {
        let out = page("Hello", html! {}).into_string();
        assert!(out.contains(r#"href="/static/style.css""#));
        assert!(out.contains(r#"src="/static/theme.js""#));
        assert!(out.contains(r#"href="/static/favicon.svg""#));
        assert!(out.contains(r#"href="/static/favicon.ico""#));
        assert!(out.contains(r#"href="/static/apple-touch-icon.png""#));
        assert!(out.contains("data-theme-toggle"));
    }

    #[test]
    fn there_is_no_design_switch() {
        let out = page("Hello", html! {}).into_string();
        assert!(!out.contains("data-design"));
        assert!(!out.contains("Design"));
    }

    #[test]
    fn header_uses_both_logo_variants_and_labelled_nav() {
        let out = page("Hello", html! {}).into_string();
        assert!(out.contains(r#"src="/static/logo.svg""#));
        assert!(out.contains(r#"src="/static/logo-dark.svg""#));
        assert!(!out.contains("animated"), "the header mark stays still");
        assert!(out.contains(r#"aria-label="Primary""#));
        assert!(out.contains(r#"id="main""#));
    }

    #[test]
    fn the_animated_mark_has_a_dark_variant_named_after_it() {
        let out = logo("logo-animated", 84).into_string();
        assert!(out.contains(r#"src="/static/logo-animated.svg""#));
        assert!(out.contains(r#"src="/static/logo-dark-animated.svg""#));
        assert!(out.contains(r#"width="84""#));
    }

    #[test]
    fn external_url_check_fails_on_a_real_url() {
        let result = std::panic::catch_unwind(|| {
            assert_no_external_urls(r#"<a href="https://example.com/">x</a>"#);
        });
        assert!(result.is_err());
    }

    #[test]
    fn external_url_check_allows_only_the_svg_namespace() {
        assert_no_external_urls(&format!("<svg {SVG_NAMESPACE}></svg>"));
    }

    #[test]
    fn script_check_rejects_inline_script() {
        let result = std::panic::catch_unwind(|| {
            assert_only_external_scripts("<script>alert(1)</script>");
        });
        assert!(result.is_err());
    }

    fn member() -> Viewer<'static> {
        Viewer {
            handle: "ada",
            instance_admin: false,
            csrf: "csrf-abc",
        }
    }

    #[test]
    fn plain_page_offers_no_log_in_and_no_account_links() {
        let out = page("Locked", html! {}).into_string();
        assert!(!out.contains("href=\"/login\""));
        assert!(!out.contains("action=\"/logout\""));
        assert!(!out.contains("/settings/"));
        assert!(out.contains("Models"));
    }

    #[test]
    fn anonymous_header_links_to_log_in_at_the_far_right() {
        let out = page_for(None, "Models", html! {}).into_string();
        assert_document_rules(&out);
        assert!(out.contains("href=\"/login\">Log in</a>"));
        assert!(!out.contains("action=\"/logout\""));
        assert!(!out.contains("/settings/"));
        let tools = out.find("header-tools").expect("header tools");
        let login = out.find("Log in").expect("log in link");
        let nav = out.find("site-nav").expect("navigation");
        assert!(
            nav < tools && tools < login,
            "log in follows the navigation"
        );
    }

    #[test]
    fn signed_in_header_puts_every_account_page_in_the_handle_menu() {
        let viewer = member();
        let out = page_for(Some(&viewer), "Models", html! {}).into_string();
        assert_document_rules(&out);
        let menu = out.split("user-menu").nth(1).expect("account menu");
        assert!(menu.contains("<span class=\"menu-label nav-handle\">ada</span>"));
        assert!(menu.contains("<a href=\"/settings/profile\">Account</a>"));
        assert!(menu.contains("<a href=\"/settings/tokens\">Settings</a>"));
        assert!(menu.contains("<a href=\"/settings/deleted\">Deleted models</a>"));
        assert!(menu.contains("<a href=\"/settings/keys\">Signing keys</a>"));
        assert!(menu.contains("<a href=\"/orgs\">Organizations</a>"));
        assert!(menu.contains("<form method=\"post\" action=\"/logout\""));
        assert!(menu.contains("name=\"csrf\" value=\"csrf-abc\""));
        assert!(menu.contains("Log out</button>"));
        assert!(!out.contains(">Tokens<"), "tokens are listed as Settings");
        assert!(!out.contains("href=\"/login\""));
    }

    #[test]
    fn account_links_live_only_in_the_menu_not_in_the_navigation() {
        let viewer = member();
        let out = page_for(Some(&viewer), "Models", html! {}).into_string();
        let nav = out
            .split("aria-label=\"Primary\"")
            .nth(1)
            .and_then(|rest| rest.split("</nav>").next())
            .expect("navigation");
        assert!(!nav.contains("/settings/") && !nav.contains("/admin"));
        assert!(!nav.contains("/logout"));
    }

    #[test]
    fn administration_link_appears_only_for_instance_admins() {
        let member = member();
        let plain = page_for(Some(&member), "x", html! {}).into_string();
        assert!(!plain.contains("/admin"));
        let admin = Viewer {
            instance_admin: true,
            ..member
        };
        let out = page_for(Some(&admin), "x", html! {}).into_string();
        assert!(out.contains("<a href=\"/admin\">Administration</a>"));
        assert!(
            !out.contains("/admin/audit"),
            "the audit log is inside the admin pages"
        );
    }

    #[test]
    fn handle_is_escaped_in_the_header() {
        let viewer = Viewer {
            handle: "<script>alert(1)</script>",
            ..member()
        };
        let out = page_for(Some(&viewer), "x", html! {}).into_string();
        assert!(!out.contains("<script>alert(1)"));
        assert!(out.contains("&lt;script&gt;alert(1)"));
    }

    #[test]
    fn a_hero_page_has_the_dust_canvas_and_script_and_others_do_not() {
        let hero = html! { section class="hero" { "Welcome" } };
        let with = page_with_hero(None, "Home", &hero, html! { p { "Body" } }).into_string();
        assert_document_rules(&with);
        assert!(with.contains(r#"<script type="module" src="/static/landing.js"></script>"#));
        assert!(with
            .contains(r#"<canvas class="void-dust" data-void-dust aria-hidden="true"></canvas>"#));
        assert!(
            with.find("<canvas") < with.find("<header"),
            "the canvas is a layer of the page, before everything else"
        );
        assert!(with.find("Welcome") < with.find("Body"));
        let without = page_for(None, "Home", html! {}).into_string();
        assert!(!without.contains("landing.js") && !without.contains("<canvas"));
    }

    #[test]
    fn a_bare_page_has_a_main_landmark_and_no_chrome() {
        let out = page_bare("Log in", html! { p { "Card" } }).into_string();
        assert!(out.starts_with("<!DOCTYPE html>"));
        assert!(out.contains("<main id=\"main\""));
        assert!(!out.contains("<header") && !out.contains("<nav") && !out.contains("<footer"));
        assert!(!out.contains("landing.js") && !out.contains("<canvas"));
        assert_bare_document_rules(&out);
    }

    #[test]
    fn account_menu_links_to_the_personal_data_page() {
        let viewer = member();
        let out = page_for(Some(&viewer), "Models", html! {}).into_string();
        assert!(out.contains("<a href=\"/settings/privacy\">Your data</a>"));
    }

    #[test]
    fn account_menu_has_no_linked_sign_in_entry_without_a_service() {
        let viewer = member();
        let out = page_for(Some(&viewer), "Models", html! {}).into_string();
        assert!(!out.contains("Linked sign-in"));
        assert!(!out.contains("/settings/identity"));
    }

    #[tokio::test]
    async fn account_menu_links_linked_sign_in_only_when_configured() {
        use crate::notices::{with_notices, SiteNotices};
        use std::sync::Arc;
        let notices = SiteNotices {
            sign_in_service: Some("Acme SSO".to_owned()),
            ..SiteNotices::default()
        };
        let viewer = member();
        let inside = with_notices(Arc::new(notices), async {
            page_for(Some(&viewer), "Models", html! {}).into_string()
        })
        .await;
        assert!(inside.contains("<a href=\"/settings/identity\">Linked sign-in</a>"));
        let outside = page_for(Some(&viewer), "Models", html! {}).into_string();
        assert!(!outside.contains("Linked sign-in"));
    }

    #[tokio::test]
    async fn footer_shows_notice_links_inside_a_scope_only() {
        use crate::notices::{with_notices, SiteNotices};
        use std::sync::Arc;
        let notices = SiteNotices {
            privacy_url: Some("https://example.org/privacy".to_owned()),
            ..SiteNotices::default()
        };
        let inside = with_notices(Arc::new(notices), async {
            page("Models", html! {}).into_string()
        })
        .await;
        assert!(inside.starts_with("<!DOCTYPE html>"));
        let footer = inside.split("<footer").nth(1).expect("footer");
        assert!(footer.contains("aria-label=\"Notices\""));
        assert!(footer.contains("href=\"https://example.org/privacy\""));
        let outside = page("Models", html! {}).into_string();
        assert!(!outside.contains("aria-label=\"Notices\""));
    }
}
