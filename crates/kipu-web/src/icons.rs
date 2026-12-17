// SPDX-License-Identifier: Apache-2.0
//! Inline SVG icons drawn on a 16px grid. Every icon is decorative and `aria-hidden`.

use maud::{html, Markup};

/// Wraps icon shapes in the shared 16px stroke frame.
fn frame(shapes: &Markup) -> Markup {
    html! {
        svg class="icon" viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"
            focusable="false" fill="none" stroke="currentColor" stroke-width="1.5"
            stroke-linecap="round" stroke-linejoin="round" {
            (shapes)
        }
    }
}

/// Branch fork, shown beside the revision name.
#[must_use]
pub fn branch() -> Markup {
    frame(&html! {
        circle cx="4.5" cy="3.5" r="1.5" {}
        circle cx="4.5" cy="12.5" r="1.5" {}
        circle cx="11.5" cy="5.5" r="1.5" {}
        path d="M4.5 5v6M11.5 7c0 2.5-3 2.5-7 4" {}
    })
}

/// Small downward chevron for menu buttons.
#[must_use]
pub fn chevron_down() -> Markup {
    frame(&html! {
        path d="M4 6l4 4 4-4" {}
    })
}

/// Page with a folded corner, shown beside file names.
#[must_use]
pub fn file() -> Markup {
    frame(&html! {
        path d="M4 1.5h5l3.5 3.5v9a.5.5 0 0 1-.5.5H4a.5.5 0 0 1-.5-.5v-12A.5.5 0 0 1 4 1.5z" {}
        path d="M9 1.5V5h3.5" {}
    })
}

/// Arrow into a tray, used by download buttons.
#[must_use]
pub fn download() -> Markup {
    frame(&html! {
        path d="M8 2v8M4.5 6.5L8 10l3.5-3.5M2.5 13.5h11" {}
    })
}

/// Head and shoulders, shown on the account menu button.
#[must_use]
pub fn user() -> Markup {
    frame(&html! {
        circle cx="8" cy="5.5" r="2.75" {}
        path d="M2.5 14c.4-3 2.7-4.5 5.5-4.5s5.1 1.5 5.5 4.5" {}
    })
}

/// Four tiles, the categories sidebar and the administration overview.
#[must_use]
pub fn grid() -> Markup {
    frame(&html! {
        rect x="2" y="2" width="5" height="5" rx="1" {}
        rect x="9" y="2" width="5" height="5" rx="1" {}
        rect x="2" y="9" width="5" height="5" rx="1" {}
        rect x="9" y="9" width="5" height="5" rx="1" {}
    })
}

/// A plus, for the button that starts a new model.
#[must_use]
pub fn plus() -> Markup {
    frame(&html! {
        path d="M8 3v10M3 8h10" {}
    })
}

/// Magnifying glass for search fields.
#[must_use]
pub fn search() -> Markup {
    frame(&html! {
        circle cx="7" cy="7" r="4.5" {}
        path d="M10.5 10.5l3.5 3.5" {}
    })
}

/// Open eye, used by the View-only badge.
#[must_use]
pub fn eye() -> Markup {
    frame(&html! {
        path d="M1.5 8s2.5-4.5 6.5-4.5S14.5 8 14.5 8s-2.5 4.5-6.5 4.5S1.5 8 1.5 8z" {}
        circle cx="8" cy="8" r="2" {}
    })
}

/// Padlock, used by the Private badge and the locked page.
#[must_use]
pub fn lock() -> Markup {
    frame(&html! {
        rect x="3" y="7" width="10" height="7" rx="1.5" {}
        path d="M5 7V5a3 3 0 0 1 6 0v2" {}
    })
}

/// Globe, used by the Public badge.
#[must_use]
pub fn globe() -> Markup {
    frame(&html! {
        circle cx="8" cy="8" r="6.5" {}
        path d="M1.5 8h13M8 1.5c2 2 2.5 4 2.5 6.5S10 12.5 8 14.5M8 1.5c-2 2-2.5 4-2.5 6.5S6 12.5 8 14.5" {}
    })
}

/// Office building, used by the Internal badge.
#[must_use]
pub fn building() -> Markup {
    frame(&html! {
        rect x="3" y="2" width="10" height="12" rx="1" {}
        path d="M6 5h1M9 5h1M6 8h1M9 8h1M7 14v-3h2v3" {}
    })
}

/// Shield, used by the Gated badge.
#[must_use]
pub fn shield() -> Markup {
    frame(&html! {
        path d="M8 1.5l5.5 2v4.2c0 3.3-2.3 5.6-5.5 6.8-3.2-1.2-5.5-3.5-5.5-6.8V3.5z" {}
    })
}

/// Two overlapping sheets, used by the copy buttons.
#[must_use]
pub fn copy() -> Markup {
    frame(&html! {
        rect x="5" y="5" width="8.5" height="8.5" rx="1.5" {}
        path d="M3 10.5V3.5a1 1 0 0 1 1-1h7" {}
    })
}

/// Tick mark, shown for a moment after a copy.
#[must_use]
pub fn check() -> Markup {
    frame(&html! {
        path d="M3 8.5l3 3 7-7" {}
    })
}

/// Warning triangle, used by warning banners and error pages.
#[must_use]
pub fn warning() -> Markup {
    frame(&html! {
        path d="M8 2l6.5 11.5h-13z" {}
        path d="M8 6.5v3M8 11.5v.01" {}
    })
}

/// Information mark, used by info banners.
#[must_use]
pub fn info() -> Markup {
    frame(&html! {
        circle cx="8" cy="8" r="6.5" {}
        path d="M8 7.5v4M8 5v.01" {}
    })
}

/// Cross in a circle, used by critical banners.
#[must_use]
pub fn x() -> Markup {
    frame(&html! {
        circle cx="8" cy="8" r="6.5" {}
        path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4" {}
    })
}

/// Half-filled circle, used by the theme toggle.
#[must_use]
pub fn theme() -> Markup {
    frame(&html! {
        circle cx="8" cy="8" r="6.5" {}
        path d="M8 1.5v13a6.5 6.5 0 0 0 0-13z" fill="currentColor" {}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_is_decorative_svg() {
        let icons = [
            eye(),
            lock(),
            globe(),
            building(),
            shield(),
            copy(),
            check(),
            warning(),
            info(),
            x(),
            theme(),
            user(),
            grid(),
            plus(),
        ];
        for icon in icons {
            let svg = icon.into_string();
            assert!(svg.starts_with("<svg"), "not an svg: {svg}");
            assert!(
                svg.contains(r#"aria-hidden="true""#),
                "missing aria-hidden: {svg}"
            );
            assert!(svg.contains("<path") || svg.contains("<circle") || svg.contains("<rect"));
        }
    }

    #[test]
    fn shapes_are_closed_elements() {
        let svg = eye().into_string();
        assert!(
            svg.contains("></path>"),
            "path must have a closing tag: {svg}"
        );
        assert!(svg.ends_with("</svg>"));
    }
}
