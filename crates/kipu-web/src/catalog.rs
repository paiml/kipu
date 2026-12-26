// SPDX-License-Identifier: Apache-2.0
//! The two pages that list models: the landing page a visitor sees first, with a dust-background hero
//! and the latest models, and the Models view with a sidebar of categories and other filters.

use maud::{html, Markup};
use std::fmt::Write as _;

use crate::components::{blank_slate, command_snippet, model_list, page_title, ModelRow};
use crate::icons;
use crate::layout::{self, Viewer};

/// One choice in a sidebar group.
#[derive(Debug, Clone)]
pub struct FacetItem<'a> {
    /// Text of the choice.
    pub label: &'a str,
    /// Address that turns the choice on, or off when it is already on.
    pub href: String,
    /// Models the choice matches.
    pub count: usize,
    /// Whether the choice is on.
    pub active: bool,
}

/// A titled group of choices in the sidebar, such as the categories.
#[derive(Debug, Clone)]
pub struct FacetGroup<'a> {
    /// Heading of the group.
    pub title: &'a str,
    /// The choices, most common first.
    pub items: Vec<FacetItem<'a>>,
}

/// Everything the Models view shows.
#[derive(Debug, Clone)]
pub struct CatalogView<'a> {
    /// Search text.
    pub query: &'a str,
    /// Active filters as (query parameter, value), kept as hidden fields of the search form.
    pub filters: Vec<(&'a str, &'a str)>,
    /// Sidebar groups.
    pub facets: Vec<FacetGroup<'a>>,
    /// The models on this page, in the order of `sort`.
    pub models: Vec<ModelRow<'a>>,
    /// Models that match, on all pages.
    pub total: u64,
    /// Page shown, counted from 1.
    pub page: u32,
    /// Number of pages, at least 1.
    pub pages: u32,
    /// Address of the previous page, when there is one.
    pub prev: Option<String>,
    /// Address of the next page, when there is one.
    pub next: Option<String>,
    /// Sort order in effect: `updated`, `name` or `size`.
    pub sort: &'a str,
}

/// Sort orders offered by the search form, as (value, label).
const SORT_OPTIONS: [(&str, &str); 3] = [
    ("updated", "Recently updated"),
    ("name", "Name"),
    ("size", "Size"),
];

/// The landing page: the search form and the latest models in two columns, over a dust
/// background that fills the window behind the page. Typing in the search form filters the list in
/// place (`search.js`); Enter does the same, and without script it opens the Models view.
/// Shown at `/` to visitors who are not signed in.
#[must_use]
pub fn landing_page(viewer: Option<&Viewer<'_>>, models: &[ModelRow<'_>]) -> Markup {
    let hero = html! {
        section class="hero" aria-labelledby="hero-title" {
            div class="hero-inner" {
                div class="hero-mark" { (layout::logo("logo-animated", 72)) }
                h1 id="hero-title" class="hero-title" { "Models, versioned and in your hands" }
                p class="hero-lede" {
                    "Browse, pull and publish models on infrastructure you control."
                }
                (search_form("", &[], None, SearchBar::Hero))
            }
        }
    };
    layout::page_with_hero(
        viewer,
        "Kipu",
        &hero,
        html! {
            section class="latest" aria-labelledby="latest-title" {
                div class="section-head" {
                    h2 id="latest-title" class="section-title" data-live-title="Matching models" {
                        "Latest models"
                    }
                }
                div data-live="results" {
                    @if models.is_empty() {
                        (empty_slate(viewer))
                    } @else {
                        (model_list(models))
                    }
                }
            }
        },
    )
}

/// The Models view: a sidebar of categories and other filters beside the search form and the
/// matching models. A signed-in viewer gets a "+" button after Search that starts a new model.
#[must_use]
pub fn models_page(viewer: Option<&Viewer<'_>>, view: &CatalogView<'_>) -> Markup {
    layout::page_for(
        viewer,
        "Models",
        html! {
            div class="page-head" {
                (page_title("Models"))
            }
            div class="catalog" {
                (sidebar(view))
                div class="catalog-main" {
                    (search_form(
                        view.query,
                        &view.filters,
                        Some(view.sort),
                        if viewer.is_some() { SearchBar::WithCreate } else { SearchBar::Plain },
                    ))
                    div data-live="results" { (results(viewer, view)) }
                }
            }
        },
    )
}

/// Where the search form is shown, which decides its size and whether it offers "+".
#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchBar {
    /// Large, inside the landing hero, with no button: typing or Enter searches.
    Hero,
    /// The Models view for a visitor.
    Plain,
    /// The Models view for a signed-in person: a "+" button creates a model.
    WithCreate,
}

/// The search form: a GET form, so a result can be bookmarked. Active filters travel along as
/// hidden fields, so searching narrows the current view instead of resetting it. `sort` is the
/// order in effect; `None` leaves out the sort select, as on the landing page.
fn search_form(
    query: &str,
    filters: &[(&str, &str)],
    sort: Option<&str>,
    bar: SearchBar,
) -> Markup {
    let class = if bar == SearchBar::Hero {
        "search-bar search-bar-hero"
    } else {
        "search-bar"
    };
    html! {
        form class=(class) action="/models" method="get" role="search" data-live-search {
            @for (name, value) in filters {
                input type="hidden" name=(name) value=(value);
            }
            label class="search-field" {
                (icons::search())
                span class="visually-hidden" { "Search models by name" }
                input type="search" name="q" value=(query) placeholder="Search models" autocomplete="off";
            }
            @if let Some(sort) = sort {
                (sort_select(sort))
            }
            @if bar != SearchBar::Hero {
                button class="btn btn-primary" type="submit" { "Search" }
            }
            @if bar == SearchBar::WithCreate {
                a class="btn btn-default btn-icon" href="/models/new"
                    aria-label="New model" title="New model" { (icons::plus()) }
            }
        }
    }
}

/// The sort select. It submits with the search button; with script, changing it searches at once.
fn sort_select(sort: &str) -> Markup {
    html! {
        select class="input sort-select" name="sort" aria-label="Sort models" {
            @for (value, label) in SORT_OPTIONS {
                option value=(value) selected[value == sort] { (label) }
            }
        }
    }
}

/// The sidebar: one list per group, a mark on the choices that are on, and a way to clear them.
fn sidebar(view: &CatalogView<'_>) -> Markup {
    let any_active = !view.filters.is_empty();
    html! {
        aside class="sidebar" aria-label="Filter models" data-live="sidebar" {
            @if any_active {
                a class="sidebar-clear" href=(clear_href(view.query)) { "Clear filters" }
            }
            @for group in &view.facets {
                @if !group.items.is_empty() {
                    section class="facet" {
                        h2 class="facet-title" { (group.title) }
                        ul class="facet-list" {
                            @for item in &group.items {
                                li {
                                    a href=(item.href)
                                        aria-current=[item.active.then_some("true")] {
                                        span class="facet-label" { (item.label) }
                                        span class="facet-count" { (item.count) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Address of the Models view with the search text and no filters.
fn clear_href(query: &str) -> String {
    if query.is_empty() {
        "/models".to_owned()
    } else {
        format!("/models?q={}", encode_query(query))
    }
}

/// Percent-encoding of a query value: every byte but unreserved ASCII.
#[must_use]
pub fn encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// The list of matching models, or the reason there are none.
fn results(viewer: Option<&Viewer<'_>>, view: &CatalogView<'_>) -> Markup {
    let narrowed = !view.query.is_empty() || !view.filters.is_empty();
    html! {
        @if !view.models.is_empty() {
            p class="muted result-count" { (count_text(view.total)) }
            (model_list(&view.models))
            (pager(view.page, view.pages, view.prev.as_deref(), view.next.as_deref()))
        } @else if narrowed {
            (blank_slate(
                &icons::search(),
                "No models match",
                "Try a shorter name, or clear the filters to see every model you can see.",
                &html! { a class="btn btn-default" href="/models" { "Clear search and filters" } },
            ))
        } @else {
            (empty_slate(viewer))
        }
    }
}

/// The count above the list: "1 model" or "183 models".
fn count_text(count: u64) -> String {
    let noun = if count == 1 { "model" } else { "models" };
    format!("{count} {noun}")
}

/// Links to the neighbouring pages and the position in the list. Nothing is shown when the
/// matches fit on one page.
#[must_use]
pub fn pager(page: u32, pages: u32, prev: Option<&str>, next: Option<&str>) -> Markup {
    html! {
        @if pages > 1 {
            nav class="pager" aria-label="Pages" {
                @if let Some(prev) = prev {
                    a class="btn btn-default" href=(prev) rel="prev" { "Previous" }
                }
                span class="pager-status" { "Page " (page) " of " (pages) }
                @if let Some(next) = next {
                    a class="btn btn-default" href=(next) rel="next" { "Next" }
                }
            }
        }
    }
}

/// The blank slate of an instance with no models, with the commands that publish the first.
fn empty_slate(viewer: Option<&Viewer<'_>>) -> Markup {
    html! {
        (blank_slate(
            &icons::globe(),
            "No models yet",
            "Models you can see will be listed here. Push your first model from the command line.",
            &html! {},
        ))
        (command_snippet(&first_push_commands(viewer)))
    }
}

/// The commands an empty instance suggests. A signed-in viewer is shown how to create a model
/// in their namespace before pushing to it; anonymous visitors get the generic push command.
fn first_push_commands(viewer: Option<&Viewer<'_>>) -> String {
    match viewer {
        None => "kipu push ./my-model".to_owned(),
        Some(viewer) => {
            let handle = viewer.handle;
            format!(
                "kipu model create {handle}/my-model\nkipu push ./my-model --to {handle}/my-model"
            )
        }
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
