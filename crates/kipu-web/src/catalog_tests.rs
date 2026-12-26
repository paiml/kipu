// SPDX-License-Identifier: Apache-2.0
use kipu_core::Visibility;

use super::*;
use crate::components::shows_badge;
use crate::layout::assert_document_rules;

fn viewer() -> Viewer<'static> {
    Viewer {
        handle: "ada",
        instance_admin: false,
        csrf: "c",
    }
}

fn row(name: &'static str, visibility: Visibility) -> ModelRow<'static> {
    ModelRow {
        name,
        href: "/models/ada/x",
        visibility,
        summary: "Small weights",
        topic: None,
    }
}

fn view(models: Vec<ModelRow<'_>>) -> CatalogView<'_> {
    let total = u64::try_from(models.len()).expect("a short list");
    CatalogView {
        query: "",
        filters: Vec::new(),
        facets: Vec::new(),
        models,
        total,
        page: 1,
        pages: 1,
        prev: None,
        next: None,
        sort: "updated",
    }
}

/// A view of page `page` out of `pages`, with links to the neighbours when they exist.
fn paged(page: u32, pages: u32) -> CatalogView<'static> {
    CatalogView {
        total: 183,
        page,
        pages,
        prev: (page > 1).then(|| format!("/models?page={}", page - 1)),
        next: (page < pages).then(|| format!("/models?page={}", page + 1)),
        ..view(vec![row("ada/a", Visibility::Public)])
    }
}

fn facet(label: &'static str, active: bool) -> FacetGroup<'static> {
    FacetGroup {
        title: "Categories",
        items: vec![FacetItem {
            label,
            href: format!("/models?category={label}"),
            count: 3,
            active,
        }],
    }
}

#[test]
fn the_landing_page_has_a_hero_with_the_search_form_and_no_explore_heading() {
    let out = landing_page(None, &[row("ada/a", Visibility::Public)]).into_string();
    assert_document_rules(&out);
    let hero = out.split("class=\"container\"").next().expect("hero first");
    assert!(hero.contains("class=\"void-dust\" data-void-dust aria-hidden=\"true\""));
    assert!(
        !hero.contains("Search</button>"),
        "typing or Enter searches: there is no button"
    );
    assert!(hero.contains("data-live-search"));
    assert!(
        hero.contains("role=\"search\""),
        "the search bar is in the hero"
    );
    assert!(hero.contains("action=\"/models\""));
    assert!(
        hero.contains("/static/logo-animated.svg"),
        "the animated mark is in the hero"
    );
    assert!(
        !out.contains("Explore"),
        "Explore appears nowhere on the landing page"
    );
    assert_eq!(out.matches("role=\"search\"").count(), 1);
}

#[test]
fn the_landing_page_lists_models_in_a_grid_under_latest_models() {
    let rows = [
        row("ada/a", Visibility::Public),
        row("ada/b", Visibility::Public),
    ];
    let out = landing_page(None, &rows).into_string();
    assert!(out.contains("Latest models"));
    assert!(out.contains("class=\"model-grid\""));
    assert_eq!(out.matches("class=\"model-card\"").count(), 2);
    assert!(!out.contains("Browse all models"));
    assert!(out.contains("data-live=\"results\""));
    assert!(out.contains("data-live-title=\"Matching models\""));
}

#[test]
fn the_landing_page_of_an_empty_instance_offers_the_push_command() {
    let out = landing_page(None, &[]).into_string();
    assert!(out.contains("No models yet"));
    assert!(out.contains("data-copy=\"kipu push ./my-model\""));
    assert!(!out.contains("kipu model create"));
}

#[test]
fn a_signed_in_empty_view_shows_create_then_push_for_their_namespace() {
    let out = models_page(Some(&viewer()), &view(Vec::new())).into_string();
    assert!(out.contains("kipu model create ada/my-model"));
    assert!(out.contains("kipu push ./my-model --to ada/my-model"));
}

#[test]
fn only_restricted_models_carry_a_visibility_badge() {
    let rows = [
        row("ada/open", Visibility::Public),
        row("ada/secret", Visibility::Private),
    ];
    let out = model_list(&rows).into_string();
    assert!(!out.contains("badge-public"));
    assert_eq!(out.matches("class=\"badge ").count(), 1);
    assert!(out.contains("badge-private"));
    assert!(!shows_badge(Visibility::Public));
    assert!(shows_badge(Visibility::Internal));
}

#[test]
fn a_model_card_shows_its_topic_when_there_is_one() {
    let with = ModelRow {
        topic: Some("ocr"),
        ..row("ada/a", Visibility::Public)
    };
    assert!(model_list(&[with])
        .into_string()
        .contains("<span class=\"topic\">ocr</span>"));
    assert!(!model_list(&[row("ada/a", Visibility::Public)])
        .into_string()
        .contains("topic"));
}

#[test]
fn the_models_view_has_a_sidebar_beside_the_search_and_the_list() {
    let mut view = view(vec![row("ada/a", Visibility::Public)]);
    view.facets = vec![facet("ocr", false)];
    let out = models_page(None, &view).into_string();
    assert_document_rules(&out);
    assert!(out
        .contains("<aside class=\"sidebar\" aria-label=\"Filter models\" data-live=\"sidebar\">"));
    assert!(out.contains("<h2 class=\"facet-title\">Categories</h2>"));
    assert!(out.contains("href=\"/models?category=ocr\""));
    assert!(out.contains("<span class=\"facet-count\">3</span>"));
    assert!(out.contains("1 model<"));
    assert!(
        !out.contains("href=\"/models/new\""),
        "visitors cannot create models"
    );
    assert!(!out.contains("Clear filters"));
}

#[test]
fn an_active_choice_is_marked_and_filters_can_be_cleared() {
    let mut view = view(vec![row("ada/a", Visibility::Public)]);
    view.query = "bert base";
    view.filters = vec![("category", "ocr")];
    view.facets = vec![facet("ocr", true)];
    let out = models_page(Some(&viewer()), &view).into_string();
    assert!(out.contains("aria-current=\"true\""));
    assert!(out.contains("href=\"/models?q=bert%20base\">Clear filters</a>"));
    assert!(out.contains("<input type=\"hidden\" name=\"category\" value=\"ocr\">"));
    assert!(out.contains("value=\"bert base\""));
    assert!(out.contains("href=\"/models/new\" aria-label=\"New model\" title=\"New model\">"));
    let search = out.find("type=\"submit\">Search</button>").unwrap();
    assert!(
        out.find("href=\"/models/new\"").unwrap() > search,
        "the + follows Search"
    );
    assert!(!out.contains(">New model</a>"), "no text button any more");
}

#[test]
fn an_empty_group_is_left_out_of_the_sidebar() {
    let mut view = view(Vec::new());
    view.facets = vec![FacetGroup {
        title: "Libraries",
        items: Vec::new(),
    }];
    assert!(!models_page(None, &view).into_string().contains("Libraries"));
}

#[test]
fn no_match_explains_itself_and_offers_a_way_back() {
    let mut view = view(Vec::new());
    view.query = "zzz";
    let out = models_page(None, &view).into_string();
    assert!(out.contains("No models match"));
    assert!(out.contains("href=\"/models\">Clear search and filters</a>"));
    assert!(!out.contains("No models yet"));
}

#[test]
fn model_names_summaries_and_queries_are_escaped() {
    let rows = [ModelRow {
        name: "<script>alert(1)</script>",
        summary: "<script>alert(1)</script>",
        ..row("x", Visibility::Public)
    }];
    let mut view = view(rows.to_vec());
    view.query = "\"><script>alert(2)</script>";
    let out = models_page(None, &view).into_string();
    assert!(!out.contains("<script>alert"));
    assert!(out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn query_values_are_percent_encoded() {
    assert_eq!(encode_query("a b&c=d/é"), "a%20b%26c%3Dd%2F%C3%A9");
    assert_eq!(encode_query("bert-base_v1.0~"), "bert-base_v1.0~");
}

#[test]
fn the_header_follows_the_viewer() {
    let anonymous = landing_page(None, &[]).into_string();
    assert!(anonymous.contains("href=\"/login\""));
    let signed_in = models_page(Some(&viewer()), &view(Vec::new())).into_string();
    assert!(signed_in.contains("action=\"/logout\""));
    assert!(!signed_in.contains("href=\"/login\""));
}

#[test]
fn one_page_shows_no_pager() {
    let out = models_page(None, &paged(1, 1)).into_string();
    assert!(!out.contains("aria-label=\"Pages\""));
    assert!(!out.contains("class=\"pager\""));
}

#[test]
fn a_middle_page_links_both_neighbours_and_says_where_it_is() {
    let out = models_page(None, &paged(2, 7)).into_string();
    assert!(out.contains("<nav class=\"pager\" aria-label=\"Pages\">"));
    assert!(out.contains("Page 2 of 7"));
    assert!(out.contains("href=\"/models?page=1\" rel=\"prev\">Previous</a>"));
    assert!(out.contains("href=\"/models?page=3\" rel=\"next\">Next</a>"));
}

#[test]
fn the_first_and_last_pages_link_one_way_only() {
    let first = models_page(None, &paged(1, 7)).into_string();
    assert!(!first.contains("rel=\"prev\""));
    assert!(first.contains("rel=\"next\""));
    let last = models_page(None, &paged(7, 7)).into_string();
    assert!(last.contains("rel=\"prev\""));
    assert!(!last.contains("rel=\"next\""));
    assert!(last.contains("Page 7 of 7"));
}

#[test]
fn the_pager_sits_inside_the_live_results() {
    let out = models_page(None, &paged(2, 7)).into_string();
    let results = out.find("data-live=\"results\"").expect("results");
    let pager = out.find("aria-label=\"Pages\"").expect("pager");
    assert!(results < pager);
    assert!(out.find("data-live=\"sidebar\"").expect("sidebar") < results);
}

#[test]
fn pager_links_keep_their_query_and_are_escaped() {
    let mut view = paged(2, 7);
    view.prev = Some("/models?q=a%20b&category=ocr&page=1".to_owned());
    view.next = Some("/models?q=\"><b>&page=3".to_owned());
    let out = models_page(None, &view).into_string();
    assert!(out.contains("href=\"/models?q=a%20b&amp;category=ocr&amp;page=1\""));
    assert!(out.contains("href=\"/models?q=&quot;&gt;&lt;b&gt;&amp;page=3\""));
    assert!(!out.contains("<b>"));
}

#[test]
fn the_count_is_the_total_and_uses_the_plural() {
    let mut view = paged(1, 1);
    view.total = 183;
    assert!(models_page(None, &view)
        .into_string()
        .contains("183 models<"));
    view.total = 1;
    assert!(models_page(None, &view).into_string().contains("1 model<"));
    view.total = 0;
    view.models = Vec::new();
    view.query = "zzz";
    assert!(!models_page(None, &view).into_string().contains("models<"));
}

#[test]
fn the_selected_sort_is_marked_and_the_others_are_not() {
    let mut view = view(vec![row("ada/a", Visibility::Public)]);
    view.sort = "size";
    let out = models_page(None, &view).into_string();
    assert!(out.contains("value=\"size\" selected>Size</option>"));
    assert!(out.contains("<option value=\"updated\">Recently updated</option>"));
    assert!(out.contains("<option value=\"name\">Name</option>"));
    assert_eq!(out.matches(" selected>").count(), 1);
}

#[test]
fn the_sort_select_is_in_the_search_form_before_its_button() {
    let out = models_page(None, &view(Vec::new())).into_string();
    let select = out.find("name=\"sort\"").expect("sort select");
    assert!(out.find("<form").expect("form") < select);
    assert!(select < out.find("type=\"submit\">Search</button>").expect("button"));
    assert!(out.contains("aria-label=\"Sort models\""));
}

#[test]
fn the_landing_page_has_no_sort_select() {
    let out = landing_page(None, &[row("ada/a", Visibility::Public)]).into_string();
    assert!(!out.contains("name=\"sort\""));
}
