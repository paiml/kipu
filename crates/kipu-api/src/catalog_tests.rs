// SPDX-License-Identifier: Apache-2.0
//! The landing page and the Models view: ordering, filters, the sidebar and who sees what.

use axum::http::{header, StatusCode};

use super::*;
use crate::auth_tests::get_with;
use crate::card_tests::{page, push_files};
use crate::tests::{send, Fixture, HTML};
use crate::transfer_tests::ada;

fn card(pipeline: &str, tags: &str, library: &str, license: &str) -> String {
    format!(
        "---\nlicense: {license}\npipeline_tag: {pipeline}\nlibrary_name: {library}\ntags: [{tags}]\n---\n# Card\n"
    )
}

#[test]
fn filters_are_trimmed_cut_and_lower_cased_but_the_search_keeps_its_case() {
    let long = "x".repeat(300);
    let cleaned = Filters {
        q: Some("  Bert Base ".to_owned()),
        category: Some(" OCR ".to_owned()),
        library: Some("   ".to_owned()),
        license: Some(long),
        owner: None,
    }
    .cleaned();
    assert_eq!(cleaned.query(), "Bert Base");
    assert_eq!(cleaned.category.as_deref(), Some("ocr"));
    assert_eq!(cleaned.library, None);
    assert_eq!(cleaned.license.map(|l| l.len()), Some(MAX_TEXT_CHARS));
}

#[test]
fn a_listing_leaves_out_its_defaults_and_keeps_the_rest() {
    assert_eq!(Listing::default().href(), "/models");
    let search = Listing {
        filters: Filters {
            q: Some("a b".to_owned()),
            ..Filters::default()
        },
        sort: Sort::Name,
        page: 3,
    };
    assert_eq!(search.href(), "/models?q=a%20b&sort=name&page=3");
    assert_eq!(search.on_page(1).href(), "/models?q=a%20b&sort=name");
    assert_eq!(
        search.on_page(2).on_page(1).href(),
        "/models?q=a%20b&sort=name"
    );
}

#[test]
fn a_facet_link_toggles_its_choice_and_goes_back_to_the_first_page() {
    let counted: Vec<Counted> = vec![("Categories", "category", vec![("ocr".to_owned(), 2)])];
    let search = Listing {
        filters: Filters {
            q: Some("a b".to_owned()),
            ..Filters::default()
        },
        sort: Sort::Name,
        page: 3,
    };
    let groups = facet_groups(&counted, &search);
    assert_eq!(
        groups[0].items[0].href,
        "/models?q=a%20b&category=ocr&sort=name"
    );
    assert!(!groups[0].items[0].active);
    let on = Listing {
        filters: Filters {
            category: Some("ocr".to_owned()),
            ..Filters::default()
        },
        sort: Sort::Size,
        page: 2,
    };
    let groups = facet_groups(&counted, &on);
    assert_eq!(groups[0].items[0].href, "/models?sort=size");
    assert!(groups[0].items[0].active);
}

#[test]
fn the_most_common_choices_come_first_and_a_chosen_one_is_kept() {
    let counted: Vec<(String, u64)> = (0..20)
        .map(|index| (format!("c{index:02}"), 100 - index))
        .collect();
    let shown = top(counted.clone(), None);
    assert_eq!(shown.len(), MAX_CHOICES);
    assert_eq!(shown[0], ("c00".to_owned(), 100));
    assert!(!shown.iter().any(|(value, _)| value == "c19"));
    let kept = top(counted, Some("c19"));
    assert_eq!(kept.len(), MAX_CHOICES + 1);
    assert_eq!(kept.last().map(|(v, _)| v.as_str()), Some("c19"));
}

#[test]
fn a_facet_value_the_filter_would_cut_short_is_not_offered() {
    let long = "x".repeat(MAX_TEXT_CHARS + 1);
    let shown = top(vec![(long, 3), ("ocr".to_owned(), 1)], None);
    assert_eq!(shown, vec![("ocr".to_owned(), 1)]);
}

#[test]
fn a_page_that_is_not_a_whole_number_from_one_is_the_first_page() {
    for text in ["-1", "abc", "0", "1.5", "", "99999999999999999999"] {
        assert_eq!(parse_page(Some(text)), 1, "{text}");
    }
    assert_eq!(parse_page(None), 1);
    assert_eq!(parse_page(Some(" 3 ")), 3);
}

#[test]
fn an_unknown_sort_is_the_default_order() {
    assert_eq!(Sort::parse(Some("<script>")), Sort::Updated);
    assert_eq!(Sort::parse(None), Sort::Updated);
    assert_eq!(Sort::parse(Some("name")), Sort::Name);
    assert_eq!(Sort::parse(Some("size")), Sort::Size);
}

#[test]
fn a_page_holds_thirty_models_and_an_empty_list_is_one_page() {
    assert_eq!(pages_of(0), 1);
    assert_eq!(pages_of(30), 1);
    assert_eq!(pages_of(31), 2);
    assert_eq!(pages_of(65), 3);
}

/// A server with `ada/older` and then `ada/newer`, whose cards differ in task and license.
async fn older_and_newer() -> Fixture {
    let (fx, token, id) = ada().await;
    let older = card("text-generation", "llm, demo", "aprender", "apache-2.0");
    let newer = card("image-to-text", "ocr", "aprender", "mit");
    push_files(
        &fx,
        &token,
        id,
        "older",
        &[("README.md", older.as_bytes())],
        Vec::new(),
    )
    .await;
    push_files(
        &fx,
        &token,
        id,
        "newer",
        &[("README.md", newer.as_bytes())],
        Vec::new(),
    )
    .await;
    fx
}

#[tokio::test]
async fn the_models_view_lists_newest_first_with_a_sidebar_and_filters() {
    let fx = older_and_newer().await;
    let (status, html) = page(&fx, "/models").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.find("ada/newer") < html.find("ada/older"),
        "newest first"
    );
    for choice in [
        "category=ocr",
        "category=llm",
        "library=aprender",
        "license=mit",
        "owner=ada",
    ] {
        assert!(
            html.contains(&format!("href=\"/models?{choice}\"")),
            "{choice}: {html}"
        );
    }
    assert!(html.contains("2 models"));
    assert!(
        !html.contains("badge-public"),
        "public is the default and has no pill"
    );

    let (_, ocr) = page(&fx, "/models?category=ocr").await;
    assert!(ocr.contains("ada/newer") && !ocr.contains("ada/older</a>"));
    assert!(ocr.contains("1 model<"));
    assert!(ocr.contains("aria-current=\"true\""));
    assert!(ocr.contains("name=\"category\" value=\"ocr\""));
    let (_, none) = page(&fx, "/models?category=ocr&license=apache-2.0").await;
    assert!(none.contains("No models match"));
    let (_, search) = page(&fx, "/models?q=OLD").await;
    assert!(search.contains("ada/older") && !search.contains("ada/newer</a>"));
    let (_, upper) = page(&fx, "/models?category=OCR").await;
    assert!(
        upper.contains("ada/newer"),
        "choices are not case sensitive"
    );
}

#[tokio::test]
async fn the_view_never_shows_a_model_the_caller_cannot_see() {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "open",
        &[("README.md", card("a", "b", "c", "d").as_bytes())],
        Vec::new(),
    )
    .await;
    assert_eq!(
        crate::transfer_tests::create(&fx, &token, "hidden", "private").await,
        StatusCode::CREATED
    );
    let (_, html) = page(&fx, "/models").await;
    assert!(html.contains("ada/open") && !html.contains("ada/hidden"));
    let cookie = signed_in_cookie_for_ada(&fx).await;
    let signed = send(&fx.app, get_with("/models", Some(&cookie), Some(HTML))).await;
    let html = crate::tests::text_of(signed).await;
    assert!(
        html.contains("ada/hidden"),
        "the owner sees their private model"
    );
    assert!(html.contains("badge-private"));
    assert!(html.contains("action=\"/logout\""));
}

async fn signed_in_cookie_for_ada(fx: &crate::tests::Fixture) -> String {
    let response = crate::auth_tests::sign_in(fx, "ada", crate::tests::PASSWORD, None).await;
    format!(
        "kipu_session={}",
        crate::auth_tests::session_value_of(&response).unwrap()
    )
}

/// A fixture with ada's model `m`, whose card is about OCR.
async fn ada_with_one_card() -> Fixture {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "m",
        &[("README.md", card("ocr", "x", "y", "mit").as_bytes())],
        Vec::new(),
    )
    .await;
    fx
}

#[tokio::test]
async fn a_visitor_gets_the_landing_page_and_a_signed_in_person_is_sent_to_the_models() {
    let fx = ada_with_one_card().await;
    let (status, html) = page(&fx, "/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("data-void-dust") && html.contains("Latest models"));
    assert!(html.contains("ada/m") && html.contains("<span class=\"topic\">ocr</span>"));
    assert!(html.contains("/static/landing.js"));

    let cookie = signed_in_cookie_for_ada(&fx).await;
    let response = send(&fx.app, get_with("/", Some(&cookie), Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/models");

    let old = send(&fx.app, get_with("/?q=bert", None, Some(HTML))).await;
    assert_eq!(old.status(), StatusCode::SEE_OTHER);
    assert_eq!(old.headers()[header::LOCATION], "/models?q=bert");
}

#[tokio::test]
async fn a_model_without_a_card_still_lists_with_no_categories() {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "bare",
        &[("weights.bin", b"abc")],
        Vec::new(),
    )
    .await;
    assert_eq!(
        crate::transfer_tests::create(&fx, &token, "empty", "public").await,
        StatusCode::CREATED
    );
    let (_, html) = page(&fx, "/models").await;
    assert!(html.contains("ada/bare") && html.contains("ada/empty"));
    assert!(html.contains("Nothing pushed yet"));
    assert!(
        html.find("ada/bare") < html.find("ada/empty"),
        "nothing pushed sorts last"
    );
}

/// Every value a restricted model's card carries, so a leak into a page is easy to spot.
const SECRETS: [&str; 4] = ["secret-task", "secret-tag", "secret-lib", "secret-license"];

async fn restricted_model(visibility: kipu_core::Visibility) -> Fixture {
    let (fx, token, id) = ada().await;
    push_files(
        &fx,
        &token,
        id,
        "open",
        &[(
            "README.md",
            card("open-task", "open-tag", "open-lib", "mit").as_bytes(),
        )],
        Vec::new(),
    )
    .await;
    let secret = card("secret-task", "secret-tag", "secret-lib", "secret-license");
    push_files(
        &fx,
        &token,
        id,
        "secret",
        &[("README.md", secret.as_bytes())],
        Vec::new(),
    )
    .await;
    let repo = fx
        .state
        .meta
        .get_repo("ada", "secret")
        .await
        .unwrap()
        .unwrap();
    fx.state
        .meta
        .set_visibility(repo.id, visibility)
        .await
        .unwrap();
    crate::auth_tests::add_grace(&fx).await;
    fx
}

#[tokio::test]
async fn a_private_models_card_values_reach_nobody_but_its_owner() {
    let fx = restricted_model(kipu_core::Visibility::Private).await;
    let grace = crate::settings_tests::session_for(&fx, "grace", crate::tests::PASSWORD).await;
    for path in ["/", "/models"] {
        let anonymous =
            crate::tests::text_of(send(&fx.app, get_with(path, None, Some(HTML))).await).await;
        let member =
            crate::tests::text_of(send(&fx.app, get_with(path, Some(&grace), Some(HTML))).await)
                .await;
        for secret in SECRETS.iter().chain(&["ada/secret"]) {
            assert!(
                !anonymous.contains(secret),
                "{path} shows {secret} to a visitor"
            );
            assert!(
                !member.contains(secret),
                "{path} shows {secret} to another member"
            );
        }
    }
    // Asking for a hidden value by name finds nothing: the filter echoes only what was typed.
    for path in ["/models?category=secret-task", "/models?q=secret"] {
        for cookie in [None, Some(grace.as_str())] {
            let html =
                crate::tests::text_of(send(&fx.app, get_with(path, cookie, Some(HTML))).await)
                    .await;
            assert!(
                html.contains("No models match") && !html.contains("ada/secret"),
                "{path}"
            );
        }
    }
    let owner = signed_in_cookie_for_ada(&fx).await;
    let own =
        crate::tests::text_of(send(&fx.app, get_with("/models", Some(&owner), Some(HTML))).await)
            .await;
    assert!(own.contains("category=secret-task") && own.contains("ada/secret"));
    let counted = crate::tests::text_of(
        send(
            &fx.app,
            get_with("/models?q=open", Some(&owner), Some(HTML)),
        )
        .await,
    )
    .await;
    assert!(
        !counted.contains("secret-task"),
        "counts follow the search, even for the owner"
    );
}

#[tokio::test]
async fn an_internal_model_is_for_signed_in_people_only() {
    let fx = restricted_model(kipu_core::Visibility::Internal).await;
    let grace = crate::settings_tests::session_for(&fx, "grace", crate::tests::PASSWORD).await;
    let anonymous =
        crate::tests::text_of(send(&fx.app, get_with("/models", None, Some(HTML))).await).await;
    assert!(!anonymous.contains("secret-task") && !anonymous.contains("ada/secret"));
    let member =
        crate::tests::text_of(send(&fx.app, get_with("/models", Some(&grace), Some(HTML))).await)
            .await;
    assert!(member.contains("ada/secret") && member.contains("category=secret-task"));
}

#[tokio::test]
async fn a_signed_in_list_is_never_kept_by_a_shared_cache() {
    let fx = restricted_model(kipu_core::Visibility::Private).await;
    let owner = signed_in_cookie_for_ada(&fx).await;
    let signed = send(&fx.app, get_with("/models", Some(&owner), Some(HTML))).await;
    assert_eq!(signed.headers()[header::CACHE_CONTROL], "private, no-store");
}

/// Creates `count` empty public models of ada, named `pg00`, `pg01` and so on.
async fn many_models(fx: &Fixture, token: &str, count: u32) {
    for index in 0..count {
        let name = format!("pg{index:02}");
        let status = crate::transfer_tests::create(fx, token, &name, "public").await;
        assert_eq!(status, StatusCode::CREATED, "{name}");
    }
}

#[tokio::test]
async fn the_list_pages_thirty_at_a_time_and_a_page_past_the_end_is_the_last() {
    let (fx, token, _) = ada().await;
    many_models(&fx, &token, 65).await;
    let (_, first) = page(&fx, "/models").await;
    assert!(first.contains("65 models") && first.contains("Page 1 of 3"));
    assert!(first.contains("ada/pg29") && !first.contains("ada/pg30"));
    assert!(first.contains("href=\"/models?page=2\""), "next: {first}");
    let (_, second) = page(&fx, "/models?page=2").await;
    assert!(second.contains("ada/pg30") && second.contains("Page 2 of 3"));
    assert!(!second.contains("ada/pg29") && !second.contains("ada/pg60"));
    assert!(second.contains("rel=\"prev\"") && second.contains("rel=\"next\""));
    let (status, last) = page(&fx, "/models?page=3").await;
    assert_eq!(status, StatusCode::OK);
    assert!(last.contains("ada/pg64") && !last.contains("ada/pg59"));
    let (status, beyond) = page(&fx, "/models?page=99").await;
    assert_eq!(status, StatusCode::OK);
    assert!(beyond.contains("ada/pg64") && beyond.contains("Page 3 of 3"));
}

#[tokio::test]
async fn pager_links_keep_the_search_and_the_sort() {
    let (fx, token, _) = ada().await;
    many_models(&fx, &token, 65).await;
    let (_, first) = page(&fx, "/models?q=pg&sort=name").await;
    assert!(
        first.contains("href=\"/models?q=pg&amp;sort=name&amp;page=2\""),
        "{first}"
    );
    let (_, second) = page(&fx, "/models?q=pg&sort=name&page=2").await;
    assert!(
        second.contains("href=\"/models?q=pg&amp;sort=name&amp;page=3\""),
        "{second}"
    );
    assert!(
        second.contains("href=\"/models?q=pg&amp;sort=name\""),
        "{second}"
    );
}

#[tokio::test]
async fn hostile_page_and_sort_values_show_the_first_page() {
    let (fx, token, _) = ada().await;
    many_models(&fx, &token, 31).await;
    let queries = [
        "page=-1",
        "page=abc",
        "page=0",
        "page=99999999999999999999",
        "page=%00",
        "sort=%3Cscript%3E",
        "sort=bogus&page=%20",
        "sort=name%27%20OR%201%3D1",
    ];
    for query in queries {
        let (status, html) = page(&fx, &format!("/models?{query}")).await;
        assert_eq!(status, StatusCode::OK, "{query}");
        assert!(
            html.contains("ada/pg00") && html.contains("Page 1 of 2"),
            "{query}"
        );
        assert!(!html.contains("<script>"), "{query}");
    }
}

#[tokio::test]
async fn a_word_of_the_card_finds_its_model() {
    let (fx, token, id) = ada().await;
    let body = "# Card\nTrained for medical segmentation of retinas.\n";
    push_files(
        &fx,
        &token,
        id,
        "scan",
        &[("README.md", body.as_bytes())],
        Vec::new(),
    )
    .await;
    let (_, found) = page(&fx, "/models?q=retinas").await;
    assert!(found.contains("ada/scan") && found.contains("1 model<"));
    let (_, none) = page(&fx, "/models?q=bridges").await;
    assert!(none.contains("No models match"));
}

#[tokio::test]
async fn totals_and_counts_leave_out_what_a_visitor_cannot_see() {
    let fx = restricted_model(kipu_core::Visibility::Private).await;
    let (_, html) = page(&fx, "/models").await;
    assert!(html.contains("1 model<"), "{html}");
    assert!(html.contains("open-task") && !html.contains("secret-task"));
    for secret in SECRETS {
        assert!(!html.contains(secret), "{secret}");
    }
    let owner = signed_in_cookie_for_ada(&fx).await;
    let own =
        crate::tests::text_of(send(&fx.app, get_with("/models", Some(&owner), Some(HTML))).await)
            .await;
    assert!(own.contains("2 models") && own.contains("secret-task"));
}

#[tokio::test]
async fn a_persons_namespace_page_lists_what_the_caller_may_see() {
    let fx = restricted_model(kipu_core::Visibility::Private).await;
    let (status, html) = page(&fx, "/models/ada").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("ada/open") && !html.contains("ada/secret"));
    assert!(!html.contains("secret-task"));
    let owner = signed_in_cookie_for_ada(&fx).await;
    let signed = crate::tests::text_of(
        send(&fx.app, get_with("/models/ada", Some(&owner), Some(HTML))).await,
    )
    .await;
    assert!(signed.contains("ada/secret") && signed.contains("badge-private"));
}
