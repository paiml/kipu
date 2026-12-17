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
fn a_choice_toggles_and_the_address_carries_every_filter_that_is_on() {
    let base = Filters {
        q: Some("a b".to_owned()),
        ..Filters::default()
    };
    assert_eq!(base.href(), "/models?q=a%20b");
    let on = base.toggled("category", "ocr");
    assert_eq!(on.href(), "/models?q=a%20b&category=ocr");
    assert_eq!(on.active(), vec![("category", "ocr")]);
    let both = on.toggled("owner", "ada");
    assert_eq!(both.href(), "/models?q=a%20b&category=ocr&owner=ada");
    assert_eq!(
        both.toggled("category", "ocr").href(),
        "/models?q=a%20b&owner=ada"
    );
    assert_eq!(Filters::default().href(), "/models");
}

#[test]
fn the_most_common_choices_come_first_and_a_chosen_one_is_kept() {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for index in 0..20 {
        counts.insert(format!("c{index:02}"), 100 - index);
    }
    let shown = top(counts.clone(), None);
    assert_eq!(shown.len(), MAX_CHOICES);
    assert_eq!(shown[0], ("c00".to_owned(), 100));
    assert!(!shown.iter().any(|(value, _)| value == "c19"));
    let kept = top(counts, Some("c19"));
    assert_eq!(kept.len(), MAX_CHOICES + 1);
    assert_eq!(kept.last().map(|(v, _)| v.as_str()), Some("c19"));
}

#[test]
fn facet_links_toggle_and_mark_the_active_choice() {
    let counted: Vec<Counted> = vec![("Categories", "category", vec![("ocr".to_owned(), 2)])];
    let off = facet_groups(&counted, &Filters::default());
    assert_eq!(off[0].items[0].href, "/models?category=ocr");
    assert!(!off[0].items[0].active);
    let on = Filters {
        category: Some("ocr".to_owned()),
        ..Filters::default()
    };
    let active = facet_groups(&counted, &on);
    assert_eq!(active[0].items[0].href, "/models");
    assert!(active[0].items[0].active);
}

#[tokio::test]
async fn the_models_view_lists_newest_first_with_a_sidebar_and_filters() {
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
    assert!(html.contains("data-particles") && html.contains("Latest models"));
    assert!(html.contains("ada/m") && html.contains("<span class=\"topic\">ocr</span>"));
    assert!(html.contains("/static/particles.js"));

    let cookie = signed_in_cookie_for_ada(&fx).await;
    let response = send(&fx.app, get_with("/", Some(&cookie), Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/models");

    let old = send(&fx.app, get_with("/?q=bert", None, Some(HTML))).await;
    assert_eq!(old.status(), StatusCode::SEE_OTHER);
    assert_eq!(old.headers()[header::LOCATION], "/models?q=bert");
}

#[tokio::test]
async fn a_revision_is_read_once_and_the_cache_is_bounded() {
    let fx = ada_with_one_card().await;
    assert!(fx.state.card_meta.is_empty());
    let _ = page(&fx, "/models").await;
    assert_eq!(fx.state.card_meta.len(), 1);
    let _ = page(&fx, "/models").await;
    assert_eq!(
        fx.state.card_meta.len(),
        1,
        "the second listing reuses the entry"
    );
    let meta = crate::state::CardMetaCache::default();
    for index in 0..4097_u32 {
        let digest = kipu_core::Digest::blake3_of(&index.to_le_bytes());
        meta.put(digest, Arc::new(CardMeta::default()));
    }
    assert_eq!(meta.len(), 1, "the cache starts over when it is full");
    assert!(format!("{meta:?}").contains("revisions"));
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

#[test]
fn a_facet_value_the_filter_would_cut_short_is_not_offered() {
    let long = "x".repeat(MAX_TEXT_CHARS + 1);
    let counts = BTreeMap::from([(long, 3), ("ocr".to_owned(), 1)]);
    let shown = top(counts, None);
    assert_eq!(shown, vec![("ocr".to_owned(), 1)]);
}
