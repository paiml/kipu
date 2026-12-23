// SPDX-License-Identifier: Apache-2.0
//! The browser side of model settings: the settings tab, visibility, deletion with a typed name,
//! and restoring from the deleted list.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_meta::RepoState;

use crate::auth_tests::get_with;
use crate::browser_tests::{browser, page, post_form, FORM};
use crate::tests::{encode, send, text_of, Fixture, HTML};
use crate::transfer_tests::{ada, create};

async fn state_of(fx: &Fixture, name: &str) -> RepoState {
    fx.state
        .meta
        .get_repo("ada", name)
        .await
        .unwrap()
        .unwrap()
        .state
}

#[tokio::test]
async fn the_owner_sees_the_settings_tab_and_forms() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx, "ada").await;
    let (status, html) = page(&fx, &b, "/models/ada/m/settings").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("action=\"/models/ada/m/settings/visibility\""));
    assert!(html.contains("action=\"/models/ada/m/settings/delete\""));
    assert!(html.contains("<option value=\"view_only\">"));
    let (_, card) = page(&fx, &b, "/models/ada/m").await;
    assert!(
        card.contains("href=\"/models/ada/m/settings\""),
        "the tab is offered"
    );
}

#[tokio::test]
async fn a_visitor_who_cannot_change_settings_gets_not_found() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "open", "public").await;
    let anonymous = send(
        &fx.app,
        get_with("/models/ada/open/settings", None, Some(HTML)),
    )
    .await;
    assert_eq!(anonymous.status(), StatusCode::NOT_FOUND);
    let card = send(&fx.app, get_with("/models/ada/open", None, Some(HTML))).await;
    let html = text_of(card).await;
    assert!(
        !html.contains("/models/ada/open/settings"),
        "no tab for visitors"
    );
}

#[tokio::test]
async fn saving_visibility_changes_it_and_confirms() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx, "ada").await;
    let fields = [("visibility", "view_only")];
    let (status, location, _) =
        post_form(&fx, &b, "/models/ada/m/settings/visibility", &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/models/ada/m/settings?saved=1");
    let repo = fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    assert_eq!(repo.visibility.as_str(), "view_only");
    let (_, html) = page(&fx, &b, &location).await;
    assert!(html.contains("Visibility saved."));
    assert!(html.contains("<option value=\"view_only\" selected>"));
}

#[tokio::test]
async fn an_unknown_visibility_changes_nothing() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx, "ada").await;
    let (status, _, _) = post_form(
        &fx,
        &b,
        "/models/ada/m/settings/visibility",
        &[("visibility", "secret")],
    )
    .await;
    assert!(status.is_client_error());
    let repo = fx.state.meta.get_repo("ada", "m").await.unwrap().unwrap();
    assert_eq!(repo.visibility.as_str(), "private");
}

#[tokio::test]
async fn deleting_needs_the_typed_name_and_can_be_restored() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx, "ada").await;
    let (status, _, html) = post_form(
        &fx,
        &b,
        "/models/ada/m/settings/delete",
        &[("confirm", "m")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(html.contains("That is not the name of this model."));
    assert_eq!(state_of(&fx, "m").await, RepoState::Active);

    let typed = [("confirm", "ada/m")];
    let (status, location, _) = post_form(&fx, &b, "/models/ada/m/settings/delete", &typed).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/settings/deleted?deleted=ada/m");
    assert_eq!(state_of(&fx, "m").await, RepoState::SoftDeleted);
    let gone = send(
        &fx.app,
        get_with("/models/ada/m", Some(&b.header()), Some(HTML)),
    )
    .await;
    assert_eq!(gone.status(), StatusCode::NOT_FOUND);

    let (status, html) = page(&fx, &b, &location).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Deleted ada/m."));
    assert!(html.contains("action=\"/models/ada/m/settings/restore\""));

    let (status, location, _) = post_form(&fx, &b, "/models/ada/m/settings/restore", &[]).await;
    assert_eq!(
        (status, location.as_str()),
        (StatusCode::SEE_OTHER, "/models/ada/m")
    );
    assert_eq!(state_of(&fx, "m").await, RepoState::Active);
}

#[tokio::test]
async fn a_post_without_the_csrf_value_is_refused() {
    let (fx, token, _) = ada().await;
    create(&fx, &token, "m", "private").await;
    let b = browser(&fx, "ada").await;
    let request = Request::builder()
        .method("POST")
        .uri("/models/ada/m/settings/delete")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, b.header())
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&[("confirm", "ada/m")])))
        .unwrap();
    let response = send(&fx.app, request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(state_of(&fx, "m").await, RepoState::Active);
}

#[tokio::test]
async fn the_deleted_list_is_empty_until_something_is_deleted() {
    let (fx, _token, _) = ada().await;
    let b = browser(&fx, "ada").await;
    let (status, html) = page(&fx, &b, "/settings/deleted").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("You have no deleted models."));
}
