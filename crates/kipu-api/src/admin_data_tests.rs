// SPDX-License-Identifier: Apache-2.0
//! The administrator's personal data pages through the real router: who may open them, the typed
//! handle, the blockers, the erasure and what it leaves behind in the list and the audit log.

use axum::http::{header, StatusCode};
use kipu_meta::EraseBlocker;
use kipu_web::privacy::Blocker;

use crate::auth_tests::{account_id, add_grace, get_with};
use crate::browser_tests::{browser, page, post_form, post_with_csrf};
use crate::privacy_pages::blocker_views;
use crate::settings_tests::request;
use crate::tests::{complete_setup, fixture, send, text_of, Fixture, HTML, PASSWORD};

const GRACE_DATA: &str = "/admin/users/grace/data";
const GRACE_EXPORT: &str = "/admin/users/grace/data/export";
const GRACE_ERASE: &str = "/admin/users/grace/data/erase";

/// Whether an account with this handle can still be found.
async fn exists(fx: &Fixture, handle: &str) -> bool {
    fx.state
        .meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .is_some()
}

/// The audit log as text, read as `browser`.
async fn audit_text(fx: &Fixture, browser: &crate::browser_tests::Browser) -> String {
    page(fx, browser, "/admin/audit").await.1
}

/// An instance with `ada` as administrator, `grace` as a member, and both browsers.
async fn two_accounts() -> (
    Fixture,
    crate::browser_tests::Browser,
    crate::browser_tests::Browser,
) {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    let admin = browser(&fx, "ada").await;
    let member = browser(&fx, "grace").await;
    (fx, admin, member)
}

#[tokio::test]
async fn a_member_and_an_anonymous_visitor_are_refused_on_every_route() {
    let (fx, _admin, member) = two_accounts().await;
    for path in [GRACE_DATA, GRACE_EXPORT] {
        let anonymous = send(&fx.app, get_with(path, None, Some(HTML))).await;
        assert_eq!(anonymous.status(), StatusCode::SEE_OTHER, "{path}");
        let refused = page(&fx, &member, path).await;
        assert_eq!(refused.0, StatusCode::FORBIDDEN, "{path}");
    }
    let anonymous = send(
        &fx.app,
        request(
            "POST",
            GRACE_ERASE,
            None,
            Some(HTML),
            &[("confirm_handle", "grace")],
        ),
    )
    .await;
    assert!(anonymous.status().is_redirection() || anonymous.status() == StatusCode::FORBIDDEN);
    let (status, _, _) = post_form(&fx, &member, GRACE_ERASE, &[("confirm_handle", "grace")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(exists(&fx, "grace").await, "nothing was erased");
}

#[tokio::test]
async fn the_erasure_needs_the_csrf_value() {
    let (fx, admin, _member) = two_accounts().await;
    let (status, _, _) = post_with_csrf(
        &fx,
        &admin,
        GRACE_ERASE,
        &[("confirm_handle", "grace")],
        Some("forged"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(exists(&fx, "grace").await);
}

#[tokio::test]
async fn a_wrong_typed_handle_shows_the_page_again_and_erases_nothing() {
    let (fx, admin, _member) = two_accounts().await;
    let (status, _, body) =
        post_form(&fx, &admin, GRACE_ERASE, &[("confirm_handle", "gracie")]).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Correct the fields marked below."), "{body}");
    assert!(body.contains("Delete this account"));
    assert!(exists(&fx, "grace").await);
}

#[tokio::test]
async fn an_unknown_handle_is_not_found_on_every_route() {
    let (fx, admin, _member) = two_accounts().await;
    for path in [
        "/admin/users/nobody/data",
        "/admin/users/nobody/data/export",
        "/admin/users/%00/data",
    ] {
        let (status, _) = page(&fx, &admin, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, _, _) = post_form(
        &fx,
        &admin,
        "/admin/users/nobody/data/erase",
        &[("confirm_handle", "nobody")],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_administrators_own_account_is_sent_to_the_self_page() {
    let (fx, admin, _member) = two_accounts().await;
    let own = "/admin/users/ada/data";
    let response = send(&fx.app, get_with(own, Some(&admin.header()), Some(HTML))).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(response.headers()[header::LOCATION], "/settings/privacy");
    let export = send(
        &fx.app,
        get_with(
            "/admin/users/ada/data/export",
            Some(&admin.header()),
            Some(HTML),
        ),
    )
    .await;
    assert_eq!(export.status(), StatusCode::SEE_OTHER);
    let (status, location, _) = post_form(
        &fx,
        &admin,
        "/admin/users/ada/data/erase",
        &[("confirm_handle", "ada")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/settings/privacy");
    assert!(exists(&fx, "ada").await);
}

#[tokio::test]
async fn an_account_that_owns_models_cannot_be_erased_and_shows_no_form() {
    let (fx, token, ada_id) = crate::transfer_tests::ada().await;
    crate::card_tests::push_files(
        &fx,
        &token,
        ada_id,
        "m",
        &[("weights.bin", b"0123")],
        Vec::new(),
    )
    .await;
    add_grace(&fx).await;
    let ada = browser(&fx, "ada").await;
    let (status, _, _) = post_form(&fx, &ada, "/admin/users/grace/admin", &[("admin", "1")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let grace = browser(&fx, "grace").await;
    let (status, _, body) = post_form(
        &fx,
        &grace,
        "/admin/users/ada/data/erase",
        &[("confirm_handle", "ada")],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("ada/m"), "{body}");
    assert!(
        !body.contains("name=\"confirm_handle\""),
        "no form while blocked"
    );
    assert!(exists(&fx, "ada").await);
    let (status, page_body) = page(&fx, &grace, "/admin/users/ada/data").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page_body.contains("ada/m") && !page_body.contains("name=\"confirm_handle\""));
}

#[test]
fn store_blockers_map_to_the_page_blockers() {
    let models = vec!["ada/m".to_owned()];
    let orgs = vec!["acme".to_owned()];
    let blockers = [
        EraseBlocker::OwnsModels(models.clone()),
        EraseBlocker::LastOwner(orgs.clone()),
        EraseBlocker::LastAdmin,
    ];
    assert_eq!(
        blocker_views(&blockers),
        vec![
            Blocker::OwnsModels(models.as_slice()),
            Blocker::LastOwner(orgs.as_slice()),
            Blocker::LastAdmin,
        ]
    );
}

#[tokio::test]
async fn an_administrator_erases_a_member_and_the_list_shows_it() {
    let (fx, admin, _member) = two_accounts().await;
    let (status, location, _) =
        post_form(&fx, &admin, GRACE_ERASE, &[("confirm_handle", "GRACE")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/admin/users?erased=1");
    let (status, list) = page(&fx, &admin, &location).await;
    assert_eq!(status, StatusCode::OK);
    assert!(list.contains("The account was erased."), "{list}");
    assert!(list.contains("Erased"));
    assert!(!list.contains("grace@example.org"));
    assert!(!exists(&fx, "grace").await);
}

#[tokio::test]
async fn the_audit_event_names_the_administrator_and_not_the_old_details() {
    let (fx, admin, _member) = two_accounts().await;
    let grace_id = account_id(&fx, "grace").await;
    let ada_id = account_id(&fx, "ada").await;
    post_form(&fx, &admin, GRACE_ERASE, &[("confirm_handle", "grace")]).await;
    let audit = audit_text(&fx, &admin).await;
    assert!(audit.contains("account.erase"), "{audit}");
    assert!(audit.contains(&ada_id.to_string()));
    assert!(audit.contains(&format!("account:{grace_id}")));
    assert!(!audit.contains("grace@example.org"));
}

#[tokio::test]
async fn the_role_of_an_erased_account_cannot_be_changed() {
    let (fx, admin, _member) = two_accounts().await;
    let grace_id = account_id(&fx, "grace").await;
    post_form(&fx, &admin, GRACE_ERASE, &[("confirm_handle", "grace")]).await;
    let erased = fx.state.meta.get_account(grace_id).await.unwrap().unwrap();
    assert!(erased.handle.starts_with(kipu_meta::PSEUDONYM_PREFIX));
    let by_pseudonym = format!("/admin/users/{}/admin", erased.handle);
    let (status, _, _) = post_form(&fx, &admin, &by_pseudonym, &[("admin", "1")]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) =
        post_form(&fx, &admin, "/admin/users/grace/admin", &[("admin", "1")]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let after = fx.state.meta.get_account(grace_id).await.unwrap().unwrap();
    assert!(
        !after.instance_admin,
        "an erased account stays out of the role"
    );
}

#[tokio::test]
async fn the_export_is_a_json_attachment_without_secrets() {
    let (fx, admin, _member) = two_accounts().await;
    let response = send(
        &fx.app,
        get_with(GRACE_EXPORT, Some(&admin.header()), Some(HTML)),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    let disposition = response.headers()[header::CONTENT_DISPOSITION]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(disposition.contains("kipu-grace.json"), "{disposition}");
    let body = text_of(response).await;
    assert!(body.contains("\"format\": 1") && body.contains("grace@example.org"));
    assert!(!body.contains("argon2"), "no password hash");
    assert!(audit_text(&fx, &admin).await.contains("account.export"));
}

#[tokio::test]
async fn the_data_page_offers_the_download_and_the_erasure() {
    let (fx, admin, _member) = two_accounts().await;
    let (status, body) = page(&fx, &admin, GRACE_DATA).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Data of grace"), "{body}");
    assert!(body.contains("Download this data"));
    assert!(body.contains("Delete this account"));
    assert!(body.contains(GRACE_EXPORT));
}

#[tokio::test]
async fn the_overview_shows_the_configured_retention_and_notices() {
    let fx = crate::tests::fixture_with_config(|config| {
        config.retention.session_days = 30;
        config.notices.privacy_url = Some("https://example.org/privacy".to_owned());
    })
    .await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let admin = browser(&fx, "ada").await;
    let (status, body) = page(&fx, &admin, "/admin").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Retention and notices"), "{body}");
    assert!(body.contains("https://example.org/privacy"));
    assert!(body.contains("30"));
}

#[tokio::test]
async fn an_erased_account_has_no_data_routes_left() {
    let (fx, admin, _member) = two_accounts().await;
    let grace_id = account_id(&fx, "grace").await;
    post_form(&fx, &admin, GRACE_ERASE, &[("confirm_handle", "grace")]).await;
    let erased = fx.state.meta.get_account(grace_id).await.unwrap().unwrap();
    let data = format!("/admin/users/{}/data", erased.handle);
    let (status, _) = page(&fx, &admin, &data).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let export = format!("{data}/export");
    let (status, _) = page(&fx, &admin, &export).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let erase = format!("{data}/erase");
    let (status, _, _) =
        post_form(&fx, &admin, &erase, &[("confirm_handle", &erased.handle)]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
