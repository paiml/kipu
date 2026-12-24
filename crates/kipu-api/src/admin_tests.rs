// SPDX-License-Identifier: Apache-2.0
//! The administration pages through the real router: who may open them, the totals, adding
//! users, granting and removing the administrator role, and what each change leaves in the
//! audit log.

use axum::http::{header, StatusCode};

use crate::auth_tests::{add_grace, get_with};
use crate::oidc_settings::NewPeople;
use crate::password::verify_password;
use crate::settings_tests::{
    ada_browser, fixture_with_service, get_page, post, request, session_for, Browser,
};
use crate::tests::{complete_setup, fixture, send, text_of, Fixture, HTML, JSON, PASSWORD};

const PASSPHRASE: &str = "a long enough passphrase";

fn new_user<'a>(handle: &'a str, extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![
        ("handle", handle),
        ("display_name", "Linus T"),
        ("email", "linus@example.org"),
        ("password", PASSPHRASE),
    ];
    for &(key, value) in extra {
        match fields.iter_mut().find(|(name, _)| *name == key) {
            Some(slot) => slot.1 = value,
            None => fields.push((key, value)),
        }
    }
    fields
}

fn location(response: &axum::response::Response) -> String {
    response.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned()
}

async fn audit_text(fx: &Fixture, browser: &Browser) -> String {
    text_of(get_page(fx, browser, "/admin/audit").await).await
}

#[tokio::test]
async fn only_an_administrator_with_a_browser_session_opens_the_pages() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    let member = session_for(&fx, "grace", PASSWORD).await;
    for path in ["/admin", "/admin/users", "/admin/audit"] {
        let anonymous = send(&fx.app, get_with(path, None, Some(HTML))).await;
        assert_eq!(anonymous.status(), StatusCode::SEE_OTHER, "{path}");
        let refused = send(&fx.app, get_with(path, Some(&member), Some(HTML))).await;
        assert_eq!(refused.status(), StatusCode::FORBIDDEN, "{path}");
        let json = send(&fx.app, get_with(path, Some(&member), Some(JSON))).await;
        assert_eq!(json.status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn the_overview_shows_the_totals_and_is_never_cached() {
    let (fx, token, id) = crate::transfer_tests::ada().await;
    crate::card_tests::push_files(
        &fx,
        &token,
        id,
        "m",
        &[("weights.bin", b"0123456789")],
        Vec::new(),
    )
    .await;
    let cookie = session_for(&fx, "ada", PASSWORD).await;
    let page = send(&fx.app, get_with("/admin", Some(&cookie), Some(HTML))).await;
    let browser = Browser {
        csrf: crate::tests::cookie_of(&page).unwrap(),
        cookie,
    };
    let response = get_page(&fx, &browser, "/admin").await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = text_of(response).await;
    assert!(body.contains("<title>Overview - Administration - Kipu</title>"));
    assert!(body.contains("Storage used"));
    assert!(body.contains(">10 B<"), "{body}");
    assert!(body.contains("1 administrator<"));
    assert!(body.contains("1 stored file<"));
}

#[tokio::test]
async fn an_administrator_adds_a_user_who_can_then_sign_in() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let created = post(&fx, &browser, "/admin/users", &new_user("Linus", &[])).await;
    assert_eq!(created.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&created), "/admin/users?added=linus");
    let list = text_of(get_page(&fx, &browser, "/admin/users?added=linus").await).await;
    assert!(list.contains("User linus was added."));
    assert!(list.contains("linus@example.org") && list.contains("Linus T"));
    let stored = fx
        .state
        .meta
        .get_account_by_handle("linus")
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.instance_admin);
    assert!(verify_password(PASSPHRASE, &stored.password_hash));
    assert!(!list.contains(PASSPHRASE));
    let response = crate::auth_tests::sign_in(&fx, "linus", PASSPHRASE, None).await;
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    let audit = audit_text(&fx, &browser).await;
    assert!(audit.contains("user.create") && audit.contains("account:acct_"));
    assert!(!audit.contains(PASSPHRASE));
}

#[tokio::test]
async fn a_new_user_can_be_made_an_administrator_at_once() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    post(
        &fx,
        &browser,
        "/admin/users",
        &new_user("linus", &[("admin", "on")]),
    )
    .await;
    let stored = fx
        .state
        .meta
        .get_account_by_handle("linus")
        .await
        .unwrap()
        .unwrap();
    assert!(stored.instance_admin);
    let list = text_of(get_page(&fx, &browser, "/admin/users").await).await;
    assert!(list.contains("badge-admin"));
}

#[tokio::test]
async fn bad_values_show_the_form_again_as_typed_and_create_nothing() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let fields = [
        ("handle", "a"),
        ("display_name", "Linus"),
        ("email", "nope"),
        ("password", "short"),
    ];
    let response = post(&fx, &browser, "/admin/users", &fields).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body = text_of(response).await;
    assert!(body.contains("Correct the fields marked below."));
    assert!(body.contains("value=\"Linus\"") && body.contains("value=\"nope\""));
    assert!(
        !body.contains("value=\"short\""),
        "the password is never put back"
    );
    assert!(fx
        .state
        .meta
        .get_account_by_handle("linus")
        .await
        .unwrap()
        .is_none());
    let long_name = "x".repeat(101);
    let too_long = new_user("linus", &[("display_name", long_name.as_str())]);
    let overlong = post(&fx, &browser, "/admin/users", &too_long).await;
    assert_eq!(overlong.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn a_taken_handle_is_a_conflict_that_keeps_what_was_typed() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let again = post(&fx, &browser, "/admin/users", &new_user("ada", &[])).await;
    assert_eq!(again.status(), StatusCode::CONFLICT);
    let body = text_of(again).await;
    assert!(body.contains("That handle is already taken."));
    assert!(body.contains("value=\"linus@example.org\""));
}

#[tokio::test]
async fn adding_a_user_needs_the_csrf_value_and_the_administrator_role() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let forged = send(
        &fx.app,
        request(
            "POST",
            "/admin/users",
            Some(&browser.header()),
            Some(HTML),
            &new_user("linus", &[]),
        ),
    )
    .await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    add_grace(&fx).await;
    let member = session_for(&fx, "grace", PASSWORD).await;
    let member_browser = Browser {
        cookie: member,
        csrf: browser.csrf.clone(),
    };
    let refused = post(
        &fx,
        &member_browser,
        "/admin/users",
        &new_user("linus", &[]),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(fx
        .state
        .meta
        .get_account_by_handle("linus")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn an_administrator_grants_and_removes_the_role_with_an_audit_trail() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    add_grace(&fx).await;
    let grant = post(&fx, &browser, "/admin/users/grace/admin", &[("admin", "1")]).await;
    assert_eq!(grant.status(), StatusCode::SEE_OTHER);
    assert_eq!(location(&grant), "/admin/users?changed=grace");
    let list = text_of(get_page(&fx, &browser, "/admin/users?changed=grace").await).await;
    assert!(list.contains("grace is now an administrator."));
    let revoke = post(&fx, &browser, "/admin/users/grace/admin", &[("admin", "0")]).await;
    assert_eq!(revoke.status(), StatusCode::SEE_OTHER);
    let list = text_of(get_page(&fx, &browser, "/admin/users?changed=grace").await).await;
    assert!(list.contains("grace is no longer an administrator."));
    let audit = audit_text(&fx, &browser).await;
    assert!(audit.contains("user.grant_admin") && audit.contains("user.revoke_admin"));
    let again = post(&fx, &browser, "/admin/users/grace/admin", &[("admin", "0")]).await;
    assert_eq!(again.status(), StatusCode::SEE_OTHER);
    let audit = audit_text(&fx, &browser).await;
    assert_eq!(
        audit.matches("user.revoke_admin").count(),
        1,
        "no change, no event"
    );
}

#[tokio::test]
async fn nobody_changes_their_own_role_and_unknown_users_are_not_found() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let own = post(&fx, &browser, "/admin/users/ada/admin", &[("admin", "0")]).await;
    assert_eq!(own.status(), StatusCode::FORBIDDEN);
    assert!(text_of(own)
        .await
        .contains("You cannot change your own role."));
    let ada = fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap();
    assert!(ada.instance_admin);
    let missing = post(
        &fx,
        &browser,
        "/admin/users/nobody/admin",
        &[("admin", "1")],
    )
    .await;
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let invalid = post(&fx, &browser, "/admin/users/%00/admin", &[("admin", "1")]).await;
    assert_eq!(invalid.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_member_cannot_grant_the_role_to_themselves() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    add_grace(&fx).await;
    let member = Browser {
        cookie: session_for(&fx, "grace", PASSWORD).await,
        csrf: browser.csrf.clone(),
    };
    let attempt = post(&fx, &member, "/admin/users/grace/admin", &[("admin", "1")]).await;
    assert_eq!(attempt.status(), StatusCode::FORBIDDEN);
    let grace = fx
        .state
        .meta
        .get_account_by_handle("grace")
        .await
        .unwrap()
        .unwrap();
    assert!(!grace.instance_admin);
}

#[tokio::test]
async fn the_users_page_names_nobody_from_the_address_alone() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    let page = text_of(
        get_page(
            &fx,
            &browser,
            "/admin/users?added=%3Cscript%3Ex%3C%2Fscript%3E&changed=ghost",
        )
        .await,
    )
    .await;
    assert!(!page.contains("<script>x"));
    assert!(!page.contains("was added") && !page.contains("administrator."));
}

#[tokio::test]
async fn an_administrators_api_token_does_not_open_the_pages_or_change_anything() {
    use crate::auth_tests::WithHeader;
    use axum::http::header::AUTHORIZATION;
    let (fx, token, _) = crate::transfer_tests::ada().await;
    add_grace(&fx).await;
    let bearer = format!("Bearer {token}");
    for path in ["/admin", "/admin/users", "/admin/audit"] {
        let response = send(
            &fx.app,
            get_with(path, None, Some(HTML)).map_header(AUTHORIZATION, &bearer),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    for (path, fields) in [
        ("/admin/users", new_user("linus", &[])),
        ("/admin/users/grace/admin", vec![("admin", "1")]),
    ] {
        let response = send(
            &fx.app,
            request("POST", path, None, Some(HTML), &fields).map_header(AUTHORIZATION, &bearer),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{path}");
    }
    assert!(fx
        .state
        .meta
        .get_account_by_handle("linus")
        .await
        .unwrap()
        .is_none());
    let grace = fx
        .state
        .meta
        .get_account_by_handle("grace")
        .await
        .unwrap()
        .unwrap();
    assert!(!grace.instance_admin);
}

#[tokio::test]
async fn a_role_change_needs_the_csrf_value_and_a_session() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    add_grace(&fx).await;
    let forged = send(
        &fx.app,
        request(
            "POST",
            "/admin/users/grace/admin",
            Some(&browser.header()),
            Some(HTML),
            &[("admin", "1")],
        ),
    )
    .await;
    assert_eq!(forged.status(), StatusCode::FORBIDDEN);
    let anonymous = send(
        &fx.app,
        request(
            "POST",
            "/admin/users/grace/admin",
            None,
            Some(HTML),
            &[("admin", "1")],
        ),
    )
    .await;
    assert!(anonymous.status().is_redirection() || anonymous.status() == StatusCode::FORBIDDEN);
    let grace = fx
        .state
        .meta
        .get_account_by_handle("grace")
        .await
        .unwrap()
        .unwrap();
    assert!(!grace.instance_admin, "nothing changed");
}

#[tokio::test]
async fn a_role_change_that_is_neither_grant_nor_remove_is_refused() {
    let fx = fixture().await;
    let browser = ada_browser(&fx).await;
    add_grace(&fx).await;
    post(&fx, &browser, "/admin/users/grace/admin", &[("admin", "1")]).await;
    for fields in [vec![], vec![("admin", "yes")], vec![("admin", "")]] {
        let response = post(&fx, &browser, "/admin/users/grace/admin", &fields).await;
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{fields:?}"
        );
    }
    let grace = fx
        .state
        .meta
        .get_account_by_handle("grace")
        .await
        .unwrap()
        .unwrap();
    assert!(
        grace.instance_admin,
        "a malformed request does not remove the role"
    );
}

#[tokio::test]
async fn the_overview_says_whether_external_sign_in_is_on_and_what_new_people_get() {
    let plain = fixture().await;
    let browser = ada_browser(&plain).await;
    let body = text_of(get_page(&plain, &browser, "/admin").await).await;
    assert!(body.contains("External sign-in is off."), "{body}");
    let (fx, service) = fixture_with_service(NewPeople::Existing).await;
    let body = text_of(get_page(&fx, &ada_browser(&fx).await, "/admin").await).await;
    assert!(body.contains("External sign-in is on."), "{body}");
    assert!(body.contains("People sign in with "), "{body}");
    assert!(
        body.contains(service.issuer().trim_start_matches("http://")),
        "{body}"
    );
    assert!(
        body.contains("People without an account are refused."),
        "{body}"
    );
    let (fx, _service) = fixture_with_service(NewPeople::Create).await;
    let body = text_of(get_page(&fx, &ada_browser(&fx).await, "/admin").await).await;
    assert!(body.contains("People without an account get one"), "{body}");
}
