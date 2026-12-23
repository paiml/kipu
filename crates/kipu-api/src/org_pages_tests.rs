// SPDX-License-Identifier: Apache-2.0
//! Tests of the organization pages through the real router: the forms of the full story, the
//! refusals, the typed values kept on a refusal, the hidden fields a visitor never sees, and the
//! namespace page of an organization.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::{EntityId, OrgRole};
use kipu_meta::{NewAccount, OrgProfile};

use crate::auth_tests::{get_with, make_token};
use crate::browser_tests::{browser, post_form, Browser, FORM};
use crate::password::hash_password;
use crate::tests::{complete_setup, encode, fixture, send, text_of, Fixture, HTML, PASSWORD};
use crate::transfer_tests::FAR_FUTURE;

/// An ordinary account with a password, so it can sign in.
async fn person(fx: &Fixture, handle: &str) -> EntityId {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: format!("{handle} name"),
        email: format!("{handle}@example.org"),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    fx.state.meta.create_account(new).await.unwrap().id
}

/// Make `who` a member of `org` with `role`, through an invitation that is accepted.
async fn join(fx: &Fixture, org: EntityId, who: EntityId, role: OrgRole, by: EntityId) {
    let now = kipu_core::timestamp::now_rfc3339();
    fx.state
        .meta
        .invite(org, who, role, by, &now)
        .await
        .unwrap();
    fx.state.meta.accept_invitation(org, who).await.unwrap();
}

/// A server with `ada` (an instance administrator), the organization `acme` owned by `owen`,
/// `mona` as maintainer, `mia` as member, and `bob` and `eve` who belong to nothing.
struct Site {
    fx: Fixture,
}

async fn site() -> Site {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let owen = person(&fx, "owen").await;
    let org = fx
        .state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), owen)
        .await
        .unwrap()
        .id;
    let mona = person(&fx, "mona").await;
    join(&fx, org, mona, OrgRole::Maintainer, owen).await;
    let mia = person(&fx, "mia").await;
    join(&fx, org, mia, OrgRole::Member, owen).await;
    person(&fx, "bob").await;
    person(&fx, "eve").await;
    Site { fx }
}

/// A GET as `b` (or as a visitor), with the status and the body.
async fn page(fx: &Fixture, b: Option<&Browser>, path: &str) -> (StatusCode, String) {
    let cookie = b.map(Browser::header);
    let response = send(&fx.app, get_with(path, cookie.as_deref(), Some(HTML))).await;
    (response.status(), text_of(response).await)
}

fn has_member(members: &[kipu_meta::Member], handle: &str) -> bool {
    members.iter().any(|member| member.handle == handle)
}

/// `ada` creates `newco` and sets its profile.
async fn ada_creates_newco(fx: &Fixture) -> Browser {
    let ada = browser(fx, "ada").await;
    let (status, body) = page(fx, Some(&ada), "/orgs/new").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("action=\"/orgs\""));

    let (status, location, _) = post_form(
        fx,
        &ada,
        "/orgs",
        &[("handle", "newco"), ("display_name", "New Co")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/newco/settings?done=created");

    let profile = [
        ("display_name", "New Co Labs"),
        ("display_name_visibility", "public"),
        ("description", "Models for us"),
        ("description_visibility", "public"),
        ("website", "https://newco.example.org"),
        ("website_visibility", "public"),
        ("members_visibility", "public"),
        ("allow_member_repo_create", "on"),
    ];
    let (status, location, _) = post_form(fx, &ada, "/orgs/newco/settings", &profile).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/newco/settings?done=saved");
    let org = fx.state.meta.get_org("newco").await.unwrap().unwrap();
    assert_eq!(org.profile.display_name, "New Co Labs");
    assert!(org.profile.allow_member_repo_create);
    ada
}

/// `ada` invites `bob` as a maintainer, and nothing else changes until `bob` accepts.
async fn invite_bob(fx: &Fixture, ada: &Browser) {
    let (status, location, _) = post_form(
        fx,
        ada,
        "/orgs/newco/invitations",
        &[("handle", "bob"), ("role", "maintainer")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/newco/members?done=invited");
    let org = fx.state.meta.get_org("newco").await.unwrap().unwrap();
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    assert!(
        !has_member(&members, "bob"),
        "an invitation makes no member"
    );
}

#[tokio::test]
async fn the_full_story_runs_through_the_forms() {
    let site = site().await;
    let fx = &site.fx;
    let ada = ada_creates_newco(fx).await;
    invite_bob(fx, &ada).await;
    let org = fx.state.meta.get_org("newco").await.unwrap().unwrap();
    let bob = browser(fx, "bob").await;
    let (status, body) = page(fx, Some(&bob), "/orgs").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("action=\"/invitations/newco/accept\""));
    let (status, location, _) = post_form(fx, &bob, "/invitations/newco/accept", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs?done=accepted");
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    assert!(has_member(&members, "bob"));

    let (status, location, _) = post_form(
        fx,
        &ada,
        "/orgs/newco/members/bob/role",
        &[("role", "member")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/newco/members?done=role");
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    let bob_row = members.iter().find(|m| m.handle == "bob").unwrap();
    assert_eq!(bob_row.role, OrgRole::Member);

    let (status, location, _) = post_form(fx, &ada, "/orgs/newco/members/bob/remove", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/newco/members?done=removed");
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    assert!(!has_member(&members, "bob"));
}

#[tokio::test]
async fn a_post_without_the_csrf_value_is_forbidden_and_changes_nothing() {
    let site = site().await;
    let ada = browser(&site.fx, "ada").await;
    let request = Request::builder()
        .method("POST")
        .uri("/orgs")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, ada.header())
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&[
            ("handle", "sneaky"),
            ("display_name", "S"),
        ])))
        .unwrap();
    let response = send(&site.fx.app, request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(site
        .fx
        .state
        .meta
        .get_org("sneaky")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn a_bearer_token_cannot_use_the_forms() {
    let site = site().await;
    let fx = &site.fx;
    let ada_id = crate::auth_tests::account_id(fx, "ada").await;
    let token = make_token(fx, &ada_id.to_string(), &["orgs:admin"], FAR_FUTURE).await;
    let bearer = format!("Bearer {token}");
    let request = Request::builder()
        .method("POST")
        .uri("/orgs")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::AUTHORIZATION, bearer.as_str())
        .header(header::ACCEPT, HTML)
        .body(Body::from(encode(&[
            ("handle", "viatoken"),
            ("display_name", "T"),
        ])))
        .unwrap();
    let response = send(&fx.app, request).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(fx.state.meta.get_org("viatoken").await.unwrap().is_none());
}

#[tokio::test]
async fn a_refused_form_keeps_the_typed_values() {
    let site = site().await;
    let fx = &site.fx;
    let ada = browser(fx, "ada").await;
    let (status, _, body) = post_form(
        fx,
        &ada,
        "/orgs",
        &[("handle", "Bad Handle"), ("display_name", "Typed Name")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("value=\"Typed Name\""));
    assert!(body.contains("value=\"Bad Handle\""));

    let owen = browser(fx, "owen").await;
    let (status, _, body) = post_form(
        fx,
        &owen,
        "/orgs/acme/settings",
        &[
            ("display_name", "Acme"),
            ("display_name_visibility", "public"),
            ("description", "Kept words"),
            ("description_visibility", "public"),
            ("website", "javascript:alert(1)"),
            ("website_visibility", "public"),
            ("members_visibility", "members"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Kept words"));
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    assert_eq!(org.profile.website, "", "the refused website was not saved");
}

#[tokio::test]
async fn a_visitor_sees_no_forms_and_no_members_only_list() {
    let site = site().await;
    let fx = &site.fx;
    let (status, body) = page(fx, None, "/models/acme").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("org-profile"));
    assert!(body.contains("Acme"));
    assert!(!body.contains("name=\"csrf\""));

    let (status, body) = page(fx, None, "/orgs/acme/members").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("name=\"csrf\""));
    assert!(!body.contains("mia"), "the member list is for members only");
}

#[tokio::test]
async fn members_see_the_list_and_controls_follow_their_role() {
    let site = site().await;
    let fx = &site.fx;
    let mia = browser(fx, "mia").await;
    let (_, body) = page(fx, Some(&mia), "/orgs/acme/members").await;
    assert!(body.contains("mona"));
    assert!(!body.contains("action=\"/orgs/acme/invitations\""));
    assert!(!body.contains("/orgs/acme/members/mona/remove"));

    let mona = browser(fx, "mona").await;
    let (status, body) = page(fx, Some(&mona), "/orgs/acme/members").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("action=\"/orgs/acme/invitations\""));
    assert!(body.contains("/orgs/acme/members/mia/remove"));
    assert!(!body.contains("/orgs/acme/members/owen/remove"));
    assert!(
        !body.contains("value=\"owner\""),
        "a maintainer offers no owner role"
    );
}

#[tokio::test]
async fn a_maintainer_cannot_remove_an_owner_and_a_stranger_cannot_change_settings() {
    let site = site().await;
    let fx = &site.fx;
    let mona = browser(fx, "mona").await;
    let (status, _, _) = post_form(fx, &mona, "/orgs/acme/members/owen/remove", &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    assert!(has_member(&members, "owen"));

    let eve = browser(fx, "eve").await;
    let (status, _) = page(fx, Some(&eve), "/orgs/acme/settings").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = post_form(
        fx,
        &eve,
        "/orgs/acme/settings",
        &[
            ("display_name", "Hijacked"),
            ("display_name_visibility", "public"),
            ("description", ""),
            ("description_visibility", "public"),
            ("website", ""),
            ("website_visibility", "public"),
            ("members_visibility", "members"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    assert_eq!(org.profile.display_name, "Acme");
}

#[tokio::test]
async fn declining_removes_the_invitation_and_adds_no_member() {
    let site = site().await;
    let fx = &site.fx;
    let owen = browser(fx, "owen").await;
    let (status, _, _) = post_form(
        fx,
        &owen,
        "/orgs/acme/invitations",
        &[("handle", "bob"), ("role", "member")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let bob = browser(fx, "bob").await;
    let (status, location, _) = post_form(fx, &bob, "/invitations/acme/decline", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs?done=declined");
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    assert!(!has_member(&members, "bob"));
    let bob_id = crate::auth_tests::account_id(fx, "bob").await;
    let pending = fx.state.meta.invitations_of(bob_id).await.unwrap();
    assert_eq!(pending.len(), 0);
}

#[tokio::test]
async fn an_owner_deletes_only_with_the_handle_typed() {
    let site = site().await;
    let fx = &site.fx;
    let owen = browser(fx, "owen").await;
    let (status, _, body) = post_form(
        fx,
        &owen,
        "/orgs/acme/settings/delete",
        &[("confirm", "nope")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Type the handle of this organization to confirm."));
    assert!(fx.state.meta.get_org("acme").await.unwrap().is_some());

    let (status, location, _) = post_form(
        fx,
        &owen,
        "/orgs/acme/settings/delete",
        &[("confirm", "acme")],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs?done=deleted");
    assert!(fx.state.meta.get_org("acme").await.unwrap().is_none());
}

#[tokio::test]
async fn organization_pages_are_never_cached_by_shared_caches() {
    let site = site().await;
    let fx = &site.fx;
    let mia = browser(fx, "mia").await;
    let response = send(
        &fx.app,
        get_with("/orgs/acme/members", Some(&mia.header()), Some(HTML)),
    )
    .await;
    assert_eq!(
        response.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
}

#[tokio::test]
async fn an_organization_without_models_still_has_its_profile_page() {
    let site = site().await;
    let (status, body) = page(&site.fx, None, "/models/acme").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("org-profile"));
    assert!(body.contains("No models to show"));
}
