// SPDX-License-Identifier: Apache-2.0
//! Tests of the organization, member and invitation routes: every route, every refusal, the
//! maintainer and owner rules in both directions, field visibility and token limits.

use axum::http::StatusCode;
use kipu_core::wire_orgs::{InvitationList, MemberList, OrgList};
use kipu_core::{timestamp, Digest, EntityId, OrgRole, Visibility};
use kipu_meta::{NewAccount, NewRepo, NewToken, OrgProfile, RepoState};
use serde_json::{json, Value};

use crate::auth_tests::account_id;
use crate::csrf;
use crate::lifecycle_tests::{audit_count, is_problem, req};
use crate::password::hash_password;
use crate::tests::{complete_setup, fixture, Fixture, PASSWORD};
use crate::transfer_tests::FAR_FUTURE;

const ORG: &str = "/api/v1/orgs/acme";
const ADMIN: &str = "orgs:admin";
const READ: &str = "orgs:read";
const MINE: &str = "/api/v1/invitations";

/// The member list of `acme`.
fn members() -> String {
    format!("{ORG}/members")
}

/// The open invitations of `acme`.
fn invitations() -> String {
    format!("{ORG}/invitations")
}

/// An account and a token that carries `orgs:admin`.
struct Who {
    id: EntityId,
    token: String,
}

/// A server with an administrator `ada`, the organization `acme` owned by `owen`, `mona` as a
/// maintainer and `mia` as a member. `ivy` and `eve` are signed in but not members.
struct World {
    fx: Fixture,
    ada: Who,
    owen: Who,
    mona: Who,
    mia: Who,
    ivy: Who,
    eve: Who,
}

/// A token for `owner` with `scopes` and, when given, the namespaces it is limited to.
async fn mint(fx: &Fixture, owner: EntityId, scopes: &[&str], namespaces: &[&str]) -> String {
    let token = format!("kipu_{}", csrf::random_token(32));
    let new = NewToken {
        owner_id: owner.to_string(),
        name: format!("token {}", csrf::random_token(4)),
        token_hash: Digest::sha256_of(token.as_bytes()).hex(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        namespaces: namespaces.iter().map(|n| (*n).to_owned()).collect(),
        expires_at: FAR_FUTURE.to_owned(),
    };
    fx.state.meta.create_token(new).await.unwrap();
    token
}

/// A new ordinary account with a token that carries `orgs:admin`.
async fn person(fx: &Fixture, handle: &str) -> Who {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: format!("{handle} name"),
        email: format!("{handle}@example.org"),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    let account = fx.state.meta.create_account(new).await.unwrap();
    let token = mint(fx, account.id, &[ADMIN], &[]).await;
    Who {
        id: account.id,
        token,
    }
}

/// Make `who` a member of `org` with `role`, through an invitation that is accepted.
async fn join(fx: &Fixture, org: EntityId, who: EntityId, role: OrgRole, by: EntityId) {
    let now = timestamp::now_rfc3339();
    fx.state
        .meta
        .invite(org, who, role, by, &now)
        .await
        .unwrap();
    fx.state.meta.accept_invitation(org, who).await.unwrap();
}

async fn world() -> World {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada_id = account_id(&fx, "ada").await;
    let ada = Who {
        id: ada_id,
        token: mint(&fx, ada_id, &[ADMIN], &[]).await,
    };
    let owen = person(&fx, "owen").await;
    let mona = person(&fx, "mona").await;
    let mia = person(&fx, "mia").await;
    let ivy = person(&fx, "ivy").await;
    let eve = person(&fx, "eve").await;
    let org = fx
        .state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), owen.id)
        .await
        .unwrap()
        .id;
    join(&fx, org, mona.id, OrgRole::Maintainer, owen.id).await;
    join(&fx, org, mia.id, OrgRole::Member, owen.id).await;
    World {
        fx,
        ada,
        owen,
        mona,
        mia,
        ivy,
        eve,
    }
}

/// How many audit events have the action `action`.
async fn audits(w: &World, action: &str) -> usize {
    audit_count(&w.fx, action).await
}

/// A JSON `PATCH` of the profile, as `who` (`None` is anonymous).
async fn patch(w: &World, who: Option<&str>, body: Value) -> (StatusCode, Value) {
    req(&w.fx, "PATCH", ORG, who, Some(&body)).await
}

/// The organization `acme` as an anonymous caller sees it.
async fn profile_as_anonymous(w: &World) -> Value {
    req(&w.fx, "GET", ORG, None, None).await.1
}

/// `PUT` the role `role` for the member at `path`, sent with `token`.
async fn put_role(w: &World, path: &str, token: &str, role: &str) -> (StatusCode, Value) {
    req(
        &w.fx,
        "PUT",
        path,
        Some(token),
        Some(&json!({"role": role})),
    )
    .await
}

#[tokio::test]
async fn anyone_reads_the_public_fields_and_a_missing_organization_is_404() {
    let w = world().await;
    let (status, body) = req(&w.fx, "GET", ORG, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["display_name"], "Acme");
    assert!(body["role"].is_null(), "anonymous callers have no role");
    let (status, _) = req(
        &w.fx,
        "GET",
        "/api/v1/orgs/nobody",
        Some(&w.eve.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn profile_fields_follow_their_visibility_for_anonymous_signed_in_and_members() {
    let w = world().await;
    let (status, _) = patch(
        &w,
        Some(&w.owen.token),
        json!({"description": "Makers of models", "description_visibility": "members"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(profile_as_anonymous(&w).await["description"].is_null());
    let eve = req(&w.fx, "GET", ORG, Some(&w.eve.token), None).await.1;
    assert!(eve["description"].is_null(), "a signed-in stranger");
    let mia = req(&w.fx, "GET", ORG, Some(&w.mia.token), None).await.1;
    assert_eq!(mia["description"], "Makers of models");
    assert_eq!(mia["role"], "member");
    let (_, signed_in) = patch(
        &w,
        Some(&w.owen.token),
        json!({"description_visibility": "signed_in"}),
    )
    .await;
    assert_eq!(signed_in["description"], "Makers of models");
    assert!(profile_as_anonymous(&w).await["description"].is_null());
    let eve = req(&w.fx, "GET", ORG, Some(&w.eve.token), None).await.1;
    assert_eq!(eve["description"], "Makers of models");
}

#[tokio::test]
async fn listing_shows_each_callers_own_organizations_and_refuses_anonymous() {
    let w = world().await;
    let (status, body) = req(&w.fx, "GET", "/api/v1/orgs", Some(&w.owen.token), None).await;
    assert_eq!(status, StatusCode::OK);
    let list: OrgList = serde_json::from_value(body).unwrap();
    assert_eq!(list.orgs.len(), 1);
    assert_eq!(list.orgs[0].role.as_deref(), Some("owner"));
    let (_, body) = req(&w.fx, "GET", "/api/v1/orgs", Some(&w.eve.token), None).await;
    assert_eq!(body["orgs"], json!([]));
    let (status, body) = req(&w.fx, "GET", "/api/v1/orgs", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(is_problem(&body, "unauthenticated"));
}

#[tokio::test]
async fn a_read_scope_reads_but_cannot_change_and_a_model_scope_cannot_read() {
    let w = world().await;
    let reader = mint(&w.fx, w.owen.id, &[READ], &[]).await;
    let (status, _) = req(&w.fx, "GET", ORG, Some(&reader), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = patch(&w, Some(&reader), json!({"description": "x"})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(is_problem(&body, "forbidden"));
    let models_only = mint(&w.fx, w.owen.id, &["models:admin"], &[]).await;
    let (status, _) = req(&w.fx, "GET", ORG, Some(&models_only), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(audits(&w, "org.update").await, 0);
}

#[tokio::test]
async fn a_token_limited_to_other_namespaces_is_refused_for_this_organization() {
    let w = world().await;
    let limited = mint(&w.fx, w.owen.id, &[ADMIN], &["other"]).await;
    let (status, _) = req(&w.fx, "GET", ORG, Some(&limited), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = req(&w.fx, "GET", "/api/v1/orgs", Some(&limited), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["orgs"], json!([]));
    let named = mint(&w.fx, w.owen.id, &[ADMIN], &["acme"]).await;
    let (status, _) = req(&w.fx, "GET", ORG, Some(&named), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_owner_changes_the_profile_and_each_real_change_is_audited_once() {
    let w = world().await;
    let body = json!({"display_name": "Acme Labs", "website": "https://acme.example"});
    let (status, after) = patch(&w, Some(&w.owen.token), body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(after["display_name"], "Acme Labs");
    assert_eq!(audits(&w, "org.update").await, 1);
    let (status, _) = patch(&w, Some(&w.owen.token), body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(audits(&w, "org.update").await, 1, "a no-op writes nothing");
}

#[tokio::test]
async fn maintainers_members_strangers_and_anonymous_cannot_edit_the_profile() {
    let w = world().await;
    for (who, status) in [
        (Some(&w.mona.token), StatusCode::FORBIDDEN),
        (Some(&w.mia.token), StatusCode::FORBIDDEN),
        (Some(&w.eve.token), StatusCode::FORBIDDEN),
        (None, StatusCode::UNAUTHORIZED),
    ] {
        let (got, _) = patch(&w, who.map(String::as_str), json!({"display_name": "No"})).await;
        assert_eq!(got, status);
    }
    assert_eq!(audits(&w, "org.update").await, 0);
    assert_eq!(profile_as_anonymous(&w).await["display_name"], "Acme");
}

#[tokio::test]
async fn invalid_profile_values_are_400_and_change_nothing() {
    let w = world().await;
    let bad = [
        json!({"display_name": ""}),
        json!({"display_name": "a\u{7}b"}),
        json!({"description": "x".repeat(501)}),
        json!({"website": "ftp://acme.example"}),
        json!({"website": "https://acme example"}),
        json!({"members_visibility": "private"}),
    ];
    for body in bad {
        let (status, value) = patch(&w, Some(&w.owen.token), body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert!(is_problem(&value, "invalid-request"));
    }
    assert_eq!(profile_as_anonymous(&w).await["display_name"], "Acme");
    assert_eq!(audits(&w, "org.update").await, 0);
}

#[tokio::test]
async fn only_an_instance_administrator_creates_by_default_and_members_when_allowed() {
    let w = world().await;
    let body = json!({"handle": "beta", "display_name": "Beta Co"});
    let (status, value) = req(
        &w.fx,
        "POST",
        "/api/v1/orgs",
        Some(&w.eve.token),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    assert_eq!(audits(&w, "org.create").await, 0);
    let (status, value) = req(
        &w.fx,
        "POST",
        "/api/v1/orgs",
        Some(&w.ada.token),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(value["role"], "owner");
    assert_eq!(audits(&w, "org.create").await, 1);
    w.fx.state
        .meta
        .set_setting("org_creation", "members")
        .await
        .unwrap();
    let (status, value) = req(
        &w.fx,
        "POST",
        "/api/v1/orgs",
        Some(&w.eve.token),
        Some(&json!({"handle": "eve-co"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(
        value["display_name"], "eve-co",
        "the handle is the default name"
    );
}

#[tokio::test]
async fn creating_refuses_bad_handles_taken_handles_anonymous_and_limited_tokens() {
    let w = world().await;
    let ok = json!({"handle": "gamma"});
    let (status, _) = req(&w.fx, "POST", "/api/v1/orgs", Some(&w.ada.token), Some(&ok)).await;
    assert_eq!(status, StatusCode::CREATED);
    let cases = [
        (
            Some(&w.ada.token),
            json!({"handle": "-bad"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            Some(&w.ada.token),
            json!({"handle": "gamma"}),
            StatusCode::CONFLICT,
        ),
        (None, json!({"handle": "delta"}), StatusCode::UNAUTHORIZED),
    ];
    for (who, body, status) in cases {
        let (got, value) = req(
            &w.fx,
            "POST",
            "/api/v1/orgs",
            who.map(String::as_str),
            Some(&body),
        )
        .await;
        assert_eq!(got, status, "{value}");
    }
    let read_only = mint(&w.fx, w.ada.id, &[READ], &[]).await;
    let (status, _) = req(
        &w.fx,
        "POST",
        "/api/v1/orgs",
        Some(&read_only),
        Some(&json!({"handle": "eps"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let other = mint(&w.fx, w.ada.id, &[ADMIN], &["other"]).await;
    let (status, _) = req(
        &w.fx,
        "POST",
        "/api/v1/orgs",
        Some(&other),
        Some(&json!({"handle": "zeta"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(audits(&w, "org.create").await, 1);
}

#[tokio::test]
async fn an_organization_with_models_cannot_be_deleted_but_an_empty_one_can() {
    let w = world().await;
    let repo = NewRepo {
        namespace: "acme".to_owned(),
        name: "m".to_owned(),
        visibility: Visibility::Private,
        storage_backend: crate::config::DEFAULT_STORAGE.to_owned(),
    };
    let created = w.fx.state.meta.create_repo(repo).await.unwrap();
    let now = timestamp::now_rfc3339();
    w.fx.state
        .meta
        .transition_repo(
            created.id,
            RepoState::Active,
            RepoState::SoftDeleted,
            Some(&now),
        )
        .await
        .unwrap();
    let (status, value) = req(&w.fx, "DELETE", ORG, Some(&w.owen.token), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert!(is_problem(&value, "name-taken"));
    let (status, _) = req(&w.fx, "DELETE", ORG, Some(&w.mona.token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(w.fx.state.meta.get_org("acme").await.unwrap().is_some());
    w.fx.state
        .meta
        .create_org("tempo", OrgProfile::named("Tempo"), w.owen.id)
        .await
        .unwrap();
    let (status, _) = req(
        &w.fx,
        "DELETE",
        "/api/v1/orgs/tempo",
        Some(&w.owen.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(audits(&w, "org.delete").await, 1);
    let (status, _) = req(&w.fx, "GET", "/api/v1/orgs/tempo", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_member_list_follows_its_visibility_and_invitees_cannot_see_it_before_accepting() {
    let w = world().await;
    let (status, value) = req(&w.fx, "GET", &members(), Some(&w.mia.token), None).await;
    assert_eq!(status, StatusCode::OK);
    let list: MemberList = serde_json::from_value(value).unwrap();
    assert_eq!(list.members.len(), 3);
    let anon = req(&w.fx, "GET", &members(), None, None).await;
    assert_eq!(anon.0, StatusCode::UNAUTHORIZED);
    let stranger = req(&w.fx, "GET", &members(), Some(&w.eve.token), None).await;
    assert_eq!(stranger.0, StatusCode::FORBIDDEN);
    let body = json!({"handle": "ivy", "role": "member"});
    req(
        &w.fx,
        "POST",
        &invitations(),
        Some(&w.owen.token),
        Some(&body),
    )
    .await;
    let invited = req(&w.fx, "GET", &members(), Some(&w.ivy.token), None).await;
    assert_eq!(
        invited.0,
        StatusCode::FORBIDDEN,
        "an invitation is not membership"
    );
    patch(
        &w,
        Some(&w.owen.token),
        json!({"members_visibility": "signed_in"}),
    )
    .await;
    let shown = req(&w.fx, "GET", &members(), Some(&w.eve.token), None).await;
    assert_eq!(shown.0, StatusCode::OK);
    let anon = req(&w.fx, "GET", &members(), None, None).await;
    assert_eq!(anon.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_maintainer_cannot_make_or_unmake_an_owner_but_an_owner_can() {
    let w = world().await;
    let member_path = format!("{ORG}/members/mia");
    let owner_path = format!("{ORG}/members/owen");
    let (status, _) = put_role(&w, &member_path, &w.mia.token, "maintainer").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a member changes nobody");
    let (status, _) = put_role(&w, &member_path, &w.mona.token, "maintainer").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(audits(&w, "org.member_role").await, 1);
    let (status, _) = put_role(&w, &member_path, &w.mona.token, "owner").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a maintainer cannot make an owner"
    );
    let (status, _) = put_role(&w, &owner_path, &w.mona.token, "member").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a maintainer cannot demote an owner"
    );
    let (status, _) = put_role(&w, &owner_path, &w.owen.token, "maintainer").await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "the last owner keeps the role"
    );
}

#[tokio::test]
async fn an_owner_can_make_another_owner_and_that_owner_can_demote_the_first() {
    let w = world().await;
    let owner_path = format!("{ORG}/members/owen");
    let (status, _) = put_role(&w, &format!("{ORG}/members/mona"), &w.owen.token, "owner").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = put_role(&w, &owner_path, &w.mona.token, "member").await;
    assert_eq!(status, StatusCode::NO_CONTENT, "an owner demotes an owner");
    assert_eq!(audits(&w, "org.member_role").await, 2);
}

#[tokio::test]
async fn role_changes_refuse_bad_values_strangers_and_non_members_and_skip_no_ops() {
    let w = world().await;
    let mia = format!("{ORG}/members/mia");
    let (status, _) = put_role(&w, &mia, &w.owen.token, "boss").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = put_role(&w, &format!("{ORG}/members/zed"), &w.owen.token, "member").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "not a member");
    let (status, _) = put_role(&w, &mia, &w.eve.token, "maintainer").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(
        &w.fx,
        "PUT",
        &mia,
        None,
        Some(&json!({"role": "maintainer"})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = put_role(&w, &mia, &w.owen.token, "member").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        audits(&w, "org.member_role").await,
        0,
        "no change, no event"
    );
}

#[tokio::test]
async fn a_member_may_leave_but_others_remove_only_within_their_rights() {
    let w = world().await;
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/owen"),
        Some(&w.mia.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/mia"),
        Some(&w.eve.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/owen"),
        Some(&w.mona.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a maintainer cannot remove an owner"
    );
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/zed"),
        Some(&w.mona.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/mia"),
        Some(&w.mia.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "a member leaves");
    assert_eq!(audits(&w, "org.member_remove").await, 1);
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/mona"),
        Some(&w.owen.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn the_last_owner_cannot_leave_or_be_removed() {
    let w = world().await;
    let (status, value) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/owen"),
        Some(&w.owen.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/members/owen"),
        Some(&w.ada.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "an administrator is also refused"
    );
    let members = req(&w.fx, "GET", &members(), Some(&w.owen.token), None)
        .await
        .1;
    assert_eq!(members["members"].as_array().unwrap().len(), 3);
    assert_eq!(audits(&w, "org.member_remove").await, 0);
}

#[tokio::test]
async fn an_owner_invites_and_the_invitee_accepts_only_for_itself() {
    let w = world().await;
    let body = json!({"handle": "ivy", "role": "member"});
    let (status, value) = req(
        &w.fx,
        "POST",
        &invitations(),
        Some(&w.owen.token),
        Some(&body),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{value}");
    assert_eq!(value["invited_by"], "owen");
    assert_eq!(audits(&w, "org.invite").await, 1);
    let mine = req(&w.fx, "GET", MINE, Some(&w.ivy.token), None).await.1;
    let list: InvitationList = serde_json::from_value(mine).unwrap();
    assert_eq!(list.invitations.len(), 1);
    let theirs = req(&w.fx, "GET", MINE, Some(&w.eve.token), None).await.1;
    assert_eq!(theirs["invitations"], json!([]));
    let (status, _) = req(
        &w.fx,
        "POST",
        "/api/v1/invitations/acme/accept",
        Some(&w.eve.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a stranger cannot accept ivy's invitation"
    );
    let (status, value) = req(
        &w.fx,
        "POST",
        "/api/v1/invitations/acme/accept",
        Some(&w.ivy.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["role"], "member");
    assert_eq!(audits(&w, "org.invite_accept").await, 1);
    let (status, _) = req(
        &w.fx,
        "POST",
        "/api/v1/invitations/acme/accept",
        Some(&w.ivy.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "nothing left to accept");
}

#[tokio::test]
async fn a_stranger_cannot_decline_or_withdraw_another_persons_invitation() {
    let w = world().await;
    req(
        &w.fx,
        "POST",
        &invitations(),
        Some(&w.owen.token),
        Some(&json!({"handle": "ivy", "role": "member"})),
    )
    .await;
    let path = format!("{ORG}/invitations/ivy");
    let (status, _) = req(&w.fx, "DELETE", &path, Some(&w.eve.token), None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a stranger is refused before the lookup"
    );
    let (status, _) = req(&w.fx, "DELETE", &path, Some(&w.mia.token), None).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a member without the right cannot withdraw"
    );
    let (status, _) = req(&w.fx, "DELETE", &path, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = req(&w.fx, "DELETE", &path, Some(&w.ivy.token), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the invitee declines");
    assert_eq!(
        audits(&w, "org.invite_withdraw").await,
        0,
        "a decline is not a withdrawal"
    );
    let (status, _) = req(&w.fx, "DELETE", &path, Some(&w.owen.token), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_maintainer_cannot_invite_or_withdraw_an_owner_and_the_owner_can() {
    let w = world().await;
    let path = format!("{ORG}/invitations");
    let (status, _) = req(
        &w.fx,
        "POST",
        &path,
        Some(&w.mona.token),
        Some(&json!({"handle": "ivy", "role": "owner"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(
        &w.fx,
        "POST",
        &path,
        Some(&w.owen.token),
        Some(&json!({"handle": "ivy", "role": "owner"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{path}/ivy"),
        Some(&w.mona.token),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "withdrawing an owner's invitation"
    );
    let (status, _) = req(
        &w.fx,
        "POST",
        &path,
        Some(&w.mona.token),
        Some(&json!({"handle": "ivy", "role": "member"})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "replacing an owner's invitation"
    );
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{path}/ivy"),
        Some(&w.owen.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(audits(&w, "org.invite_withdraw").await, 1);
}

#[tokio::test]
async fn an_invitation_refuses_bad_roles_unknown_accounts_members_and_non_managers() {
    let w = world().await;
    let path = format!("{ORG}/invitations");
    let cases = [
        (
            &w.owen.token,
            json!({"handle": "ivy", "role": "boss"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            &w.owen.token,
            json!({"handle": "nobody", "role": "member"}),
            StatusCode::NOT_FOUND,
        ),
        (
            &w.owen.token,
            json!({"handle": "mia", "role": "member"}),
            StatusCode::CONFLICT,
        ),
        (
            &w.mia.token,
            json!({"handle": "ivy", "role": "member"}),
            StatusCode::FORBIDDEN,
        ),
        (
            &w.eve.token,
            json!({"handle": "ivy", "role": "member"}),
            StatusCode::FORBIDDEN,
        ),
    ];
    for (token, body, status) in cases {
        let (got, value) = req(&w.fx, "POST", &path, Some(token), Some(&body)).await;
        assert_eq!(got, status, "{value}");
    }
    assert_eq!(audits(&w, "org.invite").await, 0);
    let (status, _) = req(&w.fx, "GET", &path, Some(&w.mona.token), None).await;
    assert_eq!(status, StatusCode::OK, "a maintainer sees open invitations");
    let (status, _) = req(&w.fx, "GET", &path, Some(&w.mia.token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = req(&w.fx, "GET", &path, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_declined_invitation_is_gone_and_my_invitations_obey_the_namespace_limit() {
    let w = world().await;
    req(
        &w.fx,
        "POST",
        &invitations(),
        Some(&w.owen.token),
        Some(&json!({"handle": "eve", "role": "member"})),
    )
    .await;
    let limited = mint(&w.fx, w.eve.id, &[READ], &["other"]).await;
    let (status, body) = req(&w.fx, "GET", MINE, Some(&limited), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["invitations"], json!([]));
    let (status, _) = req(&w.fx, "GET", MINE, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = req(
        &w.fx,
        "DELETE",
        &format!("{ORG}/invitations/eve"),
        Some(&w.eve.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = req(
        &w.fx,
        "POST",
        "/api/v1/invitations/acme/accept",
        Some(&w.eve.token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(audits(&w, "org.invite_accept").await, 0);
}

#[tokio::test]
async fn an_invitation_to_an_account_already_in_the_organization_is_a_conflict() {
    let w = world().await;
    let (status, value) = req(
        &w.fx,
        "POST",
        &invitations(),
        Some(&w.owen.token),
        Some(&json!({"handle": "mona", "role": "owner"})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert!(is_problem(&value, "name-taken"));
}
