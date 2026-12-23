// SPDX-License-Identifier: Apache-2.0
//! Tests for the team routes, and for what a team, a role in an organization or a removal does to
//! what a person can really see and do on a model of the organization.

use axum::http::StatusCode;
use kipu_core::{EntityId, OrgRole};
use serde_json::{json, Value};

use crate::access_tests::{
    account, audit_of, create_in, download, join, list_access, push_to, put_access, see,
    set_visibility, token_with, world, World,
};
use crate::browser_tests::{browser, page, post_form, post_with_csrf};
use crate::lifecycle_tests::is_problem;
use crate::transfer_tests::{api, call};

/// The organization `acme` with its owner `ada` and three other people: `carol`, a plain member,
/// `mike`, a maintainer, and `lia`, who has no relation to it. Each has a token.
struct Acme {
    w: World,
    carol: (EntityId, String),
    mike: (EntityId, String),
    lia: (EntityId, String),
}

async fn acme() -> Acme {
    let w = world().await;
    let carol = account(&w.fx, "carol").await;
    let mike = account(&w.fx, "mike").await;
    let lia = account(&w.fx, "lia").await;
    join(&w.fx, "acme", carol.0, OrgRole::Member, w.ada_id).await;
    join(&w.fx, "acme", mike.0, OrgRole::Maintainer, w.ada_id).await;
    Acme {
        w,
        carol,
        mike,
        lia,
    }
}

/// A JSON request to `path` with `method`, sent with `token` when given.
async fn send_json(
    a: &Acme,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    call(&a.w.fx, api(method, path, token, body.as_ref())).await
}

/// Create the team `name` in `acme` as `token`'s owner; the status of the request.
async fn team(a: &Acme, token: &str, name: &str) -> StatusCode {
    let body = json!({"name": name});
    send_json(
        a,
        "POST",
        "/api/v1/orgs/acme/teams",
        Some(token),
        Some(body),
    )
    .await
    .0
}

/// Put `handle` on the team `name`, as `token`; the status of the request.
async fn add(a: &Acme, token: &str, name: &str, handle: &str) -> StatusCode {
    let path = format!("/api/v1/orgs/acme/teams/{name}/members/{handle}");
    send_json(a, "PUT", &path, Some(token), None).await.0
}

/// Take `handle` off the team `name`, as `token`; the status of the request.
async fn remove(a: &Acme, token: &str, name: &str, handle: &str) -> StatusCode {
    let path = format!("/api/v1/orgs/acme/teams/{name}/members/{handle}");
    send_json(a, "DELETE", &path, Some(token), None).await.0
}

/// The `acme/m` model that the owner pushed, private, with one file.
async fn private_acme_model(a: &Acme) {
    let (ada, ada_id) = (&a.w.ada, a.w.ada_id);
    assert_eq!(
        create_in(&a.w.fx, ada, "acme", "m", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(
        push_to(&a.w.fx, ada, ada_id, ("acme", "m"), b"one").await,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn reading_teams_needs_membership_and_names_the_refusal() {
    let a = acme().await;
    let (status, value) = send_json(&a, "GET", "/api/v1/orgs/acme/teams", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    let lia = a.lia.1.clone();
    let (status, value) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams",
        Some(lia.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    let carol = a.carol.1.clone();
    let (status, _) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/nope/teams",
        Some(carol.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn members_list_teams_and_their_members_with_no_role() {
    let a = acme().await;
    let (ada, carol) = (a.w.ada.clone(), a.carol.1.clone());
    assert_eq!(team(&a, &ada, "readers").await, StatusCode::CREATED);
    assert_eq!(
        add(&a, &ada, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    let (status, list) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams",
        Some(carol.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list, json!({"teams": [{"name": "readers", "members": 1}]}));
    let (status, members) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams/readers/members",
        Some(carol.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(members["members"][0]["handle"], "carol");
    assert!(members["members"][0]["role"].is_null());
    let lia = a.lia.1.clone();
    let (status, _) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams/readers/members",
        Some(lia.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn creating_a_team_needs_maintainer_rights_and_a_valid_free_name() {
    let a = acme().await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    let body = json!({"name": "builders"});
    let (status, value) = send_json(
        &a,
        "POST",
        "/api/v1/orgs/acme/teams",
        None,
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{value}");
    let (status, value) = send_json(
        &a,
        "POST",
        "/api/v1/orgs/acme/teams",
        Some(carol.as_str()),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    let (status, created) = send_json(
        &a,
        "POST",
        "/api/v1/orgs/acme/teams",
        Some(mike.as_str()),
        Some(body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created, json!({"name": "builders", "members": 0}));
    let (status, value) = send_json(
        &a,
        "POST",
        "/api/v1/orgs/acme/teams",
        Some(ada.as_str()),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{value}");
    assert!(is_problem(&value, "name-taken"));
    let long = "a".repeat(40);
    for bad in ["", "Readers", "-x", "has space", long.as_str()] {
        let body = json!({"name": bad});
        let (status, value) = send_json(
            &a,
            "POST",
            "/api/v1/orgs/acme/teams",
            Some(ada.as_str()),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}: {value}");
    }
}

#[tokio::test]
async fn adding_and_removing_members_follows_the_organization_and_repeats_change_nothing() {
    let a = acme().await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    team(&a, &ada, "readers").await;
    assert_eq!(
        add(&a, &mike, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        add(&a, &mike, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(audit_of(&a.w.fx, "team.member_add").await.len(), 1);
    assert_eq!(
        add(&a, &mike, "readers", "lia").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(add(&a, &mike, "nope", "carol").await, StatusCode::NOT_FOUND);
    assert_eq!(
        add(&a, &carol, "readers", "carol").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        add(&a, &mike, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        remove(&a, &mike, "readers", "mike").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        remove(&a, &mike, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        remove(&a, &mike, "readers", "carol").await,
        StatusCode::NOT_FOUND
    );
    let events = audit_of(&a.w.fx, "team.member_remove").await;
    assert_eq!(
        events,
        vec![(
            "acme".to_owned(),
            json!({"team": "readers", "member": "carol"})
        )]
    );
}

#[tokio::test]
async fn a_plain_member_may_leave_a_team_but_not_remove_someone_else() {
    let a = acme().await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    team(&a, &ada, "readers").await;
    add(&a, &mike, "readers", "carol").await;
    add(&a, &mike, "readers", "mike").await;
    assert_eq!(
        remove(&a, &carol, "readers", "mike").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        remove(&a, &carol, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        remove(&a, &carol, "readers", "carol").await,
        StatusCode::NOT_FOUND
    );
    let (_, members) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams/readers/members",
        Some(mike.as_str()),
        None,
    )
    .await;
    let handles: Vec<&str> = members["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["handle"].as_str().unwrap())
        .collect();
    assert_eq!(handles, ["mike"]);
}

#[tokio::test]
async fn deleting_a_team_needs_maintainer_rights_and_is_audited_once() {
    let a = acme().await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    team(&a, &ada, "readers").await;
    let delete = |token: String, name: &'static str| {
        let path = format!("/api/v1/orgs/acme/teams/{name}");
        let a = &a;
        async move {
            send_json(a, "DELETE", &path, Some(token.as_str()), None)
                .await
                .0
        }
    };
    assert_eq!(
        delete(carol.clone(), "readers").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(delete(mike.clone(), "nope").await, StatusCode::NOT_FOUND);
    assert_eq!(
        delete(mike.clone(), "readers").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(delete(mike.clone(), "readers").await, StatusCode::NOT_FOUND);
    assert_eq!(audit_of(&a.w.fx, "team.delete").await.len(), 1);
    assert_eq!(audit_of(&a.w.fx, "team.create").await.len(), 1);
}

#[tokio::test]
async fn anonymous_and_unscoped_tokens_are_refused_on_every_team_route() {
    let a = acme().await;
    let ada = a.w.ada.clone();
    team(&a, &ada, "readers").await;
    let models_only = token_with(&a.w.fx, a.w.ada_id, &["models:admin"], &[]).await;
    let (status, _) = send_json(
        &a,
        "POST",
        "/api/v1/orgs/acme/teams",
        Some(models_only.as_str()),
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams",
        Some(models_only.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams/readers/members",
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_limited_to_other_namespaces_cannot_manage_teams_here() {
    let a = acme().await;
    let limited = token_with(&a.w.fx, a.w.ada_id, &["orgs:admin"], &["ada"]).await;
    let (status, value) = send_json(
        &a,
        "POST",
        "/api/v1/orgs/acme/teams",
        Some(limited.as_str()),
        Some(json!({"name": "x"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    let (status, _) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams",
        Some(limited.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_plain_member_and_a_maintainer_without_a_grant_do_not_see_a_private_model() {
    let a = acme().await;
    private_acme_model(&a).await;
    let model = ("acme", "m");
    let (carol, mike) = (a.carol.1.clone(), a.mike.1.clone());
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        see(&a.w.fx, Some(mike.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        download(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        see(&a.w.fx, Some(a.w.ada.as_str()), model).await,
        StatusCode::OK
    );
    assert_eq!(
        download(&a.w.fx, Some(a.w.ada.as_str()), model).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_member_creates_a_model_only_when_the_policy_allows_and_then_administers_it() {
    let a = acme().await;
    let (ada, carol, mike) = (a.w.ada.clone(), a.carol.1.clone(), a.mike.1.clone());
    assert_eq!(
        create_in(&a.w.fx, &carol, "acme", "x", "private").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        create_in(&a.w.fx, &mike, "acme", "y", "private").await,
        StatusCode::CREATED
    );
    let (status, _) = send_json(
        &a,
        "PATCH",
        "/api/v1/orgs/acme",
        Some(ada.as_str()),
        Some(json!({"allow_member_repo_create": true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        create_in(&a.w.fx, &carol, "acme", "x", "private").await,
        StatusCode::CREATED
    );
    assert_eq!(
        set_visibility(&a.w.fx, &carol, ("acme", "x"), "public").await,
        StatusCode::OK
    );
    let (status, body) = list_access(&a.w.fx, Some(carol.as_str()), ("acme", "x")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body["access"][0],
        json!({"kind": "account", "name": "carol", "role": "admin"})
    );
}

#[tokio::test]
async fn a_read_grant_through_a_team_reaches_its_members_and_ends_with_the_grant() {
    let a = acme().await;
    private_acme_model(&a).await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    let model = ("acme", "m");
    team(&a, &ada, "readers").await;
    add(&a, &mike, "readers", "carol").await;
    let grant = |role: &'static str| put_access(&a.w.fx, &ada, model, ("team", "readers"), role);
    assert_eq!(grant("read").await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    assert_eq!(
        download(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    assert_eq!(
        push_to(&a.w.fx, &carol, a.carol.0, model, b"two").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set_visibility(&a.w.fx, &carol, model, "public").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(grant("write").await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        push_to(&a.w.fx, &carol, a.carol.0, model, b"two").await,
        StatusCode::CREATED
    );
    assert_eq!(
        set_visibility(&a.w.fx, &carol, model, "public").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(grant("admin").await.0, StatusCode::NO_CONTENT);
    assert_eq!(
        set_visibility(&a.w.fx, &carol, model, "public").await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn leaving_or_losing_a_team_takes_its_grant_away_at_the_next_request() {
    let a = acme().await;
    private_acme_model(&a).await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    let model = ("acme", "m");
    team(&a, &ada, "readers").await;
    put_access(&a.w.fx, &ada, model, ("team", "readers"), "read").await;
    add(&a, &mike, "readers", "carol").await;
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    assert_eq!(
        remove(&a, &carol, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    add(&a, &mike, "readers", "carol").await;
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    assert_eq!(
        remove(&a, &mike, "readers", "carol").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn deleting_a_team_takes_its_grant_away() {
    let a = acme().await;
    private_acme_model(&a).await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    let model = ("acme", "m");
    team(&a, &ada, "readers").await;
    add(&a, &mike, "readers", "carol").await;
    put_access(&a.w.fx, &ada, model, ("team", "readers"), "read").await;
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    let (status, _) = send_json(
        &a,
        "DELETE",
        "/api/v1/orgs/acme/teams/readers",
        Some(mike.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn removal_from_the_organization_takes_away_team_and_direct_grants() {
    let a = acme().await;
    private_acme_model(&a).await;
    let (ada, mike, carol) = (a.w.ada.clone(), a.mike.1.clone(), a.carol.1.clone());
    let model = ("acme", "m");
    team(&a, &ada, "readers").await;
    add(&a, &mike, "readers", "carol").await;
    put_access(&a.w.fx, &ada, model, ("team", "readers"), "write").await;
    put_access(&a.w.fx, &ada, model, ("account", "carol"), "read").await;
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    let (status, _) = send_json(
        &a,
        "DELETE",
        "/api/v1/orgs/acme/members/carol",
        Some(ada.as_str()),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        see(&a.w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        push_to(&a.w.fx, &carol, a.carol.0, model, b"x").await,
        StatusCode::NOT_FOUND
    );
    let (_, members) = send_json(
        &a,
        "GET",
        "/api/v1/orgs/acme/teams/readers/members",
        Some(ada.as_str()),
        None,
    )
    .await;
    assert_eq!(members["members"].as_array().unwrap().len(), 0);
}

/// The names of the teams of `acme`, read from the store.
async fn team_names(fx: &crate::tests::Fixture) -> Vec<String> {
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let teams = fx.state.meta.list_teams(org.id).await.unwrap();
    teams.into_iter().map(|team| team.name).collect()
}

#[tokio::test]
async fn the_team_forms_create_add_remove_and_delete_through_the_pages() {
    let a = acme().await;
    let owner = browser(&a.w.fx, "ada").await;
    let fields = [("name", "core")];
    let (status, location, _) = post_form(&a.w.fx, &owner, "/orgs/acme/teams", &fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/acme/teams?saved=1");
    let (status, html) = page(&a.w.fx, &owner, "/orgs/acme/teams").await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("href=\"/orgs/acme/teams/core\""));

    let members = "/orgs/acme/teams/core/members";
    let (status, location, _) = post_form(&a.w.fx, &owner, members, &[("handle", "carol")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/acme/teams/core?saved=1");
    let (_, html) = page(&a.w.fx, &owner, "/orgs/acme/teams/core").await;
    assert!(html.contains("carol"));

    let remove = "/orgs/acme/teams/core/members/carol/remove";
    let (status, _, _) = post_form(&a.w.fx, &owner, remove, &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, html) = page(&a.w.fx, &owner, "/orgs/acme/teams/core").await;
    assert!(!html.contains("carol"));

    let (status, location, _) =
        post_form(&a.w.fx, &owner, "/orgs/acme/teams/core/delete", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/orgs/acme/teams?deleted=1");
    assert_eq!(team_names(&a.w.fx).await, Vec::<String>::new());
    let (status, _) = page(&a.w.fx, &owner, "/orgs/acme/teams/core").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_plain_member_cannot_create_a_team_but_sees_the_list() {
    let a = acme().await;
    let carol = browser(&a.w.fx, "carol").await;
    let (status, _, _) = post_form(&a.w.fx, &carol, "/orgs/acme/teams", &[("name", "nope")]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(team_names(&a.w.fx).await, Vec::<String>::new());
    let (status, _) = page(&a.w.fx, &carol, "/orgs/acme/teams").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_stranger_is_refused_the_team_pages_and_forms() {
    let a = acme().await;
    let owner = browser(&a.w.fx, "ada").await;
    post_form(&a.w.fx, &owner, "/orgs/acme/teams", &[("name", "core")]).await;
    let lia = browser(&a.w.fx, "lia").await;
    let (status, _) = page(&a.w.fx, &lia, "/orgs/acme/teams").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = page(&a.w.fx, &lia, "/orgs/acme/teams/core").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = post_form(
        &a.w.fx,
        &lia,
        "/orgs/acme/teams/core/members",
        &[("handle", "lia")],
    )
    .await;
    assert!(status.is_client_error());
    let (_, html) = page(&a.w.fx, &owner, "/orgs/acme/teams/core").await;
    assert!(!html.contains("lia"));
}

#[tokio::test]
async fn a_team_form_with_a_bad_csrf_value_changes_nothing() {
    let a = acme().await;
    let owner = browser(&a.w.fx, "ada").await;
    let (status, _, _) = post_with_csrf(
        &a.w.fx,
        &owner,
        "/orgs/acme/teams",
        &[("name", "core")],
        Some("forged"),
    )
    .await;
    assert!(status.is_client_error());
    assert_eq!(team_names(&a.w.fx).await, Vec::<String>::new());
}

#[tokio::test]
async fn an_invalid_team_name_on_the_form_is_shown_with_its_field() {
    let a = acme().await;
    let owner = browser(&a.w.fx, "ada").await;
    let (status, _, body) = post_form(
        &a.w.fx,
        &owner,
        "/orgs/acme/teams",
        &[("name", "Not Valid")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Use 1 to 39 letters a to z"));
    assert_eq!(team_names(&a.w.fx).await, Vec::<String>::new());
}
