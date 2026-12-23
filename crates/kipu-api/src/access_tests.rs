// SPDX-License-Identifier: Apache-2.0
//! Tests for the repository access routes, and the helpers that the team tests share: a server
//! with organizations, accounts with tokens, pushes into any namespace, and the calls that show
//! or serve a model.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};

use kipu_core::wire::{CompleteRequest, FileDecl, PreuploadRequest, PreuploadResponse};
use kipu_core::{timestamp, Digest, EntityId, OrgRole};
use kipu_meta::{NewAccount, NewToken, OrgProfile};
use serde_json::{json, Value};

use crate::auth_tests::{account_id, make_token};
use crate::browser_tests::{browser, page, post_form, post_with_csrf};
use crate::lifecycle_tests::{fetch, is_problem};
use crate::password::hash_password;
use crate::tests::{complete_setup, fixture, send, Fixture, PASSWORD};
use crate::transfer_tests::{api, call, commit_body, manifest, FAR_FUTURE};

/// Scopes of the tokens the tests hand out: every model and organization scope.
pub(crate) const FULL: [&str; 2] = ["models:admin", "orgs:admin"];

/// A server with `ada` as the instance administrator, her token, and the `acme` organization
/// that she owns.
pub(crate) struct World {
    pub(crate) fx: Fixture,
    pub(crate) ada: String,
    pub(crate) ada_id: EntityId,
}

/// Set up the server, `ada` and `acme` (owned by `ada`).
pub(crate) async fn world() -> World {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada_id = account_id(&fx, "ada").await;
    let ada = make_token(&fx, &ada_id.to_string(), &FULL, FAR_FUTURE).await;
    let profile = OrgProfile::named("Acme");
    fx.state
        .meta
        .create_org("acme", profile, ada_id)
        .await
        .unwrap();
    World { fx, ada, ada_id }
}

/// Create an ordinary account `handle` and return its id and a token with every test scope.
pub(crate) async fn account(fx: &Fixture, handle: &str) -> (EntityId, String) {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: handle.to_owned(),
        email: format!("{handle}@example.org"),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    let id = fx.state.meta.create_account(new).await.unwrap().id;
    let token = make_token(fx, &id.to_string(), &FULL, FAR_FUTURE).await;
    (id, token)
}

/// Make `id` a member of `org` with `role`, as an accepted invitation does.
pub(crate) async fn join(fx: &Fixture, org: &str, id: EntityId, role: OrgRole, by: EntityId) {
    let org = fx.state.meta.get_org(org).await.unwrap().unwrap();
    let now = timestamp::now_rfc3339();
    fx.state
        .meta
        .invite(org.id, id, role, by, &now)
        .await
        .unwrap();
    fx.state.meta.accept_invitation(org.id, id).await.unwrap();
}

/// A token of `owner` with `scopes`, limited to `namespaces` (empty for no limit).
pub(crate) async fn token_with(
    fx: &Fixture,
    owner: EntityId,
    scopes: &[&str],
    namespaces: &[&str],
) -> String {
    let token = format!("kipu_{}", crate::csrf::random_token(32));
    fx.state
        .meta
        .create_token(NewToken {
            owner_id: owner.to_string(),
            name: "limited".to_owned(),
            token_hash: Digest::sha256_of(token.as_bytes()).hex(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            namespaces: namespaces.iter().map(|n| (*n).to_owned()).collect(),
            expires_at: FAR_FUTURE.to_owned(),
        })
        .await
        .unwrap();
    token
}

/// Create `ns/name` with `visibility` as the caller of `token`; the status of the request.
pub(crate) async fn create_in(
    fx: &Fixture,
    token: &str,
    ns: &str,
    name: &str,
    visibility: &str,
) -> StatusCode {
    let body = json!({"namespace": ns, "name": name, "visibility": visibility});
    call(fx, api("POST", "/api/v1/models", Some(token), Some(&body)))
        .await
        .0
}

/// Upload one file `f` with `data` to `ns/name` and commit it as `author`. Returns the first
/// status that is not a success, or the status of the commit.
pub(crate) async fn push_to(
    fx: &Fixture,
    token: &str,
    author: EntityId,
    (ns, name): (&str, &str),
    data: &[u8],
) -> StatusCode {
    let decl = FileDecl {
        path: "f".to_owned(),
        size: data.len() as u64,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let path = format!("/api/v1/models/{ns}/{name}/preupload");
    let (status, value) = call(fx, api("POST", &path, Some(token), Some(&body))).await;
    if status != StatusCode::OK {
        return status;
    }
    let plan: PreuploadResponse = serde_json::from_value(value).unwrap();
    if let Some(missing) = plan.missing.first() {
        let status = put_and_complete(fx, token, data, missing).await;
        if status != StatusCode::CREATED {
            return status;
        }
    }
    let (_, card) = call(
        fx,
        api(
            "GET",
            &format!("/api/v1/models/{ns}/{name}"),
            Some(token),
            None,
        ),
    )
    .await;
    let parent: Option<Digest> = card
        .get("head")
        .and_then(|h| serde_json::from_value(h.clone()).ok());
    let manifest = manifest(author, &[("f", data)], parent.into_iter().collect());
    let body = commit_body(&manifest, parent);
    let path = format!("/api/v1/models/{ns}/{name}/commit");
    call(fx, api("POST", &path, Some(token), Some(&body)))
        .await
        .0
}

/// Send the bytes of one missing blob and complete it. Returns the status of the completion.
pub(crate) async fn put_and_complete(
    fx: &Fixture,
    token: &str,
    data: &[u8],
    missing: &kipu_core::wire::MissingBlob,
) -> StatusCode {
    let part = missing.part_url.replace("{n}", "1");
    let put = Request::builder()
        .method("PUT")
        .uri(&part)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(data.to_vec()))
        .unwrap();
    let sent = send(&fx.app, put).await.status();
    if sent != StatusCode::NO_CONTENT {
        return sent;
    }
    let done = CompleteRequest {
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(&done).unwrap();
    call(
        fx,
        api("POST", &missing.complete_url, Some(token), Some(&body)),
    )
    .await
    .0
}

/// The status of `GET /api/v1/models/{ns}/{name}`, the card that a viewer sees.
pub(crate) async fn see(fx: &Fixture, token: Option<&str>, (ns, name): (&str, &str)) -> StatusCode {
    call(
        fx,
        api("GET", &format!("/api/v1/models/{ns}/{name}"), token, None),
    )
    .await
    .0
}

/// The status of a download of file `f` from the `main` branch of `ns/name`.
pub(crate) async fn download(
    fx: &Fixture,
    token: Option<&str>,
    (ns, name): (&str, &str),
) -> StatusCode {
    let path = format!("/models/{ns}/{name}/resolve/main/f");
    fetch(fx, &path, token, &[]).await.0
}

/// `PATCH /api/v1/models/{ns}/{name}` with a new visibility; the status of the request.
pub(crate) async fn set_visibility(
    fx: &Fixture,
    token: &str,
    (ns, name): (&str, &str),
    visibility: &str,
) -> StatusCode {
    let body = json!({"visibility": visibility});
    let path = format!("/api/v1/models/{ns}/{name}");
    call(fx, api("PATCH", &path, Some(token), Some(&body)))
        .await
        .0
}

/// `PUT` a role on `ns/name` for the subject `kind`/`subject`.
pub(crate) async fn put_access(
    fx: &Fixture,
    token: &str,
    (ns, name): (&str, &str),
    (kind, subject): (&str, &str),
    role: &str,
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/{ns}/{name}/access/{kind}/{subject}");
    call(
        fx,
        api("PUT", &path, Some(token), Some(&json!({"role": role}))),
    )
    .await
}

/// `DELETE` the role of the subject `kind`/`subject` on `ns/name`.
pub(crate) async fn delete_access(
    fx: &Fixture,
    token: &str,
    (ns, name): (&str, &str),
    (kind, subject): (&str, &str),
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/{ns}/{name}/access/{kind}/{subject}");
    call(fx, api("DELETE", &path, Some(token), None)).await
}

/// `GET` the roles on `ns/name`.
pub(crate) async fn list_access(
    fx: &Fixture,
    token: Option<&str>,
    (ns, name): (&str, &str),
) -> (StatusCode, Value) {
    let path = format!("/api/v1/models/{ns}/{name}/access");
    call(fx, api("GET", &path, token, None)).await
}

/// The `(target, detail)` of every audit event with `action`, oldest first.
pub(crate) async fn audit_of(fx: &Fixture, action: &str) -> Vec<(String, Value)> {
    let mut events = fx.state.meta.list_audit(500).await.unwrap();
    events.reverse();
    events
        .into_iter()
        .filter(|e| e.action == action)
        .map(|e| {
            (
                e.target,
                serde_json::from_str(&e.detail).unwrap_or(Value::Null),
            )
        })
        .collect()
}

/// A server with `ada` owning `ada/m` (private, one file) and `carol`, an account with no
/// relation to it. Returns the world and carol's id and token.
async fn with_private_model() -> (World, EntityId, String) {
    let w = world().await;
    let (carol_id, carol) = account(&w.fx, "carol").await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "ada", "m", "private").await,
        StatusCode::CREATED
    );
    let pushed = push_to(&w.fx, &w.ada, w.ada_id, ("ada", "m"), b"one").await;
    assert_eq!(pushed, StatusCode::CREATED);
    (w, carol_id, carol)
}

#[tokio::test]
async fn a_private_model_is_not_found_to_a_stranger_or_an_anonymous_caller() {
    let (w, _, carol) = with_private_model().await;
    let model = ("ada", "m");
    assert_eq!(
        see(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(see(&w.fx, None, model).await, StatusCode::NOT_FOUND);
    assert_eq!(
        download(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(download(&w.fx, None, model).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_read_grant_lets_the_holder_see_and_download_but_not_push_or_change_settings() {
    let (w, carol_id, carol) = with_private_model().await;
    let model = ("ada", "m");
    let (status, _) = put_access(&w.fx, &w.ada, model, ("account", "carol"), "read").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        see(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    assert_eq!(
        download(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    let pushed = push_to(&w.fx, &carol, carol_id, model, b"two").await;
    assert_eq!(pushed, StatusCode::FORBIDDEN);
    assert_eq!(
        set_visibility(&w.fx, &carol, model, "public").await,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_write_grant_lets_the_holder_push_but_not_change_settings() {
    let (w, carol_id, carol) = with_private_model().await;
    let model = ("ada", "m");
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "write").await;
    assert_eq!(
        push_to(&w.fx, &carol, carol_id, model, b"two").await,
        StatusCode::CREATED
    );
    assert_eq!(
        set_visibility(&w.fx, &carol, model, "public").await,
        StatusCode::FORBIDDEN
    );
    let (status, _) = list_access(&w.fx, Some(carol.as_str()), model).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_admin_grant_lets_the_holder_change_visibility_and_access() {
    let (w, _, carol) = with_private_model().await;
    let model = ("ada", "m");
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "admin").await;
    assert_eq!(
        set_visibility(&w.fx, &carol, model, "public").await,
        StatusCode::OK
    );
    assert_eq!(see(&w.fx, None, model).await, StatusCode::OK);
    let (status, body) = list_access(&w.fx, Some(carol.as_str()), model).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["access"][0]["name"], "carol");
}

#[tokio::test]
async fn a_revoked_grant_is_gone_at_the_next_request() {
    let (w, _, carol) = with_private_model().await;
    let model = ("ada", "m");
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "read").await;
    assert_eq!(
        see(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::OK
    );
    let (status, _) = delete_access(&w.fx, &w.ada, model, ("account", "carol")).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        see(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        download(&w.fx, Some(carol.as_str()), model).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn a_second_revoke_is_not_found_and_records_nothing() {
    let (w, _, _) = with_private_model().await;
    let model = ("ada", "m");
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "read").await;
    delete_access(&w.fx, &w.ada, model, ("account", "carol")).await;
    let (status, value) = delete_access(&w.fx, &w.ada, model, ("account", "carol")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(is_problem(&value, "not-found"), "{value}");
    assert_eq!(audit_of(&w.fx, "model.access_revoke").await.len(), 1);
}

#[tokio::test]
async fn granting_writes_one_audit_event_with_names_and_no_event_for_a_repeat() {
    let (w, _, _) = with_private_model().await;
    let model = ("ada", "m");
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "read").await;
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "read").await;
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "write").await;
    let events = audit_of(&w.fx, "model.access_grant").await;
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0].0, "ada/m");
    assert_eq!(
        events[0].1,
        json!({"kind": "account", "name": "carol", "role": "read"})
    );
    assert_eq!(events[1].1["role"], "write");
    delete_access(&w.fx, &w.ada, model, ("account", "carol")).await;
    let revoked = audit_of(&w.fx, "model.access_revoke").await;
    assert_eq!(revoked[0].1, json!({"kind": "account", "name": "carol"}));
}

#[tokio::test]
async fn the_owner_of_a_namespace_cannot_be_given_a_role() {
    let (w, _, _) = with_private_model().await;
    let (status, value) = put_access(&w.fx, &w.ada, ("ada", "m"), ("account", "ada"), "read").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert_eq!(audit_of(&w.fx, "model.access_grant").await.len(), 0);
}

#[tokio::test]
async fn invalid_roles_unknown_kinds_and_unknown_subjects_are_refused() {
    let (w, _, _) = with_private_model().await;
    let model = ("ada", "m");
    let cases = [
        (("account", "carol"), "owner", StatusCode::BAD_REQUEST),
        (("account", "carol"), "", StatusCode::BAD_REQUEST),
        (("group", "carol"), "read", StatusCode::NOT_FOUND),
        (("account", "nobody"), "read", StatusCode::NOT_FOUND),
        (("team", "readers"), "read", StatusCode::NOT_FOUND),
    ];
    for (subject, role, expected) in cases {
        let (status, value) = put_access(&w.fx, &w.ada, model, subject, role).await;
        assert_eq!(status, expected, "{subject:?} {role:?}: {value}");
    }
    assert_eq!(audit_of(&w.fx, "model.access_grant").await.len(), 0);
}

#[tokio::test]
async fn a_team_cannot_be_given_a_role_on_a_model_in_a_person_namespace() {
    let (w, _, _) = with_private_model().await;
    let (status, value) =
        put_access(&w.fx, &w.ada, ("ada", "m"), ("team", "readers"), "read").await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let (status, _) = list_access(&w.fx, Some(w.ada.as_str()), ("ada", "m")).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn listing_access_shows_accounts_and_teams_with_their_roles() {
    let (w, _, _) = with_private_model().await;
    let model = ("ada", "m");
    put_access(&w.fx, &w.ada, model, ("account", "carol"), "read").await;
    let (status, body) = list_access(&w.fx, Some(w.ada.as_str()), model).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"access": [{"kind": "account", "name": "carol", "role": "read"}]})
    );
}

#[tokio::test]
async fn access_routes_refuse_anonymous_callers_and_strangers_to_a_private_model() {
    let (w, _, carol) = with_private_model().await;
    let model = ("ada", "m");
    let (status, _) = list_access(&w.fx, None, model).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = put_access(&w.fx, &carol, model, ("account", "carol"), "admin").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = delete_access(&w.fx, &carol, model, ("account", "ada")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_token_without_the_admin_scope_cannot_change_access() {
    let (w, _, _) = with_private_model().await;
    let model = ("ada", "m");
    let reader = token_with(&w.fx, w.ada_id, &["models:read"], &[]).await;
    let (status, _) = put_access(&w.fx, &reader, model, ("account", "carol"), "read").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = list_access(&w.fx, Some(reader.as_str()), model).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_token_limited_to_other_namespaces_cannot_change_access_here() {
    let (w, _, _) = with_private_model().await;
    let limited = token_with(&w.fx, w.ada_id, &["models:admin"], &["acme"]).await;
    let (status, value) =
        put_access(&w.fx, &limited, ("ada", "m"), ("account", "carol"), "read").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{value}");
    let (status, _) = list_access(&w.fx, Some(limited.as_str()), ("ada", "m")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_token_limited_to_the_namespace_can_change_access_in_it() {
    let (w, _, _) = with_private_model().await;
    let limited = token_with(&w.fx, w.ada_id, &["models:admin"], &["ada"]).await;
    let (status, _) = put_access(&w.fx, &limited, ("ada", "m"), ("account", "carol"), "read").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}

/// The role that `name` holds on `acme/m` as listed by the JSON route, if any.
async fn acme_role_of(fx: &Fixture, token: &str, name: &str) -> Option<String> {
    let (_, value) = list_access(fx, Some(token), ("acme", "m")).await;
    value["access"]
        .as_array()?
        .iter()
        .find(|row| row["name"] == name)
        .and_then(|row| row["role"].as_str().map(str::to_owned))
}

#[tokio::test]
async fn the_access_tab_gives_changes_and_takes_away_a_role() {
    let w = world().await;
    account(&w.fx, "bob").await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "acme", "m", "private").await,
        StatusCode::CREATED
    );
    let owner = browser(&w.fx, "ada").await;
    let tab = "/models/acme/m/settings/access";
    let (status, html) = page(&w.fx, &owner, tab).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("action=\"/models/acme/m/settings/access\""));

    let add = [("kind", "account"), ("name", "bob"), ("role", "write")];
    let (status, location, _) = post_form(&w.fx, &owner, tab, &add).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/models/acme/m/settings/access?changed=1");
    assert_eq!(
        acme_role_of(&w.fx, &w.ada, "bob").await.as_deref(),
        Some("write")
    );

    let change = format!("{tab}/account/bob/role");
    let (status, _, _) = post_form(&w.fx, &owner, &change, &[("role", "admin")]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        acme_role_of(&w.fx, &w.ada, "bob").await.as_deref(),
        Some("admin")
    );

    let remove = format!("{tab}/account/bob/remove");
    let (status, _, _) = post_form(&w.fx, &owner, &remove, &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(acme_role_of(&w.fx, &w.ada, "bob").await, None);
}

#[tokio::test]
async fn the_access_forms_refuse_a_stranger_a_bad_csrf_value_and_an_unknown_role() {
    let w = world().await;
    account(&w.fx, "bob").await;
    assert_eq!(
        create_in(&w.fx, &w.ada, "acme", "m", "private").await,
        StatusCode::CREATED
    );
    let tab = "/models/acme/m/settings/access";
    let stranger = browser(&w.fx, "bob").await;
    let (status, _) = page(&w.fx, &stranger, tab).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let add = [("kind", "account"), ("name", "bob"), ("role", "read")];
    let (status, _, _) = post_form(&w.fx, &stranger, tab, &add).await;
    assert!(matches!(
        status,
        StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
    ));
    assert_eq!(acme_role_of(&w.fx, &w.ada, "bob").await, None);

    let owner = browser(&w.fx, "ada").await;
    let (status, _, _) = post_with_csrf(&w.fx, &owner, tab, &add, Some("forged")).await;
    assert!(status.is_client_error());
    assert_eq!(acme_role_of(&w.fx, &w.ada, "bob").await, None);

    let (status, _, body) = post_form(
        &w.fx,
        &owner,
        tab,
        &[("kind", "account"), ("name", "bob"), ("role", "owner")],
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Type read, write or admin."));
    assert_eq!(acme_role_of(&w.fx, &w.ada, "bob").await, None);
}

#[tokio::test]
async fn the_new_model_form_creates_in_an_organization_and_refuses_a_forged_owner() {
    let w = world().await;
    let (carol_id, _) = account(&w.fx, "carol").await;
    join(&w.fx, "acme", carol_id, OrgRole::Member, w.ada_id).await;
    let owner = browser(&w.fx, "ada").await;
    let (_, form) = page(&w.fx, &owner, "/models/new").await;
    assert!(form.contains("<option value=\"acme\""));

    let made = [
        ("name", "fromform"),
        ("visibility", "private"),
        ("owner", "acme"),
    ];
    let (status, location, _) = post_form(&w.fx, &owner, "/models/new", &made).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(location, "/models/acme/fromform");
    assert!(w
        .fx
        .state
        .meta
        .get_repo("acme", "fromform")
        .await
        .unwrap()
        .is_some());

    let carol = browser(&w.fx, "carol").await;
    for owner_name in ["acme", "ada"] {
        let fields = [
            ("name", "sneaky"),
            ("visibility", "private"),
            ("owner", owner_name),
        ];
        let (status, _, _) = post_form(&w.fx, &carol, "/models/new", &fields).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "owner {owner_name}");
        let repo =
            w.fx.state
                .meta
                .get_repo(owner_name, "sneaky")
                .await
                .unwrap();
        assert!(repo.is_none(), "no model may appear under {owner_name}");
    }
}
