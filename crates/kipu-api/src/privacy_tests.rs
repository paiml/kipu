// SPDX-License-Identifier: Apache-2.0
//! Tests of the "Your data" pages through the real router: the export, the refusals of the
//! erase form, the blockers, and what an erasure leaves behind.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use kipu_core::signing::SecretKey;
use kipu_core::{timestamp, Digest, EntityId, OrgRole, RepoRole};
use kipu_meta::{AuditEvent, KeyOwner, OrgProfile, Subject};
use serde_json::Value;

use crate::access_tests::{account, create_in, join, push_to, see};
use crate::auth_tests::{
    account_id, form_request, get_with, session_value_of, set_cookie_lines, sign_in,
};
use crate::browser_tests::{browser, page, post_form, post_with_csrf, Browser};
use crate::oidc_settings::NewPeople;
use crate::privacy_pages::is_recent;
use crate::session;
use crate::settings_tests::{self as settings, linked_browser};
use crate::tests::{complete_setup, fixture, send, text_of, Fixture, HTML, PASSWORD};
use crate::transfer_tests::{api, call};

/// Fields that the export document must always hold, as lists.
const LISTS: [&str; 9] = [
    "sessions",
    "tokens",
    "signing_keys",
    "organizations",
    "teams",
    "roles",
    "models",
    "revisions",
    "audit_events",
];

/// What the erase tests need: `mia` holds sessions, tokens, a key, two organizations with a team,
/// a read role on `zed/other`, a model of her own and a commit on it. `zed` owns `zed/other`.
struct Mia {
    token: String,
    browser: Browser,
}

/// Make `id` a member of `acme`, the owner of `mialab` with a team, and give her a signing key.
async fn give_organizations_and_key(fx: &Fixture, id: EntityId, ada: EntityId) {
    join(fx, "acme", id, OrgRole::Member, ada).await;
    fx.state
        .meta
        .create_org("mialab", OrgProfile::named("Mia Lab"), id)
        .await
        .unwrap();
    let org = fx.state.meta.get_org("mialab").await.unwrap().unwrap();
    let team = fx.state.meta.create_team(org.id, "core").await.unwrap();
    fx.state.meta.add_team_member(team.id, id).await.unwrap();
    let key = SecretKey::from_seed(&[7; 32]).public();
    let now = timestamp::now_rfc3339();
    fx.state
        .meta
        .add_signing_key(KeyOwner::Account(id), "laptop", key, &now)
        .await
        .unwrap();
}

/// Give `id` a read role on `zed/other`, and a model of her own with one commit.
async fn give_models_and_role(fx: &Fixture, id: EntityId, token: &str) {
    let repo = fx
        .state
        .meta
        .get_repo("zed", "other")
        .await
        .unwrap()
        .unwrap();
    fx.state
        .meta
        .set_grant(repo.id, Subject::Account(id), RepoRole::Read)
        .await
        .unwrap();
    create_in(fx, token, "mia", "tiny", "public").await;
    push_to(fx, token, id, ("mia", "tiny"), b"mia data").await;
}

/// A server where `ada` is the instance administrator and `mia` has everything listed above.
async fn mia_world() -> (Fixture, Mia) {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = account_id(&fx, "ada").await;
    fx.state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), ada)
        .await
        .unwrap();
    let (zed, zed_token) = account(&fx, "zed").await;
    create_in(&fx, &zed_token, "zed", "other", "public").await;
    push_to(&fx, &zed_token, zed, ("zed", "other"), b"zed data").await;
    let (id, token) = account(&fx, "mia").await;
    give_organizations_and_key(&fx, id, ada).await;
    give_models_and_role(&fx, id, &token).await;
    let browser = browser(&fx, "mia").await;
    (fx, Mia { token, browser })
}

/// A signed-in browser of `tom`, who holds nothing that blocks an erasure.
async fn plain_browser(fx: &Fixture) -> Browser {
    account(fx, "tom").await;
    browser(fx, "tom").await
}

/// The stored hash of the account `handle`.
async fn password_hash_of(fx: &Fixture, handle: &str) -> String {
    fx.state
        .meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .unwrap()
        .password_hash
}

/// The `Authorization` request of `path` with a bearer `token`; the status of the answer.
async fn status_with_token(fx: &Fixture, path: &str, token: &str) -> StatusCode {
    let request = Request::builder()
        .uri(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    send(&fx.app, request).await.status()
}

/// Post the erase form of `browser` with the typed `handle` and `password`, and return the
/// response itself, so its `Set-Cookie` lines can be read.
async fn erase_form(
    fx: &Fixture,
    browser: &Browser,
    password: &str,
    handle: &str,
) -> axum::response::Response {
    let fields = [
        ("current_password", password),
        ("confirm_handle", handle),
        ("csrf", browser.csrf.as_str()),
    ];
    let request = form_request("/settings/privacy/erase", Some(&browser.header()), &fields);
    send(&fx.app, request).await
}

/// The audit events of kind `erase` that the server holds.
async fn erase_events(fx: &Fixture) -> Vec<AuditEvent> {
    fx.state
        .meta
        .list_audit(500)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.action == "account.erase")
        .collect()
}

#[tokio::test]
async fn the_export_holds_everything_of_the_person_and_nothing_of_another() {
    let (fx, mia) = mia_world().await;
    let (status, body) = page(&fx, &mia.browser, "/settings/privacy/export").await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(doc["format"], 1);
    assert_eq!(doc["account"]["handle"], "mia");
    assert_eq!(doc["account"]["email"], "mia@example.org");
    for list in LISTS {
        assert!(
            doc[list].as_array().is_some_and(|items| !items.is_empty()),
            "{list} is empty"
        );
    }
    let revisions = doc["revisions"].as_array().unwrap();
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0]["repo"], "mia/tiny");
    assert!(!body.contains("zed@example.org"));
    assert!(!body.contains(&account_id(&fx, "zed").await.to_string()));
}

#[tokio::test]
async fn the_export_text_holds_no_hash_and_no_secret() {
    let (fx, mia) = mia_world().await;
    let (_, body) = page(&fx, &mia.browser, "/settings/privacy/export").await;
    let session_value = mia.browser.cookie.trim_start_matches("kipu_session=");
    assert!(!body.contains(&password_hash_of(&fx, "mia").await));
    assert!(!body.contains(&session::hash_cookie_value(session_value)));
    assert!(!body.contains(&Digest::sha256_of(mia.token.as_bytes()).hex()));
    assert!(!body.contains(session_value));
    assert!(!body.contains(&mia.token));
}

#[tokio::test]
async fn a_token_is_refused_where_a_browser_session_is_needed() {
    let (fx, mia) = mia_world().await;
    for path in ["/settings/privacy", "/settings/privacy/export"] {
        assert_eq!(
            status_with_token(&fx, path, &mia.token).await,
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn an_anonymous_browser_is_sent_to_sign_in() {
    let (fx, _mia) = mia_world().await;
    for path in ["/settings/privacy", "/settings/privacy/export"] {
        let response = send(&fx.app, get_with(path, None, Some(HTML))).await;
        assert!(response.status().is_redirection(), "{path}");
        let location = response.headers()[header::LOCATION].to_str().unwrap();
        assert!(location.starts_with("/login"), "{location}");
    }
}

#[tokio::test]
async fn an_erase_form_without_the_csrf_value_is_refused() {
    let (fx, mia) = mia_world().await;
    let fields = [("current_password", PASSWORD), ("confirm_handle", "mia")];
    let (status, _, _) = post_with_csrf(
        &fx,
        &mia.browser,
        "/settings/privacy/erase",
        &fields,
        Some(""),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(account_id_exists(&fx, "mia").await);
}

#[tokio::test]
async fn a_wrong_password_or_handle_answers_422_with_the_page() {
    let (fx, _mia) = mia_world().await;
    let tom = plain_browser(&fx).await;
    let wrong_password = [
        ("current_password", "not the password"),
        ("confirm_handle", "tom"),
    ];
    let (status, _, body) = post_form(&fx, &tom, "/settings/privacy/erase", &wrong_password).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("That is not your current password."));
    let wrong_handle = [
        ("current_password", PASSWORD),
        ("confirm_handle", "someone"),
    ];
    let (status, _, body) = post_form(&fx, &tom, "/settings/privacy/erase", &wrong_handle).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Type your handle exactly as it is shown"));
    assert!(account_id_exists(&fx, "tom").await);
}

#[tokio::test]
async fn the_throttle_of_the_password_form_also_stops_the_erase_form() {
    let (fx, _mia) = mia_world().await;
    let tom = plain_browser(&fx).await;
    let wrong = [
        ("current_password", "not the password"),
        ("confirm_handle", "tom"),
    ];
    for _ in 0..5 {
        let (status, _, _) = post_form(&fx, &tom, "/settings/privacy/erase", &wrong).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    }
    let right = [("current_password", PASSWORD), ("confirm_handle", "tom")];
    let (status, _, body) = post_form(&fx, &tom, "/settings/privacy/erase", &right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body.contains("Too many wrong current passwords"));
    assert!(account_id_exists(&fx, "tom").await);
}

#[tokio::test]
async fn blockers_hide_the_form_and_refuse_the_erasure_with_409() {
    let (fx, mia) = mia_world().await;
    let response = send(
        &fx.app,
        get_with("/settings/privacy", Some(&mia.browser.header()), Some(HTML)),
    )
    .await;
    let page = text_of(response).await;
    assert!(!page.contains("name=\"confirm_handle\""));
    assert!(page.contains("/models/mia/tiny/settings"));
    assert!(page.contains("/orgs/mialab/members"));
    let fields = [("current_password", PASSWORD), ("confirm_handle", "mia")];
    let (status, _, _) = post_form(&fx, &mia.browser, "/settings/privacy/erase", &fields).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(account_id_exists(&fx, "mia").await);
    assert_eq!(erase_events(&fx).await.len(), 0);
}

#[tokio::test]
async fn an_erasure_ends_the_person_and_keeps_the_history_under_a_pseudonym() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (zed, zed_token) = account(&fx, "zed").await;
    create_in(&fx, &zed_token, "zed", "other", "public").await;
    let (rowena, rowena_token) = account(&fx, "rowena").await;
    let repo = fx
        .state
        .meta
        .get_repo("zed", "other")
        .await
        .unwrap()
        .unwrap();
    fx.state
        .meta
        .set_grant(repo.id, Subject::Account(rowena), RepoRole::Write)
        .await
        .unwrap();
    push_to(&fx, &zed_token, zed, ("zed", "other"), b"zed data").await;
    push_to(&fx, &rowena_token, rowena, ("zed", "other"), b"rowena data").await;
    let browser = browser(&fx, "rowena").await;
    let head_before = head_of(&fx, "zed", "other").await;
    let response = erase_form(&fx, &browser, PASSWORD, "ROWENA").await;
    assert_eq!(response.status(), StatusCode::OK);
    let cookies = set_cookie_lines(&response);
    assert!(cookies
        .iter()
        .any(|line| line.starts_with("kipu_session=") && line.contains("Max-Age=0")));
    assert!(text_of(response).await.contains("href=\"/\""));
    assert_ne!(
        page(&fx, &browser, "/settings/privacy").await.0,
        StatusCode::OK
    );
    assert!(
        !status_with_token(&fx, "/api/v1/models/zed/other", &rowena_token)
            .await
            .is_success()
    );
    let retry = sign_in(&fx, "rowena", PASSWORD, None).await;
    assert!(session_value_of(&retry).is_none());
    assert_eq!(head_of(&fx, "zed", "other").await, head_before);
    assert!(see(&fx, None, ("zed", "other")).await.is_success());
    let commits = send(
        &fx.app,
        get_with("/models/zed/other/commits", None, Some(HTML)),
    )
    .await;
    assert!(text_of(commits).await.contains("deleted-user-"));
    let events = erase_events(&fx).await;
    assert_eq!(events.len(), 1);
    let rendered = format!("{events:?}");
    assert!(!rendered.to_lowercase().contains("rowena"));
    assert!(!rendered.contains("@example.org"));
}

/// The head revision of `ns/name`, read through the API as an anonymous caller.
async fn head_of(fx: &Fixture, ns: &str, name: &str) -> Option<Value> {
    let (_, card) = call(
        fx,
        api("GET", &format!("/api/v1/models/{ns}/{name}"), None, None),
    )
    .await;
    card.get("head").cloned()
}

/// Whether an account with `handle` is still stored.
async fn account_id_exists(fx: &Fixture, handle: &str) -> bool {
    fx.state
        .meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .is_some()
}

/// The path of the erase form.
const ERASE_PATH: &str = "/settings/privacy/erase";

#[tokio::test]
async fn an_account_without_a_password_erases_with_its_handle_alone() {
    let (fx, _service) = settings::fixture_with_service(NewPeople::Existing).await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let linus = linked_browser(&fx, "linus").await;
    let body = text_of(settings::get_page(&fx, &linus, "/settings/privacy").await).await;
    assert!(!body.contains("current_password"), "{body}");
    let wrong = settings::post(&fx, &linus, ERASE_PATH, &[("confirm_handle", "someone")]).await;
    assert_eq!(wrong.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert!(account_id_exists(&fx, "linus").await);
    let erased = settings::post(&fx, &linus, ERASE_PATH, &[("confirm_handle", "linus")]).await;
    assert_eq!(erased.status(), StatusCode::OK);
    assert!(!account_id_exists(&fx, "linus").await);
}

#[tokio::test]
async fn an_account_with_a_password_still_needs_it_to_erase() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let tom = plain_browser(&fx).await;
    for current in [Some(""), Some(" "), None] {
        let mut fields = vec![("confirm_handle", "tom")];
        if let Some(text) = current {
            fields.push(("current_password", text));
        }
        let (status, _, _) = post_form(&fx, &tom, ERASE_PATH, &fields).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{current:?}");
    }
    assert!(account_id_exists(&fx, "tom").await);
}

#[test]
fn a_session_counts_as_recent_for_fifteen_minutes_and_no_longer() {
    let now = "2026-12-24T12:00:00Z";
    assert!(is_recent("2026-12-24T11:45:00Z", now));
    assert!(is_recent(now, now));
    assert!(!is_recent("2026-12-24T11:44:59Z", now));
    assert!(!is_recent("2026-12-24T12:00:01Z", now));
    assert!(!is_recent("garbage", now));
    assert!(!is_recent("", now));
}
