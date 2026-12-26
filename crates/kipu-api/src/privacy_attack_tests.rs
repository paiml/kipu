// SPDX-License-Identifier: Apache-2.0
//! Attacks on the erasure through the real router. The database file is searched after an
//! erasure for the old handle, name and email, and the old name is claimed, reached or reused
//! in several ways: a pseudonym, a freed handle, a racing request, a hostile path, an open
//! upload, an invitation, two owners, the pages and the export. A test that fails here shows a
//! real hole and is left failing on purpose.

use axum::http::StatusCode;
use kipu_core::wire::{FileDecl, PreuploadRequest};
use kipu_core::{timestamp, Digest, EntityId, OrgRole, RepoRole};
use kipu_meta::{NewAccount, OrgProfile, Subject};
use serde_json::{json, Value};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{AssertSqlSafe, Connection};

use crate::access_tests::{account, create_in, join, push_to, token_with, FULL};
use crate::auth_tests::{
    account_id, form_request, get_with, make_token, session_value_of, sign_in,
};
use crate::browser_tests::{browser, page, post_form, Browser};
use crate::database_settings::DATABASE_FILE;
use crate::password::hash_password;
use crate::tests::{complete_setup, fixture, send, text_of, Fixture, HTML, PASSWORD};
use crate::transfer_tests::{api, call, FAR_FUTURE};

/// The handle, name and email of the person who is erased.
const VICTIM: &str = "erinvale";
const VICTIM_NAME: &str = "Erinvale Hartley";
const VICTIM_MAIL: &str = "erinvale@example.org";
/// Lowercase text that the old handle, the name and the email all contain.
const NEEDLE: &str = "erinvale";
const ERASE_PATH: &str = "/settings/privacy/erase";
const ADMIN_ERASE: &str = "/admin/users/erinvale/data/erase";
const DELETE_MODEL: &str = "/models/erinvale/tiny/settings/delete";

/// The person who is erased, with a token and a browser.
struct Victim {
    id: EntityId,
    token: String,
    browser: Browser,
}

/// Create an ordinary account with the given handle, name and email, and the test password.
async fn create_person(fx: &Fixture, handle: &str, name: &str, mail: &str) -> EntityId {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: name.to_owned(),
        email: mail.to_owned(),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    fx.state.meta.create_account(new).await.unwrap().id
}

/// An instance with `ada` as administrator and the organization `acme`, where `zed` owns
/// `zed/other` publicly. The victim is a member of `acme`, has a private model with a commit,
/// a write role on `zed/other` with a commit there, a token and a browser.
async fn victim_world() -> (Fixture, Victim, EntityId) {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada = account_id(&fx, "ada").await;
    fx.state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), ada)
        .await
        .unwrap();
    zed_publishes_other(&fx).await;
    let id = create_person(&fx, VICTIM, VICTIM_NAME, VICTIM_MAIL).await;
    let token = make_token(&fx, &id.to_string(), &FULL, FAR_FUTURE).await;
    join(&fx, "acme", id, OrgRole::Member, ada).await;
    grant_write_on_zed_other(&fx, id).await;
    create_in(&fx, &token, VICTIM, "tiny", "private").await;
    push_to(&fx, &token, id, (VICTIM, "tiny"), b"victim data").await;
    push_to(&fx, &token, id, ("zed", "other"), b"victim commit").await;
    let browser = browser(&fx, VICTIM).await;
    (fx, Victim { id, token, browser }, ada)
}

/// Create the public model `zed/other` with one commit by `zed`.
async fn zed_publishes_other(fx: &Fixture) {
    let (zed, zed_token) = account(fx, "zed").await;
    create_in(fx, &zed_token, "zed", "other", "public").await;
    push_to(fx, &zed_token, zed, ("zed", "other"), b"zed data").await;
}

/// Give `id` a write role on `zed/other`.
async fn grant_write_on_zed_other(fx: &Fixture, id: EntityId) {
    let other = fx
        .state
        .meta
        .get_repo("zed", "other")
        .await
        .unwrap()
        .unwrap();
    fx.state
        .meta
        .set_grant(other.id, Subject::Account(id), RepoRole::Write)
        .await
        .unwrap();
}

/// Delete the victim's own model, which an erasure refuses to pass over while it is listed.
/// Its deletion is written to the audit log before the erasure starts.
async fn delete_model(fx: &Fixture, victim: &Victim) {
    let fields = [("confirm", "erinvale/tiny")];
    let (status, _, body) = post_form(fx, &victim.browser, DELETE_MODEL, &fields).await;
    assert!(
        status.is_redirection(),
        "deleting the model: {status} {body}"
    );
}

/// The erase form of `browser`, with the password and the typed handle.
fn erase_request(browser: &Browser) -> axum::http::Request<axum::body::Body> {
    let fields = [
        ("current_password", PASSWORD),
        ("confirm_handle", VICTIM),
        ("csrf", browser.csrf.as_str()),
    ];
    form_request(ERASE_PATH, Some(&browser.header()), &fields)
}

/// Erase the victim through the self-service form and return the status of the answer.
async fn erase_victim(fx: &Fixture, victim: &Victim) -> StatusCode {
    send(&fx.app, erase_request(&victim.browser)).await.status()
}

/// The handle that the erased account of `id` now has.
async fn pseudonym_of(fx: &Fixture, id: EntityId) -> String {
    fx.state.meta.get_account(id).await.unwrap().unwrap().handle
}

/// Read the database file of `fx` through a connection of its own. Each row of `sql` is one text.
async fn sqlite(fx: &Fixture, sql: String) -> Vec<String> {
    let options = SqliteConnectOptions::new()
        .filename(fx.data_dir().join(DATABASE_FILE))
        .read_only(true);
    let mut connection = SqliteConnection::connect_with(&options).await.unwrap();
    sqlx::query_scalar(AssertSqlSafe(sql))
        .fetch_all(&mut connection)
        .await
        .unwrap()
}

/// The number that a single-value query returns.
async fn count(fx: &Fixture, sql: &str) -> i64 {
    let rows = sqlite(fx, format!("SELECT CAST(({sql}) AS TEXT)")).await;
    rows[0].parse().unwrap()
}

/// The highest id of the audit log, so that only later events are searched.
async fn last_audit_id(fx: &Fixture) -> i64 {
    count(fx, "SELECT COALESCE(MAX(id), 0) FROM audit_events").await
}

/// The names of the tables of the database.
async fn table_names(fx: &Fixture) -> Vec<String> {
    let sql = "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'";
    sqlite(fx, sql.to_owned()).await
}

/// Every row of `table` that meets `condition` as one text: each column as an SQL literal, which
/// writes text as it is and bytes in hex.
async fn dump(fx: &Fixture, table: &str, condition: &str) -> Vec<String> {
    let columns = sqlite(
        fx,
        format!("SELECT 'quote(\"' || name || '\")' FROM pragma_table_info('{table}')"),
    )
    .await;
    assert!(!columns.is_empty(), "{table} has no columns");
    let row = columns.join(" || ',' || ");
    sqlite(
        fx,
        format!("SELECT {row} FROM \"{table}\" WHERE {condition}"),
    )
    .await
}

/// The tables that still hold the old handle, name or email, in text or in hex. Each table is
/// searched in full, except the audit events with an id up to `after_audit`, which were written
/// before the erasure and are exempt.
async fn leaking_tables(fx: &Fixture, after_audit: i64) -> Vec<String> {
    let hex = hex::encode(NEEDLE);
    let mut leaks = Vec::new();
    for table in table_names(fx).await {
        let condition = if table == "audit_events" {
            format!("id > {after_audit}")
        } else {
            "true".to_owned()
        };
        let text = dump(fx, &table, &condition).await.join("\n").to_lowercase();
        if text.contains(NEEDLE) || text.contains(&hex) {
            leaks.push(table);
        }
    }
    leaks
}

/// The status of a request that carries only the bearer `token`.
async fn status_with_token(fx: &Fixture, path: &str, token: &str) -> StatusCode {
    call(fx, api("GET", path, Some(token), None)).await.0
}

/// Whether the page at `path` answers 200 with the old name anywhere in its text.
async fn page_names_victim(fx: &Fixture, who: Option<&Browser>, path: &str) -> bool {
    let body = match who {
        Some(browser) => page(fx, browser, path).await.1,
        None => text_of(send(&fx.app, get_with(path, None, Some(HTML))).await).await,
    };
    body.to_lowercase().contains(NEEDLE)
}

/// The number of audit events of one action.
async fn audit_count(fx: &Fixture, action: &str) -> i64 {
    count(
        fx,
        &format!("SELECT COUNT(*) FROM audit_events WHERE action = '{action}'"),
    )
    .await
}

#[tokio::test]
async fn no_table_keeps_the_old_handle_name_or_email_after_an_erasure() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    let control = leaking_tables(&fx, 0).await;
    assert!(
        control.contains(&"accounts".to_owned()),
        "the scan misses the accounts"
    );
    let before = last_audit_id(&fx).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    let leaks = leaking_tables(&fx, before).await;
    assert!(leaks.is_empty(), "the old name is still in: {leaks:?}");
}

#[tokio::test]
async fn a_token_of_another_person_limited_to_the_old_handle_stays_limited_without_naming_it() {
    let (fx, victim, ada) = victim_world().await;
    delete_model(&fx, &victim).await;
    token_with(&fx, ada, &["models:read"], &[VICTIM]).await;
    let before = last_audit_id(&fx).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    let leaks = leaking_tables(&fx, before).await;
    assert!(leaks.is_empty(), "the old name is still in: {leaks:?}");
    let limits = fx.state.meta.list_tokens(&ada.to_string()).await.unwrap();
    assert!(limits
        .iter()
        .any(|token| token.namespaces == ["deleted-user-1"]));
}

#[tokio::test]
async fn the_freed_handle_shows_none_of_the_erased_persons_models_roles_or_invitations() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    let admin = browser(&fx, "ada").await;
    let fields = [
        ("handle", VICTIM),
        ("display_name", "A newcomer"),
        ("email", "newcomer@example.org"),
        ("password", PASSWORD),
    ];
    let (status, _, body) = post_form(&fx, &admin, "/admin/users", &fields).await;
    assert!(
        status.is_redirection(),
        "claiming the handle: {status} {body}"
    );
    let newcomer = browser(&fx, VICTIM).await;
    assert_eq!(
        page(&fx, &newcomer, "/models/erinvale/tiny").await.0,
        StatusCode::NOT_FOUND
    );
    let (_, export) = page(&fx, &newcomer, "/settings/privacy/export").await;
    let doc: Value = serde_json::from_str(&export).unwrap();
    for list in ["organizations", "teams", "invitations", "roles", "models"] {
        assert_eq!(doc[list], json!([]), "{list} of the newcomer");
    }
    assert_eq!(doc["revisions"], json!([]));
    assert_eq!(doc["tokens"], json!([]));
}

#[tokio::test]
async fn the_erased_persons_token_session_and_password_stop_working() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    assert_eq!(
        status_with_token(&fx, "/api/v1/models/zed/other", &victim.token).await,
        StatusCode::UNAUTHORIZED
    );
    assert_ne!(
        page(&fx, &victim.browser, "/settings/privacy").await.0,
        StatusCode::OK
    );
    let pseudonym = pseudonym_of(&fx, victim.id).await;
    let attempts = [
        (VICTIM, PASSWORD),
        (pseudonym.as_str(), ""),
        (pseudonym.as_str(), PASSWORD),
    ];
    for (handle, password) in attempts {
        let answer = sign_in(&fx, handle, password, None).await;
        assert!(session_value_of(&answer).is_none(), "{handle} signed in");
    }
}

#[tokio::test]
async fn two_erasures_at_once_erase_once_and_never_fail() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    let before = last_audit_id(&fx).await;
    let (first, second) = tokio::join!(
        send(&fx.app, erase_request(&victim.browser)),
        send(&fx.app, erase_request(&victim.browser))
    );
    let statuses = [first.status(), second.status()];
    assert!(
        !statuses.contains(&StatusCode::INTERNAL_SERVER_ERROR),
        "{statuses:?}"
    );
    assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 1);
    assert_eq!(audit_count(&fx, "account.erase").await, 1);
    let leaks = leaking_tables(&fx, before).await;
    assert!(leaks.is_empty(), "the old name is still in: {leaks:?}");
}

#[tokio::test]
async fn the_person_and_an_administrator_erasing_at_once_erase_once() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    let admin = browser(&fx, "ada").await;
    let own = send(&fx.app, erase_request(&victim.browser));
    let by_admin = post_form(&fx, &admin, ADMIN_ERASE, &[("confirm_handle", VICTIM)]);
    let (own, (by_admin, _, _)) = tokio::join!(own, by_admin);
    let statuses = [own.status(), by_admin];
    assert!(
        !statuses.contains(&StatusCode::INTERNAL_SERVER_ERROR),
        "{statuses:?}"
    );
    assert_eq!(audit_count(&fx, "account.erase").await, 1, "{statuses:?}");
}

#[tokio::test]
async fn a_commit_racing_the_erasure_is_refused_after_it() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    let commit = push_to(&fx, &victim.token, victim.id, ("zed", "other"), b"racing");
    let (_, erased) = tokio::join!(commit, send(&fx.app, erase_request(&victim.browser)));
    assert_ne!(erased.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let later = push_to(&fx, &victim.token, victim.id, ("zed", "other"), b"later").await;
    assert!(
        !later.is_success(),
        "a commit after the erasure answered {later}"
    );
}

#[tokio::test]
async fn a_hostile_handle_in_the_url_is_a_404_and_no_page_echoes_it() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    let admin = browser(&fx, "ada").await;
    let long = "a".repeat(400);
    let paths = [
        "/admin/users/%3Cscript%3Ealert(1)%3C%2Fscript%3E/data".to_owned(),
        "/admin/users/..%2F..%2Fadmin/data".to_owned(),
        "/admin/users/%00/data/export".to_owned(),
        "/admin/users/ERINVALE/data".to_owned(),
        "/admin/users/deleted-user-1/data".to_owned(),
        format!("/admin/users/{long}/data"),
    ];
    for path in &paths {
        let (status, body) = page(&fx, &admin, path).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
        assert!(!body.contains("<script>alert"), "{path} echoes the handle");
    }
    let (status, _, _) = post_form(&fx, &admin, "/admin/users/%3Cb%3E/data/erase", &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn an_upload_open_before_the_erasure_expires_with_it() {
    let (fx, victim, _) = victim_world().await;
    let data = b"late";
    let decl = FileDecl {
        path: "late".to_owned(),
        size: data.len() as u64,
        blake3: Digest::blake3_of(data),
        sha256: Digest::sha256_of(data),
    };
    let body = serde_json::to_value(PreuploadRequest { files: vec![decl] }).unwrap();
    let path = "/api/v1/models/zed/other/preupload";
    let (status, _) = call(&fx, api("POST", path, Some(&victim.token), Some(&body))).await;
    assert_eq!(status, StatusCode::OK);
    let sql = format!(
        "SELECT COUNT(*) FROM upload_sessions WHERE account_id = '{}' AND state = 'open' \
         AND expires_at > strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
        victim.id
    );
    assert!(count(&fx, &sql).await > 0, "no upload was opened");
    delete_model(&fx, &victim).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    assert_eq!(
        count(&fx, &sql).await,
        0,
        "an upload of the erased person can still go on"
    );
}

#[tokio::test]
async fn an_invitation_to_the_erased_person_is_gone_and_cannot_be_accepted() {
    let (fx, victim, ada) = victim_world().await;
    delete_model(&fx, &victim).await;
    fx.state
        .meta
        .create_org("twin", OrgProfile::named("Twin"), ada)
        .await
        .unwrap();
    let org = fx.state.meta.get_org("twin").await.unwrap().unwrap();
    let now = timestamp::now_rfc3339();
    fx.state
        .meta
        .invite(org.id, victim.id, OrgRole::Member, ada, &now)
        .await
        .unwrap();
    let sql = format!(
        "SELECT COUNT(*) FROM org_invitations WHERE account_id = '{}'",
        victim.id
    );
    assert_eq!(count(&fx, &sql).await, 1);
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    assert_eq!(
        count(&fx, &sql).await,
        0,
        "the invitation survived the erasure"
    );
    let (status, _) = call(
        &fx,
        api(
            "POST",
            "/api/v1/invitations/twin/accept",
            Some(&victim.token),
            None,
        ),
    )
    .await;
    assert!(!status.is_success(), "accepted with {status}");
}

#[tokio::test]
async fn an_organization_with_two_owners_keeps_its_owner_and_drops_the_name() {
    let (fx, victim, ada) = victim_world().await;
    delete_model(&fx, &victim).await;
    fx.state
        .meta
        .create_org("twin", OrgProfile::named("Twin"), ada)
        .await
        .unwrap();
    join(&fx, "twin", victim.id, OrgRole::Owner, ada).await;
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    let admin = browser(&fx, "ada").await;
    let (status, body) = page(&fx, &admin, "/orgs/twin/members").await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.to_lowercase().contains(NEEDLE));
    let owners = count(
        &fx,
        "SELECT COUNT(*) FROM memberships m JOIN orgs o ON o.id = m.org_id \
         WHERE o.namespace = 'twin' AND m.role = 'owner'",
    )
    .await;
    assert_eq!(owners, 1);
}

#[tokio::test]
async fn search_commits_members_teams_and_admin_users_hold_no_old_name() {
    let (fx, victim, _) = victim_world().await;
    delete_model(&fx, &victim).await;
    let acme = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let team = fx.state.meta.create_team(acme.id, "core").await.unwrap();
    fx.state
        .meta
        .add_team_member(team.id, victim.id)
        .await
        .unwrap();
    assert_eq!(erase_victim(&fx, &victim).await, StatusCode::OK);
    let admin = browser(&fx, "ada").await;
    assert!(!page_names_victim(&fx, None, "/models/zed/other/commits").await);
    assert!(!page_names_victim(&fx, None, "/orgs/acme/members").await);
    assert!(!page_names_victim(&fx, Some(&admin), "/orgs/acme/teams/core").await);
    assert!(!page_names_victim(&fx, Some(&admin), "/admin/users").await);
    let search = page(&fx, &admin, "/models?q=erinvale").await.1;
    assert!(!search.contains("/models/erinvale/tiny"));
    assert!(!search.contains(VICTIM_NAME));
}

#[tokio::test]
async fn a_hostile_display_name_stays_inside_the_export_and_the_page() {
    let (fx, victim, _) = victim_world().await;
    let hostile = "Eve \"</script><img src=x onerror=alert(1)>\" \\ \u{2713}";
    let fields = [("display_name", hostile), ("email", VICTIM_MAIL)];
    let (status, _, body) = post_form(&fx, &victim.browser, "/settings/profile", &fields).await;
    assert!(
        status.is_success() || status.is_redirection(),
        "profile: {status} {body}"
    );
    let (status, export) = page(&fx, &victim.browser, "/settings/privacy/export").await;
    assert_eq!(status, StatusCode::OK);
    let doc: Value = serde_json::from_str(&export).expect("the export is JSON");
    assert_eq!(doc["account"]["display_name"], hostile);
    let (_, own) = page(&fx, &victim.browser, "/settings/privacy").await;
    assert!(!own.contains("<img src=x onerror"));
}

#[tokio::test]
async fn the_pseudonym_range_cannot_be_claimed_as_an_account_or_an_organization() {
    let (fx, _victim, ada) = victim_world().await;
    let admin = browser(&fx, "ada").await;
    let fields = [
        ("handle", "deleted-user-99"),
        ("display_name", "Claimed"),
        ("email", "claimed@example.org"),
        ("password", PASSWORD),
    ];
    post_form(&fx, &admin, "/admin/users", &fields).await;
    assert!(fx
        .state
        .meta
        .get_account_by_handle("deleted-user-99")
        .await
        .unwrap()
        .is_none());
    let token = make_token(&fx, &ada.to_string(), &FULL, FAR_FUTURE).await;
    let body = json!({"handle": "deleted-user-99", "display_name": "Claimed"});
    let (status, value) = call(&fx, api("POST", "/api/v1/orgs", Some(&token), Some(&body))).await;
    assert!(!status.is_success(), "organization created: {value}");
}
