// SPDX-License-Identifier: Apache-2.0
//! Tests of the retention and notices settings: each good and bad value, the session cookie and
//! the stored expiry following `session_days`, what a retention round deletes, and the footer
//! links on the real router.

use kipu_core::timestamp;
use kipu_meta::{AuditEvent, NewSession};
use kipu_web::notices::SiteNotices;

use crate::access_tests::{account, audit_of, create_in, FULL};
use crate::auth_tests::{account_id, make_token, session_value_of, set_cookie_lines, sign_in};
use crate::config::{Config, ConfigError};
use crate::maintenance::end_retention;
use crate::session::{hash_cookie_value, plus_seconds};
use crate::tests::{
    complete_setup, fixture, fixture_with_config, get, send, text_of, Fixture, HTML, PASSWORD,
};
use crate::transfer_tests::FAR_FUTURE;
use crate::validate::{is_pseudonym_handle, validate_handle};

/// Seconds in one day, as the retention settings count them.
const DAY: i64 = 86_400;

/// Parse configuration text, for the checks that need no server.
fn parse(text: &str) -> Result<Config, ConfigError> {
    Config::from_toml_str(text)
}

/// The error for `text`, which must be refused.
fn refused(text: &str) -> ConfigError {
    match parse(text) {
        Ok(_) => panic!("{text:?} should be refused"),
        Err(err) => err,
    }
}

/// Configuration text with one `[retention]` line.
fn retention(line: &str) -> String {
    format!("[retention]\n{line}\n")
}

/// Configuration text with one `[notices]` line.
fn notice(line: &str) -> String {
    format!("[notices]\n{line}\n")
}

#[test]
fn defaults_keep_sessions_a_week_and_audit_events_for_good() {
    let config = parse("").unwrap();
    assert_eq!(config.retention.session_days, 7);
    assert_eq!(config.retention.audit_days, 0);
    assert_eq!(config.notices, SiteNotices::default());
}

#[test]
fn session_days_accepts_one_to_365_and_names_itself_otherwise() {
    for days in [1, 7, 365] {
        let config = parse(&retention(&format!("session_days = {days}"))).unwrap();
        assert_eq!(config.retention.session_days, days);
    }
    for days in [0, -1, 366, 10_000] {
        let err = refused(&retention(&format!("session_days = {days}")));
        assert!(
            err.to_string()
                .starts_with("retention.session_days must be"),
            "{err}"
        );
    }
}

#[test]
fn session_days_must_be_a_number() {
    assert!(matches!(
        parse(&retention("session_days = \"7\"")),
        Err(ConfigError::Parse(_))
    ));
}

#[test]
fn audit_days_accepts_zero_for_good_and_one_to_36500() {
    for days in [0, 1, 36_500] {
        let config = parse(&retention(&format!("audit_days = {days}"))).unwrap();
        assert_eq!(config.retention.audit_days, days);
    }
    for days in [-1, 36_501] {
        let err = refused(&retention(&format!("audit_days = {days}")));
        assert!(
            err.to_string().starts_with("retention.audit_days must be"),
            "{err}"
        );
    }
}

#[test]
fn unknown_keys_in_the_new_tables_are_refused() {
    assert!(matches!(
        parse(&retention("session_hours = 3")),
        Err(ConfigError::Parse(_))
    ));
    assert!(matches!(
        parse(&notice("imprint_url = \"https://example.org\"")),
        Err(ConfigError::Parse(_))
    ));
}

#[test]
fn links_accept_http_and_https_with_a_host() {
    for url in ["https://example.org/privacy", "http://127.0.0.1:8080/terms"] {
        let config = parse(&notice(&format!("privacy_url = {url:?}"))).unwrap();
        assert_eq!(config.notices.privacy_url.as_deref(), Some(url));
    }
    let config = parse(&notice("terms_url = \"https://example.org/terms\"")).unwrap();
    assert_eq!(
        config.notices.terms_url.as_deref(),
        Some("https://example.org/terms")
    );
}

#[test]
fn links_refuse_other_schemes_empty_hosts_spaces_and_controls() {
    for url in [
        "",
        "javascript:alert(1)",
        "ftp://example.org",
        "example.org/privacy",
        "https://",
        "https:///privacy",
        "https://exa mple.org",
        "https://example.org/\nprivacy",
    ] {
        let err = refused(&notice(&format!("terms_url = {url:?}")));
        assert!(
            err.to_string().starts_with("notices.terms_url must be"),
            "{url:?}: {err}"
        );
    }
}

#[test]
fn abuse_contact_accepts_an_email_address_or_a_web_address() {
    for contact in [
        "abuse@example.org",
        "https://example.org/report",
        "http://127.0.0.1:8080/abuse",
    ] {
        let config = parse(&notice(&format!("abuse_contact = {contact:?}"))).unwrap();
        assert_eq!(config.notices.abuse_contact.as_deref(), Some(contact));
    }
}

#[test]
fn abuse_contact_refuses_script_schemes_and_malformed_addresses() {
    for contact in [
        "javascript:x@y.z",
        "mailto:abuse@example.org",
        "abuse",
        "@example.org",
        "abuse@",
        "a@b@example.org",
        "a@b c.org",
        "abuse@example.org\n",
        "",
    ] {
        let err = refused(&notice(&format!("abuse_contact = {contact:?}")));
        assert!(
            err.to_string().starts_with("notices.abuse_contact must be"),
            "{contact:?}: {err}"
        );
    }
}

#[test]
fn a_control_character_in_a_link_is_refused() {
    let err = refused(&notice("terms_url = \"https://example.org/\\u0007\""));
    assert!(
        err.to_string().starts_with("notices.terms_url must be"),
        "{err}"
    );
}

#[test]
fn a_bad_link_error_never_shows_the_value() {
    let err = refused(&notice("privacy_url = \"javascript:secret-value@x.org\""));
    assert!(!err.to_string().contains("secret-value"), "{err}");
}

#[test]
fn pseudonym_handles_cannot_be_claimed() {
    for handle in ["deleted-user-42", "Deleted-User-7", " DELETED-USER-1 "] {
        let err = validate_handle(handle).unwrap_err();
        assert_eq!(err.field, "handle");
        assert!(err.message.contains("deleted-user-"), "{}", err.message);
    }
    assert!(is_pseudonym_handle("deleted-user-9"));
    assert!(!is_pseudonym_handle("deleted-users"));
}

#[test]
fn ordinary_handles_that_only_resemble_the_pseudonym_are_allowed() {
    assert_eq!(validate_handle("deleted-users").unwrap(), "deleted-users");
    assert_eq!(validate_handle("deleted").unwrap(), "deleted");
    assert_eq!(validate_handle(" Ada ").unwrap(), "ada");
}

/// The earliest and the latest expiry a session signed in between `before` and `after` may get
/// when its lifetime is `days` days.
fn expiry_bounds(before: &str, after: &str, days: i64) -> (String, String) {
    let seconds = days * DAY;
    (
        plus_seconds(before, seconds).unwrap(),
        plus_seconds(after, seconds).unwrap(),
    )
}

#[tokio::test]
async fn cookie_max_age_and_stored_expiry_follow_session_days() {
    for days in [1, 30, 365] {
        let fx = fixture_with_config(|config| config.retention.session_days = days).await;
        complete_setup(&fx, "ada", PASSWORD).await;
        let before = timestamp::now_rfc3339();
        let response = sign_in(&fx, "ada", PASSWORD, None).await;
        let after = timestamp::now_rfc3339();
        assert_session_lifetime(&fx, &response, days, &before, &after).await;
    }
}

/// Check the Max-Age of the session cookie and the expiry stored for its hash.
async fn assert_session_lifetime(
    fx: &Fixture,
    response: &axum::response::Response,
    days: i64,
    before: &str,
    after: &str,
) {
    let max_age = format!("Max-Age={}", days * DAY);
    let line = set_cookie_lines(response)
        .into_iter()
        .find(|line| line.starts_with("kipu_session="))
        .expect("a session cookie");
    assert!(line.contains(&max_age), "{line}");
    let value = session_value_of(response).unwrap();
    let stored = fx
        .state
        .meta
        .get_live_session(&hash_cookie_value(&value), before)
        .await
        .unwrap()
        .expect("the session is stored");
    let (low, high) = expiry_bounds(before, after, days);
    assert!(
        stored.expires_at >= low && stored.expires_at <= high,
        "{} is not between {low} and {high}",
        stored.expires_at
    );
}

/// Store a session with the hash `hash` for the account `id`, expiring at `expires_at`.
async fn make_session(fx: &Fixture, hash: &str, id: kipu_core::EntityId, expires_at: &str) {
    fx.state
        .meta
        .create_session(NewSession {
            id_hash: hash.to_owned(),
            account_id: id,
            ip: None,
            user_agent: None,
            expires_at: expires_at.to_owned(),
        })
        .await
        .unwrap();
}

/// How many audit events with `action` there are.
async fn count_of(fx: &Fixture, action: &str) -> usize {
    audit_of(fx, action).await.len()
}

/// An audit event at `at` with the given action.
fn event(at: &str, action: &str) -> AuditEvent {
    AuditEvent {
        at: at.to_owned(),
        actor: "test".to_owned(),
        action: action.to_owned(),
        target: "test".to_owned(),
        detail: "{}".to_owned(),
        ip: None,
    }
}

#[tokio::test]
async fn retention_deletes_only_expired_sessions() {
    let fx = fixture().await;
    let (id, _) = account(&fx, "mira").await;
    make_session(&fx, "old", id, "2001-01-01T00:00:00Z").await;
    make_session(&fx, "live", id, "2999-01-01T00:00:00Z").await;
    let retired = end_retention(&fx.state).await.unwrap();
    assert_eq!(retired.sessions, 1);
    let now = timestamp::now_rfc3339();
    assert!(fx
        .state
        .meta
        .get_live_session("live", &now)
        .await
        .unwrap()
        .is_some());
    assert!(fx
        .state
        .meta
        .get_live_session("old", &now)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn audit_days_zero_keeps_every_audit_event_and_writes_nothing() {
    let fx = fixture().await;
    fx.state
        .meta
        .append_audit(event("2000-01-01T00:00:00Z", "old.event"))
        .await
        .unwrap();
    let retired = end_retention(&fx.state).await.unwrap();
    assert_eq!(retired.audit_events, 0);
    assert_eq!(count_of(&fx, "old.event").await, 1);
    assert_eq!(count_of(&fx, "audit.expire").await, 0);
}

#[tokio::test]
async fn audit_days_deletes_only_what_is_due_and_records_the_count() {
    let fx = fixture_with_config(|config| config.retention.audit_days = 30).await;
    let now = timestamp::now_rfc3339();
    let recent = plus_seconds(&now, -DAY).unwrap();
    fx.state
        .meta
        .append_audit(event("2000-01-01T00:00:00Z", "old.event"))
        .await
        .unwrap();
    fx.state
        .meta
        .append_audit(event(&recent, "recent.event"))
        .await
        .unwrap();
    let retired = end_retention(&fx.state).await.unwrap();
    assert_eq!(retired.audit_events, 1);
    assert_eq!(count_of(&fx, "old.event").await, 0);
    assert_eq!(count_of(&fx, "recent.event").await, 1);
    let expired = audit_of(&fx, "audit.expire").await;
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].1["events"], 1);
}

#[tokio::test]
async fn audit_expire_is_written_only_when_something_was_deleted() {
    let fx = fixture_with_config(|config| config.retention.audit_days = 30).await;
    let state = &fx.state;
    end_retention(state).await.unwrap();
    assert_eq!(count_of(&fx, "audit.expire").await, 0);
    fx.state
        .meta
        .append_audit(event("2000-01-01T00:00:00Z", "old.event"))
        .await
        .unwrap();
    end_retention(state).await.unwrap();
    end_retention(state).await.unwrap();
    assert_eq!(count_of(&fx, "audit.expire").await, 1);
}

/// Assert that `body` carries the footer links that the test configuration sets.
fn assert_footer(body: &str) {
    assert!(body.contains("aria-label=\"Notices\""), "no notices nav");
    assert!(
        body.contains("href=\"https://example.org/privacy\""),
        "no privacy link"
    );
    assert!(
        body.contains("href=\"https://example.org/terms\""),
        "no terms link"
    );
    assert!(
        body.contains("href=\"mailto:abuse@example.org\""),
        "no report link"
    );
    assert!(body.contains("rel=\"noopener noreferrer nofollow\""));
}

/// A server whose operator has set all three notice links.
async fn server_with_notices() -> Fixture {
    fixture_with_config(|config| {
        config.notices = SiteNotices {
            privacy_url: Some("https://example.org/privacy".to_owned()),
            terms_url: Some("https://example.org/terms".to_owned()),
            abuse_contact: Some("abuse@example.org".to_owned()),
            sign_in_service: None,
        };
    })
    .await
}

/// The body of a `GET` to `path` that asks for HTML, with its status.
async fn html_of(fx: &Fixture, path: &str) -> (axum::http::StatusCode, String) {
    let response = send(&fx.app, get(path, Some(HTML))).await;
    let status = response.status();
    (status, text_of(response).await)
}

#[tokio::test]
async fn footer_links_are_on_a_page() {
    let fx = server_with_notices().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (status, body) = html_of(&fx, "/models").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_footer(&body);
}

#[tokio::test]
async fn footer_links_are_on_an_error_page() {
    let fx = server_with_notices().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (status, body) = html_of(&fx, "/no-such-page").await;
    assert_eq!(status, axum::http::StatusCode::NOT_FOUND);
    assert_footer(&body);
}

#[tokio::test]
async fn footer_links_are_under_the_sign_in_card() {
    let fx = server_with_notices().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (status, body) = html_of(&fx, "/login").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_footer(&body);
}

#[tokio::test]
async fn footer_links_are_on_a_model_page() {
    let fx = server_with_notices().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let ada_id = account_id(&fx, "ada").await;
    let token = make_token(&fx, &ada_id.to_string(), &FULL, FAR_FUTURE).await;
    assert_eq!(
        create_in(&fx, &token, "ada", "demo", "public").await,
        axum::http::StatusCode::CREATED
    );
    let (status, body) = html_of(&fx, "/models/ada/demo").await;
    assert_eq!(status, axum::http::StatusCode::OK);
    assert_footer(&body);
}

#[tokio::test]
async fn no_notice_nav_is_shown_when_nothing_is_configured() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (_, body) = html_of(&fx, "/login").await;
    assert!(!body.contains("aria-label=\"Notices\""));
}
