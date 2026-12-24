// SPDX-License-Identifier: Apache-2.0
//! What is left of somebody's access after they are removed, through the real router: by an
//! administrator, by the sign-in service, and when the service cannot be asked.

use axum::http::StatusCode;
use kipu_meta::{Account, AccountState, HeldGrant, Suspension};
use serde_json::{json, Value};

use crate::auth_tests::{add_grace, make_token};
use crate::browser_tests::{browser, page, Browser};
use crate::oidc_attack_tests::{
    acme, link_as, opened_by, password_login, service, sign_in_as, staff_group, team_has,
};
use crate::oidc_checks;
use crate::oidc_mock::{Answer, Mock, Route};
use crate::oidc_pages_tests::{cookie_value, location_of, post};
use crate::oidc_settings::NewPeople;
use crate::tests::{complete_setup, fixture, text_of, Fixture, PASSWORD};
use crate::transfer_tests::{api, call, FAR_FUTURE};

const SUBJECT: &str = "dana-1";
const ORGS: &str = "/api/v1/orgs";

fn dana() -> Value {
    json!({"sub": SUBJECT, "preferred_username": "dana", "groups": ["Staff"]})
}

/// Somebody with an account, a browser session and an API token.
struct Member {
    account: Account,
    browser: Browser,
    token: String,
}

impl Member {
    async fn new(fx: &Fixture, account: Account, browser: Browser) -> Self {
        let scopes = ["orgs:read", "models:read"];
        let token = make_token(fx, &account.id.to_string(), &scopes, FAR_FUTURE).await;
        Self {
            account,
            browser,
            token,
        }
    }

    /// Whether the API token and the session still open anything.
    async fn access(&self, fx: &Fixture) -> (bool, bool) {
        let (status, _) = call(fx, api("GET", ORGS, Some(&self.token), None)).await;
        assert!(
            [StatusCode::OK, StatusCode::UNAUTHORIZED].contains(&status),
            "{status}"
        );
        let (shown, _) = page(fx, &self.browser, "/settings/profile").await;
        (status == StatusCode::OK, shown == StatusCode::OK)
    }

    async fn state(&self, fx: &Fixture) -> AccountState {
        let account = fx.state.meta.get_account(self.account.id).await.unwrap();
        account.unwrap().state
    }

    /// How many tokens are stored, dead or alive.
    async fn stored_tokens(&self, fx: &Fixture) -> usize {
        let owner = self.account.id.to_string();
        fx.state.meta.list_tokens(&owner).await.unwrap().len()
    }
}

/// `dana`, who came through the service.
async fn person(fx: &Fixture, mock: &Mock) -> Member {
    let answer = sign_in_as(fx, mock, dana()).await;
    let account = opened_by(fx, mock.issuer(), SUBJECT).await.unwrap();
    let session = cookie_value(&answer, "kipu_session").unwrap();
    let browser = Browser {
        cookie: format!("kipu_session={session}"),
        csrf: String::new(),
    };
    let member = Member::new(fx, account, browser).await;
    assert_eq!(member.access(fx).await, (true, true));
    member
}

async fn check_everybody(fx: &Fixture) {
    let external = fx.state.external.clone().unwrap();
    oidc_checks::check_all(&fx.state, &external).await;
}

async fn held(fx: &Fixture, mock: &Mock) -> HeldGrant {
    let mut all = fx.state.meta.held_grants(mock.issuer()).await.unwrap();
    assert_eq!(all.len(), 1);
    all.remove(0)
}

/// Pretend that the last confirmation of the only person was long ago.
async fn age(fx: &Fixture, mock: &Mock) {
    let held = held(fx, mock).await;
    let long_ago = "2020-01-01T00:00:00Z";
    let meta = &fx.state.meta;
    assert!(meta
        .renew_grant(mock.issuer(), &held, &held.grant, long_ago)
        .await
        .unwrap());
}

async fn creating(mock: &Mock) -> Fixture {
    service(mock, |oidc| oidc.accounts = NewPeople::Create).await
}

#[tokio::test]
async fn removing_a_person_at_the_service_deletes_their_sessions_and_tokens() {
    let mock = Mock::start().await;
    let fx = creating(&mock).await;
    let member = person(&fx, &mock).await;
    check_everybody(&fx).await;
    check_everybody(&fx).await;
    assert_eq!(member.access(&fx).await, (true, true), "still a member");

    mock.remove_person(SUBJECT);
    check_everybody(&fx).await;
    assert_eq!(member.access(&fx).await, (false, false));
    assert_eq!(member.stored_tokens(&fx).await, 0, "the token is deleted");
    assert_eq!(member.state(&fx).await, AccountState::Suspended);
    let audit = fx.state.meta.list_audit(50).await.unwrap();
    assert!(audit
        .iter()
        .any(|event| event.action == "account.cut_off" && event.actor == "system"));
}

#[tokio::test]
async fn a_person_whom_the_service_takes_back_gets_in_but_the_old_token_stays_dead() {
    let mock = Mock::start().await;
    let fx = creating(&mock).await;
    let member = person(&fx, &mock).await;
    mock.remove_person(SUBJECT);
    check_everybody(&fx).await;

    let back = sign_in_as(&fx, &mock, dana()).await;
    assert_eq!(location_of(&back), "/");
    assert_eq!(member.state(&fx).await, AccountState::Active);
    assert_eq!(member.access(&fx).await, (false, false));
    check_everybody(&fx).await;
    assert_eq!(member.state(&fx).await, AccountState::Active);
}

#[tokio::test]
async fn a_linked_account_with_a_password_is_cut_off_too() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    add_grace(&fx).await;
    let grace = browser(&fx, "grace").await;
    let linked = link_as(&fx, &mock, &grace, json!({"sub": "grace-1"})).await;
    assert_eq!(location_of(&linked), "/settings/identity?notice=linked");
    let account = opened_by(&fx, mock.issuer(), "grace-1").await.unwrap();
    let member = Member::new(&fx, account, grace).await;
    assert_eq!(member.access(&fx).await, (true, true));

    mock.remove_person("grace-1");
    check_everybody(&fx).await;
    assert_eq!(member.access(&fx).await, (false, false));
    let again = password_login(&fx, "grace", PASSWORD).await;
    assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_service_that_is_away_or_misconfigured_cuts_nobody_off() {
    let mock = Mock::start().await;
    let fx = creating(&mock).await;
    let member = person(&fx, &mock).await;
    for (status, code) in [
        (StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        (StatusCode::UNAUTHORIZED, "invalid_client"),
        (StatusCode::BAD_REQUEST, "invalid_request"),
    ] {
        let body = json!({ "error": code }).to_string();
        mock.replace(Route::Token, Answer::Body(status, body));
        check_everybody(&fx).await;
        assert_eq!(member.access(&fx).await, (true, true), "{code}");
    }
    mock.restore(Route::Token);
    mock.stop().await;
    check_everybody(&fx).await;
    assert_eq!(
        member.access(&fx).await,
        (true, true),
        "the service is away"
    );
}

#[tokio::test]
async fn access_that_nobody_confirms_for_a_day_stops_until_the_next_sign_in() {
    let mock = Mock::start().await;
    let fx = creating(&mock).await;
    let member = person(&fx, &mock).await;
    age(&fx, &mock).await;
    assert_eq!(member.access(&fx).await, (false, false));
    assert_eq!(member.state(&fx).await, AccountState::Active);

    let back = sign_in_as(&fx, &mock, dana()).await;
    assert_eq!(location_of(&back), "/");
    assert_eq!(member.access(&fx).await, (true, true), "confirmed again");
}

#[tokio::test]
async fn a_lapsed_person_is_sent_to_the_service_only_after_the_right_password() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    add_grace(&fx).await;
    let grace = browser(&fx, "grace").await;
    link_as(&fx, &mock, &grace, json!({"sub": "grace-1"})).await;
    age(&fx, &mock).await;
    let hint = "external sign-in service below";
    for (password, shown) in [(PASSWORD, true), ("not the password 1", false)] {
        let answer = password_login(&fx, "grace", password).await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED);
        assert!(cookie_value(&answer, "kipu_session").is_none());
        assert_eq!(text_of(answer).await.contains(hint), shown);
    }
}

#[tokio::test]
async fn a_group_taken_away_at_the_service_ends_the_membership_at_the_next_check() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| staff_group(oidc, "groups")).await;
    let (staff, _) = acme(&fx).await;
    let member = person(&fx, &mock).await;
    assert!(team_has(&fx, &staff, "dana").await);
    mock.change_claim(SUBJECT, "groups", &json!([]));
    check_everybody(&fx).await;
    assert!(!team_has(&fx, &staff, "dana").await);
    assert_eq!(member.access(&fx).await, (true, true));
}

#[tokio::test]
async fn an_administrators_suspension_deletes_access_and_a_sign_in_does_not_lift_it() {
    let mock = Mock::start().await;
    let fx = creating(&mock).await;
    let member = person(&fx, &mock).await;
    let ada = browser(&fx, "ada").await;
    let path = "/admin/users/dana/access";
    let done = post(&fx, &ada, path, &[("access", "0")]).await;
    assert_eq!(location_of(&done), "/admin/users?access=dana");
    assert_eq!(member.access(&fx).await, (false, false));
    assert_eq!(member.stored_tokens(&fx).await, 0);

    let refused = sign_in_as(&fx, &mock, dana()).await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(member.state(&fx).await, AccountState::Suspended);

    let lifted = post(&fx, &ada, path, &[("access", "1")]).await;
    assert_eq!(lifted.status(), StatusCode::SEE_OTHER);
    let back = sign_in_as(&fx, &mock, dana()).await;
    assert_eq!(location_of(&back), "/");
}

#[tokio::test]
async fn nobody_suspends_themselves_and_only_administrators_suspend() {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    add_grace(&fx).await;
    let (ada, grace) = (browser(&fx, "ada").await, browser(&fx, "grace").await);
    for (who, target, value, expected) in [
        (&ada, "ada", "0", StatusCode::FORBIDDEN),
        (&grace, "ada", "0", StatusCode::FORBIDDEN),
        (&ada, "nobody", "0", StatusCode::NOT_FOUND),
        (&ada, "grace", "maybe", StatusCode::UNPROCESSABLE_ENTITY),
    ] {
        let path = format!("/admin/users/{target}/access");
        let answer = post(&fx, who, &path, &[("access", value)]).await;
        assert_eq!(answer.status(), expected, "{target} {value}");
    }
    let (status, _) = page(&fx, &grace, "/settings/profile").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_last_administrator_loses_access_but_stays_active_when_the_service_refuses_them() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    link_as(&fx, &mock, &ada, json!({"sub": "ada-1"})).await;
    let account = opened_by(&fx, mock.issuer(), "ada-1").await.unwrap();
    let id = account.id;
    let member = Member::new(&fx, account, ada).await;
    let asked = fx
        .state
        .meta
        .suspend_account(id, "2026-12-24T10:00:00Z")
        .await;
    assert_eq!(asked.unwrap(), Suspension::LastAdmin);
    assert_eq!(member.access(&fx).await, (true, true));

    mock.remove_person("ada-1");
    check_everybody(&fx).await;
    assert_eq!(member.access(&fx).await, (false, false));
    let again = password_login(&fx, "ada", PASSWORD).await;
    assert_eq!(location_of(&again), "/", "the way back in for an operator");
}

#[tokio::test]
async fn the_stored_refresh_token_is_sealed_and_changes_with_every_check() {
    let mock = Mock::start().await;
    let fx = creating(&mock).await;
    person(&fx, &mock).await;
    let first = held(&fx, &mock).await;
    assert!(!format!("{first:?}").contains(&first.grant));
    check_everybody(&fx).await;
    let second = held(&fx, &mock).await;
    assert_ne!(first.grant, second.grant);
    let external = fx.state.external.clone().unwrap();
    let plain = external.grants.open(SUBJECT, &second.grant).unwrap();
    assert!(!second.grant.contains(&plain));
}
