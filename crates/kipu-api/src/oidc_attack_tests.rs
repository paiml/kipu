// SPDX-License-Identifier: Apache-2.0
//! Attacks on the external sign-in through the real router and the test provider: getting into
//! another person's account, forged and replayed flows, claims that try to grant administration
//! or teams, open redirects, hostile text, erased people, parallel requests, and what reaches the
//! log.

use std::fmt::{Debug, Write as _};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::response::Response;
use kipu_core::{timestamp, OrgRole};
use kipu_meta::{Account, EraseOutcome, MappedTeam, NewAccount, OrgProfile, Team};
use serde_json::{json, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::auth_tests::{account_id, get_with};
use crate::browser_tests::{browser, Browser, FORM};
use crate::oidc_accounts::{self, Entry};
use crate::oidc_mock::{Answer, Mock, Route, CLIENT_SECRET};
use crate::oidc_pages_tests::{
    authorize_href, callback, cookie_value, location_of, param, post, query_for, start_flow,
};
use crate::oidc_person::Person;
use crate::oidc_settings::{NewPeople, OidcConfig};
use crate::password::hash_password;
use crate::tests::{
    complete_setup, cookie_of, encode, fixture_with_config, get, send, text_of, Fixture, HTML,
    PASSWORD,
};

const INCORRECT: &str = "Handle or password is incorrect.";
const INVALID: &str = "The sign-in could not be verified. Start again.";
const REFUSED: &str = "The sign-in service refused the sign-in.";
const UNTRUSTED: &str = "The sign-in service gave an answer that cannot be trusted.";
const NO_ACCOUNT: &str = "No account here is linked to this sign-in.";
const ISSUER_ELSEWHERE: &str = "https://other.example";

/// A fixture whose `[oidc]` table is the one of `mock`, changed by `adjust`, with `ada` as
/// administrator.
pub(crate) async fn service(mock: &Mock, adjust: impl FnOnce(&mut OidcConfig)) -> Fixture {
    let mut oidc = mock.config();
    adjust(&mut oidc);
    let fx = fixture_with_config(move |config| config.oidc = Some(oidc)).await;
    complete_setup(&fx, "ada", PASSWORD).await;
    fx
}

/// Map the group `Staff` of the service to the team `acme/staff`, read from the claim `claim`.
pub(crate) fn staff_group(oidc: &mut OidcConfig, claim: &str) {
    oidc.accounts = NewPeople::Create;
    oidc.groups_claim = Some(claim.to_owned());
    let team = MappedTeam {
        org: "acme".to_owned(),
        team: "staff".to_owned(),
    };
    oidc.groups.insert("Staff".to_owned(), team);
}

/// Sign in through the service from a browser with no session, as the person with `claims`.
pub(crate) async fn sign_in_as(fx: &Fixture, mock: &Mock, claims: Value) -> Response {
    let (flow, address) = start_flow(fx, "/").await;
    let query = query_for(mock, &address, claims);
    callback(fx, Some(&format!("kipu_oidc={flow}")), &query).await
}

/// Link the account of `browser` to the person with `claims`, as the person would, and return the
/// callback's answer.
pub(crate) async fn link_as(
    fx: &Fixture,
    mock: &Mock,
    browser: &Browser,
    claims: Value,
) -> Response {
    let asked = post(
        fx,
        browser,
        "/settings/identity/link",
        &[("current_password", PASSWORD)],
    )
    .await;
    let flow = cookie_value(&asked, "kipu_oidc").unwrap();
    let address = authorize_href(&text_of(asked).await);
    let query = query_for(mock, &address, claims);
    let cookies = format!("kipu_oidc={flow}; {}", browser.header());
    callback(fx, Some(&cookies), &query).await
}

/// The account that the identity of `subject` at `issuer` opens, if any.
pub(crate) async fn opened_by(fx: &Fixture, issuer: &str, subject: &str) -> Option<Account> {
    let identity = fx.state.meta.get_identity(issuer, subject).await.unwrap()?;
    fx.state
        .meta
        .get_account(identity.account_id)
        .await
        .unwrap()
}

/// Whether a team lists the account with `handle` as a member.
pub(crate) async fn team_has(fx: &Fixture, team: &Team, handle: &str) -> bool {
    fx.state
        .meta
        .list_team_members(team.id)
        .await
        .unwrap()
        .iter()
        .any(|(name, _)| name == handle)
}

/// An organization `acme` owned by `ada`, with the teams `staff` and `research`.
pub(crate) async fn acme(fx: &Fixture) -> (Team, Team) {
    let owner = account_id(fx, "ada").await;
    let org = fx
        .state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), owner)
        .await
        .unwrap();
    let staff = fx.state.meta.create_team(org.id, "staff").await.unwrap();
    let research = fx.state.meta.create_team(org.id, "research").await.unwrap();
    (staff, research)
}

/// A password account made directly in the store, for the browser tests.
async fn make_account(fx: &Fixture, handle: &str) -> Account {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: handle.to_owned(),
        email: format!("{handle}@example.org"),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    fx.state.meta.create_account(new).await.unwrap()
}

/// The answer of the login form for `handle` and `password`, from a browser with no session.
pub(crate) async fn password_login(fx: &Fixture, handle: &str, password: &str) -> Response {
    let page = send(&fx.app, get("/login", Some(HTML))).await;
    let csrf = cookie_of(&page).unwrap();
    let request = Request::builder()
        .method("POST")
        .uri("/login")
        .header(header::CONTENT_TYPE, FORM)
        .header(header::COOKIE, format!("kipu_csrf={}", csrf.as_str()))
        .body(Body::from(encode(&[
            ("handle", handle),
            ("password", password),
            ("csrf", csrf.as_str()),
        ])))
        .unwrap();
    send(&fx.app, request).await
}

/// Whether a person with `claims` opens the team after signing in, creating the account when the
/// service allows it.
async fn is_member(fx: &Fixture, mock: &Mock, team: &Team, claims: Value) -> bool {
    let subject = claims["sub"].as_str().unwrap().to_owned();
    let answer = sign_in_as(fx, mock, claims).await;
    assert_eq!(location_of(&answer), "/", "subject {subject}");
    let account = opened_by(fx, mock.issuer(), &subject).await.unwrap();
    team_has(fx, team, &account.handle).await
}

#[tokio::test]
async fn subject_spellings_of_a_linked_person_open_nothing_in_existing_mode() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    let linked = link_as(&fx, &mock, &ada, json!({"sub": "ada-sub"})).await;
    assert_eq!(location_of(&linked), "/settings/identity?notice=linked");
    post(&fx, &ada, "/logout", &[]).await;

    let spellings = [
        "ada-sub ",
        " ada-sub",
        "Ada-sub",
        "ada-sub\u{200b}",
        "\u{ff41}\u{ff44}\u{ff41}-sub",
        "ada-sub\u{0}",
        "ada-sub.",
    ];
    for subject in spellings {
        let answer = sign_in_as(&fx, &mock, json!({ "sub": subject })).await;
        assert_ne!(
            answer.status(),
            StatusCode::SEE_OTHER,
            "subject {subject:?}"
        );
        assert!(
            cookie_value(&answer, "kipu_session").is_none(),
            "{subject:?}"
        );
    }
    let exact = sign_in_as(&fx, &mock, json!({"sub": "ada-sub"})).await;
    assert_eq!(location_of(&exact), "/");
    let refused = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "ada-sub ", "email": "ada@example.org"}),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert!(text_of(refused).await.contains(NO_ACCOUNT));
}

#[tokio::test]
async fn existing_mode_never_enters_an_account_by_name_or_email() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap();
    let claims = [
        json!({"sub": "s-1", "preferred_username": "ada"}),
        json!({"sub": "s-2", "preferred_username": "ADA@example.org"}),
        json!({"sub": "s-3", "email": ada.email, "email_verified": true}),
    ];
    for claim in claims {
        let answer = sign_in_as(&fx, &mock, claim.clone()).await;
        assert_eq!(answer.status(), StatusCode::FORBIDDEN, "{claim}");
        assert!(text_of(answer).await.contains(NO_ACCOUNT));
    }
    let unchanged = fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap();
    let linked = fx.state.meta.list_identities(unchanged.id).await.unwrap();
    assert_eq!(linked.len(), 0);
}

#[tokio::test]
async fn a_new_person_with_a_victims_name_or_email_gets_a_new_account() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let ada = fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap();
    let claims = [
        json!({"sub": "m-1", "preferred_username": "ada"}),
        json!({"sub": "m-2", "preferred_username": "ADA"}),
        json!({"sub": "m-3", "preferred_username": "ada@example.org"}),
        json!({"sub": "m-4", "email": ada.email, "email_verified": true}),
        json!({"sub": "m-5", "preferred_username": "\u{0430}d\u{0430}"}),
        json!({"sub": "m-6", "preferred_username": "\u{ff41}\u{ff44}\u{ff41}"}),
    ];
    for claim in claims {
        let answer = sign_in_as(&fx, &mock, claim.clone()).await;
        assert_eq!(location_of(&answer), "/", "{claim}");
        let subject = claim["sub"].as_str().unwrap();
        let account = opened_by(&fx, mock.issuer(), subject).await.unwrap();
        assert_ne!(account.id, ada.id, "{claim}");
        assert_ne!(account.handle, "ada", "{claim}");
        assert_eq!(account.password_hash, "");
        assert!(!account.instance_admin);
    }
    let still = fx
        .state
        .meta
        .get_account_by_handle("ada")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still.id, ada.id);
    let linked = fx.state.meta.list_identities(ada.id).await.unwrap();
    assert_eq!(linked.len(), 0);
}

#[tokio::test]
async fn the_same_subject_at_another_issuer_opens_no_account() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    link_as(&fx, &mock, &ada, json!({"sub": "shared-sub"})).await;
    let elsewhere = Person {
        issuer: ISSUER_ELSEWHERE.to_owned(),
        subject: "shared-sub".to_owned(),
        preferred_username: Some("ada".to_owned()),
        name: None,
        email: None,
        groups: Vec::new(),
    };
    let entry = oidc_accounts::enter(&fx.state, &elsewhere).await.unwrap();
    assert_eq!(entry, Entry::NoAccount);
    let found = fx
        .state
        .meta
        .get_identity(ISSUER_ELSEWHERE, "shared-sub")
        .await
        .unwrap();
    assert!(found.is_none());
}

#[tokio::test]
async fn claims_cannot_make_an_administrator() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let claims = json!({
        "sub": "root-1",
        "preferred_username": "root",
        "admin": true,
        "is_admin": true,
        "instance_admin": true,
        "role": "admin",
        "roles": ["admin"],
        "realm_access": {"roles": ["admin", "instance-admin"]},
        "groups": ["kipu-admins", "admins"],
    });
    let answer = sign_in_as(&fx, &mock, claims).await;
    assert_eq!(location_of(&answer), "/");
    let account = opened_by(&fx, mock.issuer(), "root-1").await.unwrap();
    assert!(!account.instance_admin);
    let session = cookie_value(&answer, "kipu_session").unwrap();
    let cookie = format!("kipu_session={session}");
    let admin = send(&fx.app, get_with("/admin", Some(&cookie), Some(HTML))).await;
    assert_ne!(admin.status(), StatusCode::OK);
}

#[tokio::test]
async fn only_exact_group_names_in_the_claim_put_a_person_in_a_team() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| staff_group(oidc, "groups")).await;
    let (staff, _) = acme(&fx).await;
    let granted = [json!(["Staff"]), json!("Staff"), json!(["Staff", 7])];
    let refused = [
        json!([["Staff"]]),
        json!({"Staff": true}),
        json!(["acme/staff"]),
        json!(["staff"]),
        json!(["Staff "]),
        json!(["\u{0405}taff"]),
        json!([{"name": "Staff"}]),
        json!(null),
    ];
    for (index, groups) in granted.into_iter().enumerate() {
        let claims = json!({"sub": format!("g-yes-{index}"), "preferred_username": format!("yes{index}"), "groups": groups});
        assert!(
            is_member(&fx, &mock, &staff, claims).await,
            "granted case {index}"
        );
    }
    for (index, groups) in refused.into_iter().enumerate() {
        let claims = json!({"sub": format!("g-no-{index}"), "preferred_username": format!("no{index}"), "groups": groups});
        assert!(
            !is_member(&fx, &mock, &staff, claims).await,
            "refused case {index}"
        );
    }
}

#[tokio::test]
async fn a_nested_claim_path_only_counts_when_the_path_is_a_list_of_text() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| staff_group(oidc, "realm_access.roles")).await;
    let (staff, _) = acme(&fx).await;
    let yes =
        json!({"sub": "n-yes", "preferred_username": "nyes", "realm_access": {"roles": ["Staff"]}});
    assert!(is_member(&fx, &mock, &staff, yes).await);
    let no = [
        json!({"sub": "n-1", "preferred_username": "n1", "realm_access": [{"roles": ["Staff"]}]}),
        json!({"sub": "n-2", "preferred_username": "n2", "realm_access": ["Staff"]}),
        json!({"sub": "n-3", "preferred_username": "n3", "roles": ["Staff"]}),
    ];
    for claims in no {
        assert!(
            !is_member(&fx, &mock, &staff, claims.clone()).await,
            "{claims}"
        );
    }
}

#[tokio::test]
async fn groups_beyond_the_limit_are_dropped_and_a_huge_token_is_refused() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| staff_group(oidc, "groups")).await;
    let (staff, _) = acme(&fx).await;
    let early: Vec<String> = std::iter::once("Staff".to_owned())
        .chain((1..1500).map(|i| format!("g{i}")))
        .collect();
    assert!(
        is_member(
            &fx,
            &mock,
            &staff,
            json!({"sub": "cap-1", "preferred_username": "cap1", "groups": early})
        )
        .await
    );
    let late: Vec<String> = (0..1400)
        .map(|i| format!("g{i}"))
        .chain(std::iter::once("Staff".to_owned()))
        .collect();
    let claims = json!({"sub": "cap-2", "preferred_username": "cap2", "groups": late});
    assert!(!is_member(&fx, &mock, &staff, claims).await);

    let flood: Vec<String> = (0..100_000).map(|i| format!("group-{i}")).collect();
    let answer = sign_in_as(&fx, &mock, json!({"sub": "flood-1", "groups": flood})).await;
    assert_eq!(answer.status(), StatusCode::BAD_GATEWAY);
    assert!(text_of(answer).await.contains(UNTRUSTED));
    assert!(opened_by(&fx, mock.issuer(), "flood-1").await.is_none());
}

#[tokio::test]
async fn a_team_added_by_hand_survives_the_groups_being_taken_away() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| staff_group(oidc, "groups")).await;
    let (staff, research) = acme(&fx).await;
    let joined = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "dana-1", "preferred_username": "dana", "groups": ["Staff"]}),
    )
    .await;
    assert_eq!(location_of(&joined), "/");
    assert!(team_has(&fx, &staff, "dana").await);
    let dana = opened_by(&fx, mock.issuer(), "dana-1").await.unwrap();
    assert!(fx
        .state
        .meta
        .add_team_member(research.id, dana.id)
        .await
        .unwrap());

    let left = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "dana-1", "preferred_username": "dana", "groups": []}),
    )
    .await;
    assert_eq!(location_of(&left), "/");
    assert!(!team_has(&fx, &staff, "dana").await);
    assert!(
        team_has(&fx, &research, "dana").await,
        "the team added by hand was removed"
    );
}

#[tokio::test]
async fn an_organization_role_changed_by_hand_survives_the_groups_being_taken_away() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| staff_group(oidc, "groups")).await;
    acme(&fx).await;
    let org = fx.state.meta.get_org("acme").await.unwrap().unwrap();
    let joined = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "eli-1", "preferred_username": "eli", "groups": ["Staff"]}),
    )
    .await;
    assert_eq!(location_of(&joined), "/");
    let eli = opened_by(&fx, mock.issuer(), "eli-1").await.unwrap();
    fx.state
        .meta
        .set_member_role(org.id, eli.id, OrgRole::Maintainer)
        .await
        .unwrap();

    let left = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "eli-1", "preferred_username": "eli", "groups": []}),
    )
    .await;
    assert_eq!(location_of(&left), "/");
    let members = fx.state.meta.list_members(org.id).await.unwrap();
    let role = members
        .iter()
        .find(|member| member.account_id == eli.id)
        .map(|member| member.role);
    assert_eq!(role, Some(OrgRole::Maintainer));
}

#[tokio::test]
async fn next_never_leaves_the_site_through_the_start_route() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    let hostile = [
        "//evil.example/x",
        "%2F%2Fevil.example",
        "%2F%5Cevil.example",
        "/%5Cevil.example",
        "https%3A%2F%2Fevil.example",
        "https:evil.example",
        "http:/evil.example",
        "%2F%09%2Fevil.example",
        "%2F%0D%0Aevil",
        "%2F%E2%80%A8evil.example",
        "javascript%3Aalert(1)",
        "data:text/html,x",
        "%2F%2F%2Fevil.example",
    ];
    for next in hostile {
        let path = format!("/login/oidc?next={next}");
        let answer = send(&fx.app, get_with(&path, Some(&ada.header()), Some(HTML))).await;
        assert_eq!(location_of(&answer), "/", "next {next:?}");
    }
    let local = send(
        &fx.app,
        get_with(
            "/login/oidc?next=%2Fmodels",
            Some(&ada.header()),
            Some(HTML),
        ),
    )
    .await;
    assert_eq!(location_of(&local), "/models");
}

#[tokio::test]
async fn scripts_in_names_labels_and_error_text_stay_inert() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let claims = json!({
        "sub": "x-1",
        "preferred_username": "<img src=x onerror=alert(1)>",
        "name": "<script>alert(2)</script>",
        "email": "x@example.org",
        "email_verified": true,
    });
    let answer = sign_in_as(&fx, &mock, claims).await;
    assert_eq!(location_of(&answer), "/");
    let session = cookie_value(&answer, "kipu_session").unwrap();
    let cookie = format!("kipu_session={session}");
    let identity = send(
        &fx.app,
        get_with("/settings/identity", Some(&cookie), Some(HTML)),
    )
    .await;
    let body = text_of(identity).await;
    assert!(
        !body.contains("<img src=x") && !body.contains("<script>alert(2)"),
        "{body}"
    );

    let (flow, address) = start_flow(&fx, "/").await;
    let state = param(&address, "state");
    let query = format!(
        "state={state}&error=access_denied&error_description=%3Cscript%3Ealert(3)%3C%2Fscript%3E"
    );
    let refused = callback(&fx, Some(&format!("kipu_oidc={flow}")), &query).await;
    let text = text_of(refused).await;
    assert!(
        text.contains(REFUSED) && !text.contains("<script>"),
        "{text}"
    );
}

#[tokio::test]
async fn an_erased_person_signing_in_again_gets_a_new_account_or_none() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let first = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "erin-1", "preferred_username": "erin"}),
    )
    .await;
    assert_eq!(location_of(&first), "/");
    let old = opened_by(&fx, mock.issuer(), "erin-1").await.unwrap();
    let at = timestamp::now_rfc3339();
    let outcome = fx.state.meta.erase_account(old.id, &at).await.unwrap();
    assert!(matches!(outcome, EraseOutcome::Erased(_)));

    let again = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "erin-1", "preferred_username": "erin"}),
    )
    .await;
    assert_eq!(location_of(&again), "/");
    let fresh = opened_by(&fx, mock.issuer(), "erin-1").await.unwrap();
    assert_ne!(fresh.id, old.id);
    let gone = fx.state.meta.get_account(old.id).await.unwrap();
    assert!(gone.is_none_or(|account| account.id != fresh.id));
}

#[tokio::test]
async fn an_erased_linked_person_gets_no_account_in_existing_mode() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let mallory = make_account(&fx, "mallory").await;
    let owner = browser(&fx, "mallory").await;
    let linked = link_as(&fx, &mock, &owner, json!({"sub": "mal-1"})).await;
    assert_eq!(location_of(&linked), "/settings/identity?notice=linked");
    let outcome = fx
        .state
        .meta
        .erase_account(mallory.id, &timestamp::now_rfc3339())
        .await
        .unwrap();
    assert!(matches!(outcome, EraseOutcome::Erased(_)));
    let answer = sign_in_as(&fx, &mock, json!({"sub": "mal-1"})).await;
    assert_eq!(answer.status(), StatusCode::FORBIDDEN);
    assert!(text_of(answer).await.contains(NO_ACCOUNT));
}

#[tokio::test]
async fn a_link_started_by_an_attacker_cannot_be_finished_by_the_victim() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let victim = browser(&fx, "ada").await;
    make_account(&fx, "mallory").await;
    let attacker = browser(&fx, "mallory").await;
    let asked = post(
        &fx,
        &attacker,
        "/settings/identity/link",
        &[("current_password", PASSWORD)],
    )
    .await;
    let address = authorize_href(&text_of(asked).await);
    let query = query_for(&mock, &address, json!({"sub": "mal-1"}));

    let no_cookie = callback(&fx, None, &query).await;
    assert_eq!(no_cookie.status(), StatusCode::BAD_REQUEST);
    let with_session = callback(&fx, Some(&victim.header()), &query).await;
    assert_eq!(with_session.status(), StatusCode::BAD_REQUEST);
    assert!(text_of(with_session).await.contains(INVALID));
    assert!(opened_by(&fx, mock.issuer(), "mal-1").await.is_none());
}

#[tokio::test]
async fn a_link_cannot_be_finished_after_the_session_that_started_it_changed() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    let asked = post(
        &fx,
        &ada,
        "/settings/identity/link",
        &[("current_password", PASSWORD)],
    )
    .await;
    let flow = cookie_value(&asked, "kipu_oidc").unwrap();
    let address = authorize_href(&text_of(asked).await);
    post(&fx, &ada, "/logout", &[]).await;
    let again = browser(&fx, "ada").await;
    let query = query_for(&mock, &address, json!({"sub": "ada-new"}));
    let cookies = format!("kipu_oidc={flow}; {}", again.header());
    let answer = callback(&fx, Some(&cookies), &query).await;
    assert_eq!(answer.status(), StatusCode::BAD_REQUEST);
    assert!(opened_by(&fx, mock.issuer(), "ada-new").await.is_none());
}

#[tokio::test]
async fn an_identity_already_linked_to_one_account_cannot_be_linked_to_another() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    link_as(&fx, &mock, &ada, json!({"sub": "shared-1"})).await;
    make_account(&fx, "mallory").await;
    let mallory = browser(&fx, "mallory").await;
    let refused = link_as(&fx, &mock, &mallory, json!({"sub": "shared-1"})).await;
    assert_eq!(location_of(&refused), "/settings/identity?notice=refused");
    let owner = opened_by(&fx, mock.issuer(), "shared-1").await.unwrap();
    assert_eq!(owner.handle, "ada");
}

#[tokio::test]
async fn a_code_from_one_flow_is_refused_in_another_and_never_again() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let (flow_a, address_a) = start_flow(&fx, "/").await;
    let (flow_b, address_b) = start_flow(&fx, "/").await;
    let code = mock.issue(&param(&address_a, "nonce"), json!({"sub": "swap-1"}));
    let other = format!("code={code}&state={}", param(&address_b, "state"));
    let mixed = callback(&fx, Some(&format!("kipu_oidc={flow_b}")), &other).await;
    assert_eq!(mixed.status(), StatusCode::BAD_GATEWAY);
    assert!(text_of(mixed).await.contains(UNTRUSTED));

    let own = format!("code={code}&state={}", param(&address_a, "state"));
    let spent = callback(&fx, Some(&format!("kipu_oidc={flow_a}")), &own).await;
    assert_eq!(spent.status(), StatusCode::FORBIDDEN);
    assert!(text_of(spent).await.contains(REFUSED));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_callbacks_racing_on_one_code_sign_in_once() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let ada = browser(&fx, "ada").await;
    link_as(&fx, &mock, &ada, json!({"sub": "race-ada"})).await;
    post(&fx, &ada, "/logout", &[]).await;

    let (flow, address) = start_flow(&fx, "/models").await;
    let cookies = format!("kipu_oidc={flow}");
    let query = query_for(&mock, &address, json!({"sub": "race-ada"}));
    let (first, second) = tokio::join!(
        callback(&fx, Some(&cookies), &query),
        callback(&fx, Some(&cookies), &query)
    );
    let signed = [first.status(), second.status()]
        .iter()
        .filter(|status| **status == StatusCode::SEE_OTHER)
        .count();
    assert_eq!(signed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_first_sign_ins_of_one_new_person_make_one_account() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let (flow, address) = start_flow(&fx, "/").await;
    let claims = json!({"sub": "race-new", "preferred_username": "racer"});
    let state = param(&address, "state");
    let nonce = param(&address, "nonce");
    let first = format!("code={}&state={state}", mock.issue(&nonce, claims.clone()));
    let second = format!("code={}&state={state}", mock.issue(&nonce, claims));
    let cookies = format!("kipu_oidc={flow}");
    let (a, b) = tokio::join!(
        callback(&fx, Some(&cookies), &first),
        callback(&fx, Some(&cookies), &second)
    );
    assert_eq!(location_of(&a), "/");
    assert_eq!(location_of(&b), "/");
    let accounts = fx.state.meta.list_accounts(1000).await.unwrap();
    let racers = accounts
        .iter()
        .filter(|account| account.handle.starts_with("racer"))
        .count();
    assert_eq!(racers, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_identity_links_to_only_one_of_two_accounts_at_once() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let one = make_account(&fx, "pair-one").await;
    let two = make_account(&fx, "pair-two").await;
    let person = Person {
        issuer: mock.issuer().to_owned(),
        subject: "pair-1".to_owned(),
        preferred_username: Some("pair".to_owned()),
        name: None,
        email: None,
        groups: Vec::new(),
    };
    let (x, y) = tokio::join!(
        oidc_accounts::link(&fx.state, &one, &person),
        oidc_accounts::link(&fx.state, &two, &person)
    );
    assert!(x.unwrap() ^ y.unwrap());
    let holder = opened_by(&fx, mock.issuer(), "pair-1").await.unwrap();
    assert!(holder.id == one.id || holder.id == two.id);
}

#[tokio::test]
async fn forged_foreign_and_garbage_cookies_are_refused() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let elsewhere = service(&mock, |_| {}).await;
    let (flow, address) = start_flow(&fx, "/").await;
    let query = query_for(&mock, &address, json!({}));

    let mut tampered = flow.clone();
    let last = tampered.pop().unwrap();
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let bad = callback(&fx, Some(&format!("kipu_oidc={tampered}")), &query).await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    let (foreign, foreign_address) = start_flow(&elsewhere, "/").await;
    let from_other = query_for(&mock, &foreign_address, json!({}));
    let other = callback(&fx, Some(&format!("kipu_oidc={foreign}")), &from_other).await;
    assert_eq!(other.status(), StatusCode::BAD_REQUEST);

    let garbage = callback(&fx, Some("kipu_oidc=AAAA"), &query).await;
    assert_eq!(garbage.status(), StatusCode::BAD_REQUEST);

    let state = param(&address, "state");
    let forged_error = callback(
        &fx,
        Some(&format!("kipu_oidc={flow}")),
        &format!("state={state}x&error=access_denied"),
    )
    .await;
    assert_eq!(forged_error.status(), StatusCode::BAD_REQUEST);
    assert!(text_of(forged_error).await.contains(INVALID));
}

#[tokio::test]
async fn duplicated_callback_parameters_still_clear_the_flow_cookie() {
    let mock = Mock::start().await;
    let fx = service(&mock, |_| {}).await;
    let (flow, address) = start_flow(&fx, "/").await;
    let code = mock.issue(&param(&address, "nonce"), json!({}));
    let state = param(&address, "state");
    let query = format!("code={code}&state={state}&state=other");
    let answer = callback(&fx, Some(&format!("kipu_oidc={flow}")), &query).await;
    let cleared = answer
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|line| line.to_str().ok())
        .any(|line| line.starts_with("kipu_oidc=;") && line.contains("Max-Age=0"));
    assert!(cleared, "status {}", answer.status());
    assert!(cookie_value(&answer, "kipu_session").is_none());
}

#[tokio::test]
async fn password_sign_in_answers_alike_for_unknown_and_passwordless_handles() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let made = sign_in_as(
        &fx,
        &mock,
        json!({"sub": "pl-1", "preferred_username": "passless"}),
    )
    .await;
    assert_eq!(location_of(&made), "/");
    for handle in ["passless", "nobody-here"] {
        let answer = password_login(&fx, handle, "guess").await;
        assert_eq!(answer.status(), StatusCode::UNAUTHORIZED, "{handle}");
        assert!(text_of(answer).await.contains(INCORRECT), "{handle}");
    }
}

/// A subscriber that keeps the name and every field of each event, as text.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<String>>);

impl Captured {
    fn text(&self) -> String {
        self.0.lock().unwrap().clone()
    }
}

impl Subscriber for Captured {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        let mut guard = self.0.lock().unwrap();
        let text = &mut *guard;
        let _ = write!(text, "{} ", event.metadata().name());
        event.record(&mut Fields(&mut *text));
        text.push('\n');
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Writes each field of an event into the text.
struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        let _ = write!(self.0, "{}={:?} ", field.name(), value);
    }
}

#[tokio::test]
async fn the_log_never_holds_codes_tokens_secrets_or_personal_claims() {
    let mock = Mock::start().await;
    let fx = service(&mock, |oidc| oidc.accounts = NewPeople::Create).await;
    let captured = Captured::default();
    let _guard = tracing::subscriber::set_default(captured.clone());
    let mut secrets = vec![
        CLIENT_SECRET.to_owned(),
        "eyJ".to_owned(),
        "hidden@example.org".to_owned(),
        "secret-subject-42".to_owned(),
    ];

    let (flow, address) = start_flow(&fx, "/").await;
    secrets.push(flow.clone());
    secrets.push(param(&address, "state"));
    secrets.push(param(&address, "nonce"));
    let claims = json!({"sub": "secret-subject-42", "preferred_username": "quiet", "email": "hidden@example.org", "email_verified": true, "groups": ["Staff"]});
    let query = query_for(&mock, &address, claims);
    callback(&fx, Some(&format!("kipu_oidc={flow}")), &query).await;

    let (flow, address) = start_flow(&fx, "/").await;
    secrets.push(flow.clone());
    mock.replace(
        Route::Token,
        Answer::Body(StatusCode::BAD_REQUEST, "{\"error\":\"nope\"}".into()),
    );
    let query = query_for(&mock, &address, json!({}));
    callback(&fx, Some(&format!("kipu_oidc={flow}")), &query).await;
    mock.restore(Route::Token);

    let (flow, address) = start_flow(&fx, "/").await;
    secrets.push(flow.clone());
    let wrong = mock.issue("not-the-nonce", json!({"sub": "secret-subject-42"}));
    let query = format!("code={wrong}&state={}", param(&address, "state"));
    callback(&fx, Some(&format!("kipu_oidc={flow}")), &query).await;

    let (flow, address) = start_flow(&fx, "/").await;
    let query = format!(
        "state={}&error=access_denied&error_description=hidden@example.org",
        param(&address, "state")
    );
    callback(&fx, Some(&format!("kipu_oidc={flow}")), &query).await;

    if let Some(request) = mock.last_token_request() {
        secrets.push(request.code);
        secrets.push(request.code_verifier);
    }
    let logs = captured.text();
    assert!(!logs.is_empty(), "no events were captured");
    for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
        assert!(
            !logs.contains(secret.as_str()),
            "a log line holds a secret or claim: {secret}"
        );
    }
}
