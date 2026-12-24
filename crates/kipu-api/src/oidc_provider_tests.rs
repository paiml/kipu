// SPDX-License-Identifier: Apache-2.0
//! Tests of the sign-in service client, against the test provider of `oidc_mock`.

use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use serde_json::{json, Value};
use tempfile::NamedTempFile;

use crate::oidc_mock::{Alg, Answer, ClientAuth, Mock, Route, CLIENT_SECRET};
use crate::oidc_person::Person;
use crate::oidc_provider::{Provider, ProviderFault};
use crate::s3_settings::CredentialRef;

const VERIFIER: &str = "verifier-0123456789abcdefghijklmnopqrstuvwxyz";
const REDIRECT: &str = "https://kipu.example.org/login/oidc/callback";
const TIMEOUT: Duration = Duration::from_secs(10);

/// A running provider and a client for it, with the standard secret.
async fn started() -> (Mock, Provider) {
    let mock = Mock::start().await;
    let provider = Provider::open(&mock.config()).expect("the provider opens");
    (mock, provider)
}

/// A client for `mock` that also reads the groups from `path`.
fn provider_with_groups(mock: &Mock, path: &str) -> Provider {
    let mut config = mock.config();
    config.groups_claim = Some(path.to_owned());
    Provider::open(&config).expect("the provider opens")
}

fn basic_claims() -> Value {
    json!({
        "preferred_username": "ada",
        "email": "ada@example.org",
        "email_verified": true,
        "name": "Ada Lovelace",
    })
}

/// Exchange a code that the mock issued for `nonce`.
async fn finish(provider: &Provider, code: &str, nonce: &str) -> Result<Person, ProviderFault> {
    let signed_in = provider.sign_in(code, VERIFIER, REDIRECT, nonce).await?;
    Ok(signed_in.person)
}

/// Issue a code with `claims`, then sign in with it.
async fn sign_in(
    mock: &Mock,
    provider: &Provider,
    nonce: &str,
    claims: Value,
) -> Result<Person, ProviderFault> {
    let code = mock.issue(nonce, claims);
    finish(provider, &code, nonce).await
}

/// Serve the discovery document of the mock, with one field replaced.
fn edit_discovery(mock: &Mock, field: &str, value: Value) {
    let mut doc = mock.discovery_document();
    doc[field] = value;
    mock.replace(Route::Discovery, Answer::Json(doc));
}

/// The outcome of a sign-in against a discovery document with one field replaced.
async fn with_discovery(field: &str, value: Value) -> Result<Person, ProviderFault> {
    let (mock, provider) = started().await;
    edit_discovery(&mock, field, value);
    sign_in(&mock, &provider, "n-1", basic_claims()).await
}

#[tokio::test]
async fn the_whole_exchange_works_with_basic_authentication() {
    let (mock, provider) = started().await;
    let person = sign_in(&mock, &provider, "n-1", basic_claims())
        .await
        .expect("sign-in");
    assert_eq!(person.issuer, mock.issuer());
    assert_eq!(person.subject, "user-1");
    assert_eq!(person.preferred_username.as_deref(), Some("ada"));
    assert_eq!(person.email.as_deref(), Some("ada@example.org"));
    assert_eq!(person.name.as_deref(), Some("Ada Lovelace"));
    let sent = mock.last_token_request().expect("a token request");
    assert_eq!(sent.auth, ClientAuth::Basic);
    assert_eq!(sent.client_id, "kipu-test");
    assert_eq!(sent.client_secret, CLIENT_SECRET);
    assert_eq!(sent.grant_type, "authorization_code");
    assert_eq!(sent.code_verifier, VERIFIER);
    assert_eq!(sent.redirect_uri, REDIRECT);
    let authorize = provider.authorization_endpoint().await.expect("endpoint");
    assert_eq!(authorize.as_str(), format!("{}/authorize", mock.issuer()));
}

#[tokio::test]
async fn discovery_is_cached_and_a_code_works_only_once() {
    let (mock, provider) = started().await;
    let code = mock.issue("n-1", basic_claims());
    assert!(finish(&provider, &code, "n-1").await.is_ok());
    assert_eq!(
        finish(&provider, &code, "n-1").await,
        Err(ProviderFault::GrantEnded)
    );
    assert!(sign_in(&mock, &provider, "n-2", basic_claims())
        .await
        .is_ok());
    assert_eq!(mock.hits(Route::Discovery), 1);
}

#[tokio::test]
async fn the_exchange_authenticates_by_post_when_only_post_is_listed() {
    let mock = Mock::start().await;
    mock.advertise(&["client_secret_post"]);
    let provider = Provider::open(&mock.config()).expect("the provider opens");
    sign_in(&mock, &provider, "n-1", basic_claims())
        .await
        .expect("sign-in");
    let sent = mock.last_token_request().expect("a token request");
    assert_eq!(sent.auth, ClientAuth::Post);
    assert_eq!(sent.client_id, "kipu-test");
    assert_eq!(sent.client_secret, CLIENT_SECRET);
}

#[tokio::test]
async fn es256_tokens_are_accepted() {
    let (mock, provider) = started().await;
    let code = mock.issue_with("n-1", Alg::Es256, basic_claims(), None);
    let person = finish(&provider, &code, "n-1").await.expect("sign-in");
    assert_eq!(person.subject, "user-1");
}

#[tokio::test]
async fn userinfo_fills_the_claims_that_the_id_token_lacks() {
    let (mock, _) = started().await;
    let provider = provider_with_groups(&mock, "groups");
    let userinfo = json!({
        "sub": "user-1",
        "preferred_username": "grace",
        "email": "grace@example.org",
        "email_verified": true,
        "groups": ["ops"],
    });
    let code = mock.issue_with(
        "n-1",
        Alg::Rs256,
        json!({ "name": "Grace H" }),
        Some(userinfo),
    );
    let person = finish(&provider, &code, "n-1").await.expect("sign-in");
    assert_eq!(person.preferred_username.as_deref(), Some("grace"));
    assert_eq!(person.email.as_deref(), Some("grace@example.org"));
    assert_eq!(person.name.as_deref(), Some("Grace H"));
    assert_eq!(person.groups, ["ops"]);
    assert_eq!(mock.hits(Route::UserInfo), 1);
}

#[tokio::test]
async fn the_id_token_wins_over_userinfo_for_the_claims_it_has() {
    let (mock, _) = started().await;
    let provider = provider_with_groups(&mock, "groups");
    let id_claims = json!({ "preferred_username": "ada", "groups": ["ml"] });
    let userinfo = json!({
        "sub": "user-1",
        "preferred_username": "grace",
        "email": "grace@example.org",
        "groups": ["ops"],
    });
    let code = mock.issue_with("n-1", Alg::Rs256, id_claims, Some(userinfo));
    let person = finish(&provider, &code, "n-1").await.expect("sign-in");
    assert_eq!(person.preferred_username.as_deref(), Some("ada"));
    assert_eq!(person.email.as_deref(), Some("grace@example.org"));
    assert_eq!(person.groups, ["ml"]);
}

#[tokio::test]
async fn userinfo_with_another_subject_is_untrusted() {
    let (mock, provider) = started().await;
    let userinfo = json!({ "sub": "user-2", "email": "other@example.org" });
    let code = mock.issue_with("n-1", Alg::Rs256, json!({}), Some(userinfo));
    assert_eq!(
        finish(&provider, &code, "n-1").await,
        Err(ProviderFault::Untrusted)
    );
}

#[tokio::test]
async fn a_nested_groups_claim_is_read_by_its_path() {
    let (mock, _) = started().await;
    let provider = provider_with_groups(&mock, "realm_access.roles");
    let claims = json!({ "realm_access": { "roles": ["ml", "ops", "  "] } });
    let person = sign_in(&mock, &provider, "n-1", claims)
        .await
        .expect("sign-in");
    assert_eq!(person.groups, ["ml", "ops"]);
    let missing = json!({ "realm_access": { "other": 1 } });
    let person = sign_in(&mock, &provider, "n-2", missing)
        .await
        .expect("sign-in");
    assert_eq!(person.groups, Vec::<String>::new());
}

#[tokio::test]
async fn a_single_text_group_and_a_long_list_are_capped() {
    let (mock, _) = started().await;
    let single = provider_with_groups(&mock, "group");
    let person = sign_in(&mock, &single, "n-1", json!({ "group": "solo" }))
        .await
        .expect("sign-in");
    assert_eq!(person.groups, ["solo"]);
    let many: Vec<String> = (0..1005).map(|i| format!("g{i}")).collect();
    let long = provider_with_groups(&mock, "groups");
    let person = sign_in(&mock, &long, "n-2", json!({ "groups": many }))
        .await
        .expect("sign-in");
    assert_eq!(person.groups.len(), 1000);
}

#[tokio::test]
async fn an_email_the_service_calls_unverified_is_not_kept() {
    let (mock, provider) = started().await;
    let claims = json!({ "email": "ada@example.org", "email_verified": false });
    let person = sign_in(&mock, &provider, "n-1", claims)
        .await
        .expect("sign-in");
    assert_eq!(person.email, None);
}

#[tokio::test]
async fn a_wrong_issuer_in_discovery_is_untrusted() {
    let outcome = with_discovery("issuer", json!("http://127.0.0.1:9")).await;
    assert_eq!(outcome, Err(ProviderFault::Untrusted));
}

#[tokio::test]
async fn endpoints_on_another_host_over_http_are_refused_and_not_called() {
    for field in ["token_endpoint", "jwks_uri", "authorization_endpoint"] {
        let (mock, provider) = started().await;
        edit_discovery(&mock, field, json!("http://192.0.2.7/elsewhere"));
        let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
        assert_eq!(outcome, Err(ProviderFault::Untrusted), "{field}");
        assert_eq!(mock.hits(Route::Token), 0, "{field}");
    }
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (mock, provider) = started().await;
    let target = format!("{}/.well-known/openid-configuration", mock.issuer());
    mock.replace(Route::Token, Answer::Redirect(target));
    let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Unreachable));
    assert_eq!(mock.hits(Route::Discovery), 1);

    let (mock, provider) = started().await;
    mock.replace(
        Route::Discovery,
        Answer::Redirect(format!("{}/keys", mock.issuer())),
    );
    let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Unreachable));
    assert_eq!(mock.hits(Route::Keys), 0);
}

#[tokio::test]
async fn an_endless_answer_is_refused_at_the_size_limit() {
    for route in [Route::Discovery, Route::Keys, Route::Token] {
        let (mock, provider) = started().await;
        mock.replace(route, Answer::Endless);
        let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
        assert_eq!(outcome, Err(ProviderFault::Untrusted), "{route:?}");
    }
}

#[tokio::test]
async fn statuses_and_bodies_map_to_their_faults() {
    let (mock, provider) = started().await;
    let server_error = Answer::Body(StatusCode::INTERNAL_SERVER_ERROR, "boom".to_owned());
    mock.replace(Route::Token, server_error);
    let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Unreachable));
    let not_json = Answer::Body(StatusCode::OK, "not json".to_owned());
    mock.replace(Route::Token, not_json);
    let outcome = sign_in(&mock, &provider, "n-2", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Untrusted));
    let refused = Answer::Body(StatusCode::UNAUTHORIZED, "{}".to_owned());
    mock.replace(Route::Token, refused);
    let outcome = sign_in(&mock, &provider, "n-3", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Refused));
}

#[tokio::test]
async fn a_replaced_answer_can_be_restored() {
    let (mock, provider) = started().await;
    mock.replace(Route::Keys, Answer::Body(StatusCode::OK, "{}".to_owned()));
    let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Untrusted));
    mock.restore(Route::Keys);
    sign_in(&mock, &provider, "n-2", basic_claims())
        .await
        .expect("sign-in once the keys are served again");
}

#[tokio::test]
async fn a_slow_answer_times_out_without_waiting_for_it() {
    let mock = Mock::start().await;
    let provider = Provider::build(
        &mock.config(),
        CLIENT_SECRET,
        None,
        Duration::from_millis(200),
    )
    .expect("the provider builds");
    mock.replace(Route::Token, Answer::Slow(Duration::from_secs(5)));
    let started_at = Instant::now();
    let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Unreachable));
    assert!(started_at.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn a_new_key_reloads_the_keys_and_an_old_one_does_not_come_back() {
    let (mock, provider) = started().await;
    sign_in(&mock, &provider, "n-0", basic_claims())
        .await
        .expect("sign-in with the first keys");
    let old = mock.issue("n-1", basic_claims());
    mock.rotate_keys();
    let new = mock.issue("n-2", basic_claims());
    finish(&provider, &new, "n-2")
        .await
        .expect("the new key reloads the keys");
    assert_eq!(mock.hits(Route::Keys), 2);
    assert_eq!(
        finish(&provider, &old, "n-1").await,
        Err(ProviderFault::Untrusted)
    );
    assert_eq!(mock.hits(Route::Keys), 2);
}

#[tokio::test]
async fn unknown_keys_reload_at_most_once_a_minute() {
    let (mock, provider) = started().await;
    sign_in(&mock, &provider, "n-0", basic_claims())
        .await
        .expect("sign-in");
    mock.rotate_keys();
    let first = mock.issue("n-1", basic_claims());
    finish(&provider, &first, "n-1")
        .await
        .expect("first reload");
    mock.rotate_keys();
    let second = mock.issue("n-2", basic_claims());
    assert_eq!(
        finish(&provider, &second, "n-2").await,
        Err(ProviderFault::Untrusted)
    );
    assert_eq!(mock.hits(Route::Keys), 2);
}

#[tokio::test]
async fn a_service_that_goes_down_and_comes_back_is_used_again() {
    let (mock, provider) = started().await;
    sign_in(&mock, &provider, "n-0", basic_claims())
        .await
        .expect("sign-in before the outage");
    mock.stop().await;
    let outcome = sign_in(&mock, &provider, "n-1", basic_claims()).await;
    assert_eq!(outcome, Err(ProviderFault::Unreachable));
    mock.start_again().await;
    sign_in(&mock, &provider, "n-2", basic_claims())
        .await
        .expect("sign-in after the outage");
}

#[tokio::test]
async fn secrets_and_tokens_stay_out_of_debug_output_and_faults() {
    let mock = Mock::start().await;
    let wrong = Provider::build(&mock.config(), "not-the-secret", None, TIMEOUT)
        .expect("the provider builds");
    let code = mock.issue("n-1", basic_claims());
    let outcome = finish(&wrong, &code, "n-1").await;
    assert_eq!(outcome, Err(ProviderFault::Refused));
    let text = format!("{outcome:?} {wrong:?}");
    assert!(!text.contains("not-the-secret"), "{text}");
    assert!(!text.contains(CLIENT_SECRET), "{text}");
    assert!(!text.contains(&code), "{text}");
}

#[tokio::test]
async fn a_token_for_another_sign_in_or_client_is_refused() {
    let (mock, provider) = started().await;
    let code = mock.issue("n-other", basic_claims());
    assert_eq!(
        finish(&provider, &code, "n-1").await,
        Err(ProviderFault::Untrusted)
    );
    let claims = json!({ "aud": "another-client" });
    assert_eq!(
        sign_in(&mock, &provider, "n-2", claims).await,
        Err(ProviderFault::Untrusted)
    );
}

#[tokio::test]
async fn open_names_the_key_that_cannot_be_read_and_never_the_value() {
    let mock = Mock::start().await;
    let mut config = mock.config();
    config.client_secret = CredentialRef::Env("KIPU_TEST_OIDC_SECRET_NOT_SET".to_owned());
    let message = Provider::open(&config).expect_err("no secret").to_string();
    assert!(message.contains("oidc.client_secret"), "{message}");
    assert!(!message.contains(CLIENT_SECRET), "{message}");

    let mut config = mock.config();
    config.ca_file = Some(PathBuf::from("/definitely/not/here/ca.pem"));
    let message = Provider::open(&config).expect_err("no ca").to_string();
    assert!(message.contains("oidc.ca_file"), "{message}");
}

#[tokio::test]
async fn open_refuses_a_certificate_file_that_is_not_pem() {
    let mock = Mock::start().await;
    let mut file = NamedTempFile::new().expect("a temporary file");
    writeln!(file, "this is not a certificate").expect("write");
    let mut config = mock.config();
    config.ca_file = Some(file.path().to_path_buf());
    let message = Provider::open(&config).expect_err("not PEM").to_string();
    assert!(message.contains("oidc.ca_file"), "{message}");
}
