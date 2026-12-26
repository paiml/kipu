// SPDX-License-Identifier: Apache-2.0
//! Tests of the accounts that the external sign-in opens, against a real store: handles, admission,
//! linking, and the teams that follow the groups of the service.

use kipu_core::{timestamp, EntityId, IdKind, OrgRole};
use kipu_meta::{
    Account, AccountState, MappedTeam, MetaError, NewAccount, OrgProfile, Team, Unlinked,
};

use crate::config::Config;
use crate::lifecycle_tests::audit_count;
use crate::oidc_accounts::{base_handle, candidates, enter, entry_for, link, unlink, Entry};
use crate::oidc_person::Person;
use crate::oidc_settings::OidcConfig;
use crate::password::hash_password;
use crate::s3_settings::CredentialRef;
use crate::tests::{fixture_with_config, Fixture, PASSWORD};
use crate::validate::validate_handle;

const ISSUER: &str = "https://id.example.org";
const BASE: &str = "[oidc]\nissuer = \"https://id.example.org\"\nclient_id = \"kipu\"\n\
     client_secret = \"env:KIPU_TEST_OIDC\"\n";
const CREATE: &str = "accounts = \"create\"\n";
const GROUPS: &str = "accounts = \"create\"\ngroups_claim = \"groups\"\n\
     [oidc.groups]\n\"ML people\" = \"acme/research\"\n\"Staff\" = \"acme/staff\"\n\
     \"Ghosts\" = \"acme/ghost\"\n";

/// The `[oidc]` table: the required lines, then `extra`.
fn oidc(extra: &str) -> OidcConfig {
    Config::from_toml_str(&format!("{BASE}{extra}"))
        .unwrap()
        .oidc
        .unwrap()
}

/// An instance on a fresh store, with `[oidc]` set by `extra` and no accounts.
async fn world(extra: &str) -> Fixture {
    let mut config = oidc(extra);
    // The secret is read when the state opens, so it has to be a file that exists.
    let secret = tempfile::NamedTempFile::new().unwrap();
    config.client_secret = CredentialRef::File(secret.path().to_path_buf());
    fixture_with_config(move |c| c.oidc = Some(config)).await
}

/// A person of the service, with its subject and the claims that the tests need.
fn person(subject: &str, username: Option<&str>, email: Option<&str>, groups: &[&str]) -> Person {
    Person {
        issuer: ISSUER.to_owned(),
        subject: subject.to_owned(),
        preferred_username: username.map(str::to_owned),
        name: Some(format!("{subject} name")),
        email: email.map(str::to_owned),
        groups: groups.iter().map(|group| (*group).to_owned()).collect(),
    }
}

/// A person whose subject and user name are both `username` with a `sub-` prefix.
fn named(username: &str) -> Person {
    person(&format!("sub-{username}"), Some(username), None, &[])
}

/// A password account made directly in the store.
async fn make_account(fx: &Fixture, handle: &str, email: &str) -> Account {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: format!("{handle} name"),
        email: email.to_owned(),
        password_hash: hash_password(PASSWORD).unwrap(),
        instance_admin: false,
    };
    fx.state.meta.create_account(new).await.unwrap()
}

/// Sign in as `person`, expecting no error.
async fn sign_in(fx: &Fixture, person: &Person) -> Entry {
    enter(&fx.state, person).await.unwrap()
}

/// The account of an entry that admits, panicking on any other entry.
fn opened(entry: Entry) -> Account {
    let Entry::Account(account) = entry else {
        panic!("the sign-in should open an account");
    };
    account
}

/// How many accounts the store holds.
async fn accounts(fx: &Fixture) -> usize {
    fx.state.meta.list_accounts(1000).await.unwrap().len()
}

/// The handles of the members of a team.
async fn team_handles(fx: &Fixture, team: &Team) -> Vec<String> {
    fx.state
        .meta
        .list_team_members(team.id)
        .await
        .unwrap()
        .into_iter()
        .map(|(handle, _)| handle)
        .collect()
}

/// An organization `acme` owned by `owner`, with the teams `research` and `staff`.
async fn acme(fx: &Fixture, owner: EntityId) -> (EntityId, Team, Team) {
    let org = fx
        .state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), owner)
        .await
        .unwrap()
        .id;
    let research = fx.state.meta.create_team(org, "research").await.unwrap();
    let staff = fx.state.meta.create_team(org, "staff").await.unwrap();
    (org, research, staff)
}

#[test]
fn a_name_keeps_its_usable_characters_and_falls_back_to_user() {
    let cases = [
        (person("s", Some("Ada.Lovelace"), None, &[]), "ada-lovelace"),
        (person("s", Some("  Ada  "), None, &[]), "ada"),
        (person("s", Some("Zoë"), None, &[]), "zo"),
        (person("s", None, Some("tanaka@example.org"), &[]), "tanaka"),
        (person("s", Some("田中"), Some("x@example.org"), &[]), "x"),
        (person("s", Some("!!!"), None, &[]), "user"),
        (person("s", Some("deleted-user-7"), None, &[]), "user"),
        (person("s", None, None, &[]), "user"),
    ];
    for (person, expected) in cases {
        assert_eq!(base_handle(&person), expected);
    }
}

#[test]
fn a_long_name_is_cut_and_its_suffixes_stay_within_the_limit() {
    let long = "a".repeat(60);
    let base = base_handle(&person("s", Some(&long), None, &[]));
    assert_eq!(base.len(), 39);
    let tried = candidates(&base);
    assert_eq!(tried.len(), 50);
    assert_eq!(tried[1], format!("{}-2", "a".repeat(37)));
    assert_eq!(tried[49], format!("{}-50", "a".repeat(36)));
    assert!(tried.iter().all(|handle| handle.len() <= 39));
}

#[test]
fn a_short_name_skips_the_handles_that_are_refused() {
    let usable: Vec<String> = candidates("a")
        .into_iter()
        .filter_map(|handle| validate_handle(&handle).ok())
        .take(2)
        .collect();
    assert_eq!(usable, ["a-2", "a-3"]);
}

#[tokio::test]
async fn a_first_sign_in_creates_one_account_and_later_ones_reuse_it() {
    let fx = world(CREATE).await;
    let grace = person("sub-1", Some("grace"), Some("grace@example.org"), &[]);
    let first = opened(sign_in(&fx, &grace).await);
    assert_eq!(first.handle, "grace");
    assert_eq!(first.password_hash, "");
    assert!(!first.instance_admin);
    assert_eq!(first.state, AccountState::Active);
    let again = opened(sign_in(&fx, &grace).await);
    assert_eq!(again.id, first.id);
    assert_eq!(accounts(&fx).await, 1);
    let identity = fx.state.meta.get_identity(ISSUER, "sub-1").await.unwrap();
    assert!(identity.unwrap().last_used_at.is_some());
}

#[tokio::test]
async fn existing_mode_refuses_people_without_a_linked_account() {
    let fx = world("").await;
    assert!(matches!(
        sign_in(&fx, &named("grace")).await,
        Entry::NoAccount
    ));
    assert_eq!(accounts(&fx).await, 0);
}

#[tokio::test]
async fn an_account_with_the_same_handle_or_email_is_never_entered() {
    let fx = world(CREATE).await;
    let ada = make_account(&fx, "ada", "ada@example.org").await;
    let by_name = opened(sign_in(&fx, &named("ada")).await);
    assert_eq!(by_name.handle, "ada-2");
    let by_email =
        opened(sign_in(&fx, &person("sub-mail", None, Some("ada@example.org"), &[])).await);
    assert_eq!(by_email.handle, "ada-3");
    assert_ne!(by_email.id, ada.id);
    assert_eq!(
        fx.state.meta.list_identities(ada.id).await.unwrap().len(),
        0
    );
}

#[tokio::test]
async fn an_account_with_the_same_email_is_not_found_in_existing_mode() {
    let fx = world("").await;
    make_account(&fx, "ada", "ada@example.org").await;
    let stranger = person("sub-mail", None, Some("ada@example.org"), &[]);
    assert!(matches!(sign_in(&fx, &stranger).await, Entry::NoAccount));
}

#[tokio::test]
async fn a_handle_held_by_an_organization_is_not_taken() {
    let fx = world(CREATE).await;
    let owner = make_account(&fx, "owen", "owen@example.org").await;
    fx.state
        .meta
        .create_org("acme", OrgProfile::named("Acme"), owner.id)
        .await
        .unwrap();
    let got = opened(sign_in(&fx, &named("acme")).await);
    assert_eq!(got.handle, "acme-2");
}

#[tokio::test]
async fn a_pseudonym_of_an_erased_account_is_never_claimed() {
    let fx = world(CREATE).await;
    let got = opened(sign_in(&fx, &named("deleted-user-7")).await);
    assert_eq!(got.handle, "user");
}

#[tokio::test]
async fn names_without_usable_characters_get_user_and_then_numbers() {
    let fx = world(CREATE).await;
    let symbols = opened(sign_in(&fx, &named("!!!")).await);
    let unicode = opened(sign_in(&fx, &named("田中")).await);
    assert_eq!(symbols.handle, "user");
    assert_eq!(unicode.handle, "user-2");
}

#[tokio::test]
async fn a_very_long_name_becomes_a_handle_of_the_longest_size() {
    let fx = world(CREATE).await;
    let got = opened(sign_in(&fx, &named(&"a".repeat(60))).await);
    assert_eq!(got.handle, "a".repeat(39));
}

#[tokio::test]
async fn sixty_people_with_one_name_get_fifty_handles_and_then_an_error() {
    let fx = world(CREATE).await;
    let mut results = Vec::new();
    for n in 0..60 {
        let same = person(&format!("sub-{n}"), Some("pat"), None, &[]);
        results.push(enter(&fx.state, &same).await);
    }
    let opened_count = results
        .iter()
        .filter(|result| matches!(result, Ok(Entry::Account(_))))
        .count();
    assert_eq!(opened_count, 50);
    assert!(results[50..]
        .iter()
        .all(|result| matches!(result, Err(MetaError::Invalid(_)))));
    assert_eq!(accounts(&fx).await, 50);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_first_sign_ins_at_the_same_moment_make_one_account() {
    let fx = world(CREATE).await;
    for round in 0..5 {
        let kim = named(&format!("kim{round}"));
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let state = fx.state.clone();
            let kim = kim.clone();
            tasks.push(tokio::spawn(async move { enter(&state, &kim).await }));
        }
        let mut ids = Vec::new();
        for task in tasks {
            ids.push(opened(task.await.unwrap().unwrap()).id);
        }
        assert_eq!(ids[0], ids[1]);
    }
    assert_eq!(accounts(&fx).await, 5);
}

#[tokio::test]
async fn linking_opens_the_account_once_and_refuses_a_second_identity() {
    let fx = world("").await;
    let ada = make_account(&fx, "ada", "ada@example.org").await;
    let bob = make_account(&fx, "bob", "bob@example.org").await;
    let sso = named("ada-sso");
    assert!(link(&fx.state, &ada, &sso).await.unwrap());
    let entered = opened(sign_in(&fx, &sso).await);
    assert_eq!(entered.id, ada.id);
    assert!(!link(&fx.state, &ada, &named("other")).await.unwrap());
    assert!(!link(&fx.state, &bob, &sso).await.unwrap());
    assert_eq!(audit_count(&fx, "identity.link").await, 1);
}

#[tokio::test]
async fn unlinking_keeps_the_only_sign_in_of_an_account_without_a_password() {
    let fx = world(CREATE).await;
    let grace = opened(sign_in(&fx, &named("grace")).await);
    assert_eq!(
        unlink(&fx.state, &grace, ISSUER).await.unwrap(),
        Unlinked::OnlySignIn
    );
    let ada = make_account(&fx, "ada", "ada@example.org").await;
    assert!(link(&fx.state, &ada, &named("ada-sso")).await.unwrap());
    assert_eq!(
        unlink(&fx.state, &ada, ISSUER).await.unwrap(),
        Unlinked::Removed
    );
    assert_eq!(
        unlink(&fx.state, &ada, ISSUER).await.unwrap(),
        Unlinked::NotLinked
    );
    assert_eq!(audit_count(&fx, "identity.unlink").await, 1);
}

#[tokio::test]
async fn an_erased_account_loses_its_identity_and_opens_nothing() {
    let fx = world("").await;
    let ada = make_account(&fx, "ada", "ada@example.org").await;
    let sso = named("ada-sso");
    assert!(link(&fx.state, &ada, &sso).await.unwrap());
    let at = timestamp::now_rfc3339();
    fx.state.meta.erase_account(ada.id, &at).await.unwrap();
    assert!(matches!(sign_in(&fx, &sso).await, Entry::NoAccount));
}

#[test]
fn only_an_active_account_may_sign_in() {
    let mut account = Account {
        id: EntityId::generate(IdKind::Account),
        handle: "ada".to_owned(),
        display_name: "Ada".to_owned(),
        email: String::new(),
        password_hash: String::new(),
        instance_admin: false,
        state: AccountState::Active,
        created_at: timestamp::now_rfc3339(),
    };
    assert!(matches!(entry_for(account.clone()), Entry::Account(_)));
    account.state = AccountState::Suspended;
    assert!(matches!(entry_for(account.clone()), Entry::Closed));
    account.state = AccountState::Erased;
    assert!(matches!(entry_for(account), Entry::Closed));
}

#[tokio::test]
async fn groups_join_and_leave_the_teams_they_stand_for() {
    let fx = world(GROUPS).await;
    let owen = make_account(&fx, "owen", "owen@example.org").await;
    let (org, research, staff) = acme(&fx, owen.id).await;
    let joined = person("sub-grace", Some("grace"), None, &["ML people", "Ghosts"]);
    opened(sign_in(&fx, &joined).await);
    assert_eq!(team_handles(&fx, &research).await, ["grace"]);
    let left = person("sub-grace", Some("grace"), None, &["Staff"]);
    opened(sign_in(&fx, &left).await);
    assert_eq!(team_handles(&fx, &research).await.len(), 0);
    assert_eq!(team_handles(&fx, &staff).await, ["grace"]);
    let members = fx.state.meta.list_members(org).await.unwrap();
    assert!(members.iter().any(|member| member.handle == "grace"));
    assert_eq!(audit_count(&fx, "teams.sync").await, 2);
}

#[tokio::test]
async fn a_membership_that_somebody_made_by_hand_stays() {
    let fx = world(GROUPS).await;
    let owen = make_account(&fx, "owen", "owen@example.org").await;
    let (org, research, _) = acme(&fx, owen.id).await;
    let grace = make_account(&fx, "grace", "grace@example.org").await;
    fx.state
        .meta
        .invite(
            org,
            grace.id,
            OrgRole::Member,
            owen.id,
            &timestamp::now_rfc3339(),
        )
        .await
        .unwrap();
    fx.state
        .meta
        .accept_invitation(org, grace.id)
        .await
        .unwrap();
    fx.state
        .meta
        .add_team_member(research.id, grace.id)
        .await
        .unwrap();
    let sso = person("sub-grace", Some("grace"), None, &["Staff"]);
    assert!(link(&fx.state, &grace, &sso).await.unwrap());
    opened(sign_in(&fx, &sso).await);
    assert_eq!(team_handles(&fx, &research).await, ["grace"]);
}

#[tokio::test]
async fn without_a_groups_claim_the_memberships_are_not_touched() {
    let fx = world(CREATE).await;
    let owen = make_account(&fx, "owen", "owen@example.org").await;
    let (_, research, _) = acme(&fx, owen.id).await;
    let grace = make_account(&fx, "grace", "grace@example.org").await;
    let wanted = MappedTeam {
        org: "acme".to_owned(),
        team: "research".to_owned(),
    };
    fx.state.meta.sync_teams(grace.id, &[wanted]).await.unwrap();
    let sso = person("sub-grace", Some("grace"), None, &[]);
    assert!(link(&fx.state, &grace, &sso).await.unwrap());
    opened(sign_in(&fx, &sso).await);
    assert_eq!(team_handles(&fx, &research).await, ["grace"]);
    assert_eq!(audit_count(&fx, "teams.sync").await, 0);
}

#[tokio::test]
async fn audit_events_hold_no_email_and_no_subject() {
    let fx = world(GROUPS).await;
    let owen = make_account(&fx, "owen", "owen@example.org").await;
    acme(&fx, owen.id).await;
    let secret = person(
        "subject-secret-42",
        Some("grace"),
        Some("grace-private@example.org"),
        &["ML people"],
    );
    opened(sign_in(&fx, &secret).await);
    let ada = make_account(&fx, "ada", "ada@example.org").await;
    assert!(link(&fx.state, &ada, &named("ada-sso")).await.unwrap());
    let events = fx.state.meta.list_audit(500).await.unwrap();
    assert!(events.iter().any(|event| event.action == "account.create"));
    assert!(events.iter().any(|event| event.action == "teams.sync"));
    for event in &events {
        for text in [&event.actor, &event.target, &event.detail] {
            assert!(!text.contains("grace-private@example.org"), "{text}");
            assert!(!text.contains("subject-secret-42"), "{text}");
        }
    }
}
