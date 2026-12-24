// SPDX-License-Identifier: Apache-2.0
//! Tests for organizations, members, invitations, teams and repository access, against the mock.
//! The mock account is `alice`, the owner of every organization she creates.

use kipu_core::wire_orgs::UpdateOrgRequest;

use crate::mock_fixtures::{assert_problem, Fixture};
use crate::{AccessKind, Client, ClientConfig};

/// A fixture with the organization `acme` created by `alice`.
async fn acme() -> Fixture {
    let fx = Fixture::new().await;
    fx.client()
        .create_org("acme", Some("Acme Labs"))
        .await
        .expect("create");
    fx
}

fn anonymous(fx: &Fixture) -> Client {
    Client::new(ClientConfig {
        endpoint: fx.mock.endpoint().to_owned(),
        token: None,
        cache_dir: fx.cache.path().to_path_buf(),
    })
    .expect("client")
}

#[tokio::test]
async fn creating_an_organization_makes_the_caller_its_owner() {
    let fx = Fixture::new().await;
    let org = fx.client().create_org("acme", None).await.expect("create");
    assert_eq!(org.handle, "acme");
    assert_eq!(org.display_name.as_deref(), Some("acme"));
    assert_eq!(org.role.as_deref(), Some("owner"));
    let listed = fx.client().list_orgs().await.expect("list");
    assert_eq!(listed.orgs.len(), 1);
    assert_eq!(listed.orgs[0].handle, "acme");
}

#[tokio::test]
async fn a_handle_that_is_already_used_is_name_taken() {
    let fx = acme().await;
    let err = fx.client().create_org("acme", None).await.unwrap_err();
    assert_problem(err, 409, "name-taken");
}

#[tokio::test]
async fn a_reserved_handle_is_invalid() {
    let fx = Fixture::new().await;
    let err = fx.client().create_org("api", None).await.unwrap_err();
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn an_unknown_organization_is_not_found() {
    let fx = Fixture::new().await;
    let err = fx.client().get_org("nobody").await.unwrap_err();
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn the_profile_changes_and_a_bad_website_is_refused() {
    let fx = acme().await;
    let client = fx.client();
    let change = UpdateOrgRequest {
        description: Some("Model makers".to_owned()),
        website: Some("https://acme.example.internal".to_owned()),
        ..UpdateOrgRequest::default()
    };
    let updated = client.update_org("acme", &change).await.expect("update");
    assert_eq!(updated.description.as_deref(), Some("Model makers"));
    assert_eq!(
        updated.website.as_deref(),
        Some("https://acme.example.internal")
    );
    let bad = UpdateOrgRequest {
        website: Some("ftp://acme.example.internal".to_owned()),
        ..UpdateOrgRequest::default()
    };
    let err = client.update_org("acme", &bad).await.unwrap_err();
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn organization_routes_need_a_token() {
    let fx = acme().await;
    let err = anonymous(&fx).list_orgs().await.unwrap_err();
    assert_problem(err, 401, "unauthenticated");
}

#[tokio::test]
async fn the_owner_is_the_only_member_and_the_last_owner_cannot_leave() {
    let fx = acme().await;
    let client = fx.client();
    let members = client.org_members("acme").await.expect("members");
    assert_eq!(members.members.len(), 1);
    assert_eq!(members.members[0].role.as_deref(), Some("owner"));
    let err = client.remove_member("acme", "alice").await.unwrap_err();
    assert_problem(err, 409, "name-taken");
    let err = client
        .set_member_role("acme", "alice", "maintainer")
        .await
        .unwrap_err();
    assert_problem(err, 409, "name-taken");
}

#[tokio::test]
async fn an_invitation_lists_until_it_is_withdrawn() {
    let fx = acme().await;
    let client = fx.client();
    let invited = client
        .invite("acme", "bob", "maintainer")
        .await
        .expect("invite");
    assert_eq!(
        (invited.handle.as_str(), invited.role.as_str()),
        ("bob", "maintainer")
    );
    let open = client.org_invitations("acme").await.expect("list");
    assert_eq!(open.invitations.len(), 1);
    assert_eq!(open.invitations[0].invited_by, "alice");
    client
        .withdraw_invitation("acme", "bob")
        .await
        .expect("withdraw");
    let open = client.org_invitations("acme").await.expect("list");
    assert_eq!(open.invitations.len(), 0);
}

#[tokio::test]
async fn inviting_an_unknown_or_existing_account_is_refused() {
    let fx = acme().await;
    let client = fx.client();
    let err = client.invite("acme", "zed", "member").await.unwrap_err();
    assert_problem(err, 404, "not-found");
    let err = client.invite("acme", "alice", "member").await.unwrap_err();
    assert_problem(err, 409, "name-taken");
    let err = client.invite("acme", "bob", "boss").await.unwrap_err();
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn accepting_or_declining_without_an_invitation_is_not_found() {
    let fx = acme().await;
    let client = fx.client();
    let mine = client.my_invitations().await.expect("list");
    assert_eq!(mine.invitations.len(), 0);
    let err = client.accept_invitation("acme").await.unwrap_err();
    assert_problem(err, 404, "not-found");
    let err = client.decline_invitation("acme").await.unwrap_err();
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn a_team_is_created_listed_and_deleted() {
    let fx = acme().await;
    let client = fx.client();
    let team = client.create_team("acme", "core-1").await.expect("create");
    assert_eq!((team.name.as_str(), team.members), ("core-1", 0));
    let err = client.create_team("acme", "core-1").await.unwrap_err();
    assert_problem(err, 409, "name-taken");
    let err = client.create_team("acme", "Core").await.unwrap_err();
    assert_problem(err, 400, "invalid-request");
    let listed = client.list_teams("acme").await.expect("list");
    assert_eq!(listed.teams.len(), 1);
    client.delete_team("acme", "core-1").await.expect("delete");
    let err = client.delete_team("acme", "core-1").await.unwrap_err();
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn team_membership_follows_organization_membership() {
    let fx = acme().await;
    let client = fx.client();
    client.create_team("acme", "core").await.expect("create");
    client
        .add_team_member("acme", "core", "alice")
        .await
        .expect("add");
    let members = client.team_members("acme", "core").await.expect("members");
    assert_eq!(members.members.len(), 1);
    assert_eq!(members.members[0].role, None);
    client
        .remove_team_member("acme", "core", "alice")
        .await
        .expect("remove");
    let err = client
        .add_team_member("acme", "core", "bob")
        .await
        .unwrap_err();
    assert_problem(err, 404, "not-found");
    let err = client
        .add_team_member("acme", "missing", "alice")
        .await
        .unwrap_err();
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn an_account_gets_a_repository_role_and_loses_it_on_revoke() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("alice", "model", None)
        .await
        .expect("create");
    client
        .grant_access("alice", "model", (AccessKind::Account, "bob"), "read")
        .await
        .expect("grant");
    let access = client.model_access("alice", "model").await.expect("list");
    assert_eq!(access.access.len(), 1);
    assert_eq!(
        (
            access.access[0].kind.as_str(),
            access.access[0].role.as_str()
        ),
        ("account", "read")
    );
    client
        .revoke_access("alice", "model", (AccessKind::Account, "bob"))
        .await
        .expect("revoke");
    let err = client
        .revoke_access("alice", "model", (AccessKind::Account, "bob"))
        .await
        .unwrap_err();
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn a_team_of_the_owning_organization_can_be_granted_access() {
    let fx = acme().await;
    let client = fx.client();
    client.create_team("acme", "core").await.expect("team");
    client
        .create_model("acme", "site", None)
        .await
        .expect("create");
    client
        .grant_access("acme", "site", (AccessKind::Team, "core"), "write")
        .await
        .expect("grant");
    let access = client.model_access("acme", "site").await.expect("list");
    assert_eq!(access.access[0].kind, "team");
    assert_eq!(access.access[0].name, "core");
    let err = client
        .grant_access("alice", "model", (AccessKind::Team, "core"), "read")
        .await
        .unwrap_err();
    assert_problem(err, 404, "not-found");
}

#[tokio::test]
async fn access_to_an_unknown_account_or_a_bad_role_is_refused() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("alice", "model", None)
        .await
        .expect("create");
    let err = client
        .grant_access("alice", "model", (AccessKind::Account, "zed"), "read")
        .await
        .unwrap_err();
    assert_problem(err, 404, "not-found");
    let err = client
        .grant_access("alice", "model", (AccessKind::Account, "bob"), "owner")
        .await
        .unwrap_err();
    assert_problem(err, 400, "invalid-request");
}

#[tokio::test]
async fn access_to_a_repository_of_another_namespace_is_forbidden() {
    let fx = Fixture::new().await;
    let client = fx.client();
    client
        .create_model("bob", "model", None)
        .await
        .expect("create");
    let err = client.model_access("bob", "model").await.unwrap_err();
    assert_problem(err, 403, "forbidden");
    let err = client
        .grant_access("bob", "model", (AccessKind::Account, "carol"), "read")
        .await
        .unwrap_err();
    assert_problem(err, 403, "forbidden");
}

#[tokio::test]
async fn an_organization_with_models_cannot_be_deleted_until_they_are_gone() {
    let fx = acme().await;
    let client = fx.client();
    client
        .create_model("acme", "site", None)
        .await
        .expect("create");
    let err = client.delete_org("acme").await.unwrap_err();
    assert_problem(err, 409, "name-taken");
    let empty = client.create_org("empty", None).await.expect("create");
    assert_eq!(empty.handle, "empty");
    client.delete_org("empty").await.expect("delete");
    let err = client.get_org("empty").await.unwrap_err();
    assert_problem(err, 404, "not-found");
}
