// SPDX-License-Identifier: Apache-2.0
//! The authorization matrix for organizations. Each table row is one route, and each column is an
//! actor with the status the contract gives it. Every (row, actor) pair runs on a server of its own,
//! so no case can see what another case changed. After all pairs have run, the test lists every pair
//! whose status differs from the table, with the route, the actor, and the expected and actual
//! status.

use std::collections::BTreeMap;
use std::future::Future;

use axum::http::StatusCode;
use futures::StreamExt;
use kipu_core::{timestamp, EntityId, OrgRole};
use kipu_meta::{NewAccount, OrgProfile};
use serde_json::{json, Value};

use crate::access_tests::{create_in, download, join, push_to, put_access, FULL};
use crate::auth_tests::{account_id, make_token};
use crate::password::hash_password;
use crate::tests::{complete_setup, fixture, Fixture, PASSWORD};
use crate::transfer_tests::{api, call, commit_body, manifest, FAR_FUTURE};

/// Who sends a request: `None` is an anonymous caller, otherwise the handle of a signed-in account.
type Actor = Option<&'static str>;

/// Accounts that every case creates. `ada` is the instance administrator and is set up first.
const PEOPLE: [&str; 12] = [
    "carol", "ivy", "mike", "mona", "olive", "cora", "tara", "tess", "newbie", "rita", "wes",
    "radin",
];

/// Message data for the commit probe; it is not uploaded in the setup, so the commit needs the blob.
const COMMIT_DATA: &[u8] = b"two";

/// One route and the status it must answer for each actor of [`JSON_ACTORS`], in the same order.
#[derive(Clone)]
struct Row {
    method: &'static str,
    path: &'static str,
    body: Option<Value>,
    expect: [u16; 7],
}

fn row(method: &'static str, path: &'static str, body: Option<Value>, expect: [u16; 7]) -> Row {
    Row {
        method,
        path,
        body,
        expect,
    }
}

/// The actors of the JSON tables: anonymous, a stranger, an invited account that has not accepted,
/// a plain member, a maintainer, an owner, and the instance administrator who is in no team.
const JSON_ACTORS: [(&str, Actor); 7] = [
    ("anonymous", None),
    ("stranger", Some("carol")),
    ("invited", Some("ivy")),
    ("member", Some("mike")),
    ("maintainer", Some("mona")),
    ("owner", Some("olive")),
    ("instance administrator", Some("ada")),
];

/// The actors of the repository table, one per column of [`REPO_ROWS`].
const REPO_ACTORS: [(&str, Actor); 8] = [
    ("anonymous", None),
    ("stranger", Some("carol")),
    ("plain member", Some("mike")),
    ("member with read through a team", Some("rita")),
    ("member with write by direct grant", Some("wes")),
    ("repository admin by grant", Some("radin")),
    ("maintainer without a grant", Some("mona")),
    ("organization owner", Some("olive")),
];

/// A probe of the private repository `acme/m`.
#[derive(Clone, Copy)]
enum Probe {
    Get,
    Tree,
    Resolve,
    Commit,
    Patch,
    Delete,
}

impl Probe {
    /// The request line that the probe sends, for messages.
    fn request(self) -> &'static str {
        match self {
            Self::Get => "GET /api/v1/models/acme/m",
            Self::Tree => "GET /api/v1/models/acme/m/tree/main",
            Self::Resolve => "GET /models/acme/m/resolve/main/f",
            Self::Commit => "POST /api/v1/models/acme/m/commit",
            Self::Patch => "PATCH /api/v1/models/acme/m",
            Self::Delete => "DELETE /api/v1/models/acme/m",
        }
    }
}

/// The statuses of [`REPO_ACTORS`] for each probe.
const REPO_ROWS: [(Probe, [u16; 8]); 6] = [
    (Probe::Get, [404, 404, 404, 200, 200, 200, 404, 200]),
    (Probe::Tree, [404, 404, 404, 200, 200, 200, 404, 200]),
    (Probe::Resolve, [404, 404, 404, 200, 200, 200, 404, 200]),
    (Probe::Commit, [404, 404, 404, 403, 201, 201, 404, 201]),
    (Probe::Patch, [404, 404, 404, 403, 403, 200, 404, 200]),
    (Probe::Delete, [404, 404, 404, 403, 403, 200, 404, 200]),
];

/// A server with the instance administrator, the organization `acme`, and the accounts of
/// [`PEOPLE`] with their tokens.
struct Cast {
    fx: Fixture,
    ids: BTreeMap<&'static str, EntityId>,
    tokens: BTreeMap<&'static str, String>,
}

impl Cast {
    /// Set up a fresh server with the contract's starting state for `acme`.
    async fn build(hash: &str) -> Self {
        let fx = fixture().await;
        complete_setup(&fx, "ada", PASSWORD).await;
        let mut cast = Self {
            fx,
            ids: BTreeMap::new(),
            tokens: BTreeMap::new(),
        };
        let ada = account_id(&cast.fx, "ada").await;
        cast.remember("ada", ada).await;
        for handle in PEOPLE {
            let id = create_account(&cast.fx, handle, hash).await;
            cast.remember(handle, id).await;
        }
        cast.arrange().await;
        cast
    }

    /// Record the id of `handle` and a token with every test scope for it.
    async fn remember(&mut self, handle: &'static str, id: EntityId) {
        let token = make_token(&self.fx, &id.to_string(), &FULL, FAR_FUTURE).await;
        self.ids.insert(handle, id);
        self.tokens.insert(handle, token);
    }

    fn id(&self, handle: &str) -> EntityId {
        self.ids[handle]
    }

    fn token(&self, handle: &str) -> String {
        self.tokens[handle].clone()
    }

    /// The starting state: `olive` owns `acme` with `cora` as a second owner, `mona` maintains it,
    /// `mike`, `tara`, `tess`, `rita`, `wes` and `radin` are plain members, and `ivy` is invited.
    /// `acme/m` is private, has one file, and carries a read grant for `tara`, a write grant for
    /// `wes` and an admin grant for `radin`. `rita` reads it through `readers`. `mike` and `tara`
    /// are on `core`.
    async fn arrange(&self) {
        let fx = &self.fx;
        let olive = self.id("olive");
        fx.state
            .meta
            .create_org("acme", OrgProfile::named("Acme"), olive)
            .await
            .unwrap();
        join(fx, "acme", self.id("cora"), OrgRole::Owner, olive).await;
        join(fx, "acme", self.id("mona"), OrgRole::Maintainer, olive).await;
        for handle in ["mike", "tara", "tess", "rita", "wes", "radin"] {
            join(fx, "acme", self.id(handle), OrgRole::Member, olive).await;
        }
        self.invite_only("ivy").await;
        self.arrange_repository().await;
        self.arrange_teams().await;
    }

    /// Invite `handle` to `acme` as a member without accepting, as the store does at first.
    async fn invite_only(&self, handle: &str) {
        let org = self.fx.state.meta.get_org("acme").await.unwrap().unwrap();
        let by = self.id("olive");
        let now = timestamp::now_rfc3339();
        self.fx
            .state
            .meta
            .invite(org.id, self.id(handle), OrgRole::Member, by, &now)
            .await
            .unwrap();
    }

    /// Create `acme/m` with one file, and its grants.
    async fn arrange_repository(&self) {
        let token = self.token("olive");
        let olive = self.id("olive");
        assert_eq!(
            create_in(&self.fx, &token, "acme", "m", "private").await,
            StatusCode::CREATED
        );
        let data: &[u8] = b"one";
        assert_eq!(
            push_to(&self.fx, &token, olive, ("acme", "m"), data).await,
            StatusCode::CREATED
        );
        for (subject, role) in [("tara", "read"), ("wes", "write"), ("radin", "admin")] {
            let (status, _) =
                put_access(&self.fx, &token, ("acme", "m"), ("account", subject), role).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "grant {role} to {subject}");
        }
        let created = self
            .owner_api(
                "POST",
                "/api/v1/orgs/acme/teams",
                Some(json!({"name": "readers"})),
            )
            .await;
        assert_eq!(created, 201, "setup create team readers");
        let (status, _) =
            put_access(&self.fx, &token, ("acme", "m"), ("team", "readers"), "read").await;
        assert_eq!(status, StatusCode::NO_CONTENT, "grant read to readers");
    }

    /// Create the teams `core` and `readers` and fill them.
    async fn arrange_teams(&self) {
        let steps = [
            (
                "POST",
                "/api/v1/orgs/acme/teams",
                Some(json!({"name": "core"})),
                201,
            ),
            (
                "PUT",
                "/api/v1/orgs/acme/teams/core/members/mike",
                None,
                204,
            ),
            (
                "PUT",
                "/api/v1/orgs/acme/teams/core/members/tara",
                None,
                204,
            ),
            (
                "PUT",
                "/api/v1/orgs/acme/teams/readers/members/rita",
                None,
                204,
            ),
        ];
        for (method, path, body, want) in steps {
            let got = self.owner_api(method, path, body).await;
            assert_eq!(got, want, "setup {method} {path}");
        }
    }

    /// Send a request as `olive` and return its status.
    async fn owner_api(&self, method: &str, path: &str, body: Option<Value>) -> u16 {
        let token = self.token("olive");
        let (status, _) = call(&self.fx, api(method, path, Some(&token), body.as_ref())).await;
        status.as_u16()
    }
}

/// Create an ordinary account `handle` with the shared password hash and return its id.
async fn create_account(fx: &Fixture, handle: &str, hash: &str) -> EntityId {
    let new = NewAccount {
        handle: handle.to_owned(),
        display_name: handle.to_owned(),
        email: format!("{handle}@example.org"),
        password_hash: hash.to_owned(),
        instance_admin: false,
    };
    fx.state.meta.create_account(new).await.unwrap().id
}

/// Rows about organizations and their members, invitations, and the organization's own repository
/// access routes.
fn org_rows() -> Vec<Row> {
    vec![
        row(
            "GET",
            "/api/v1/orgs",
            None,
            [401, 200, 200, 200, 200, 200, 200],
        ),
        row(
            "POST",
            "/api/v1/orgs",
            Some(json!({"handle": "newco", "display_name": "New Co"})),
            [401, 403, 403, 403, 403, 403, 201],
        ),
        row(
            "GET",
            "/api/v1/orgs/acme",
            None,
            [200, 200, 200, 200, 200, 200, 200],
        ),
        row(
            "PATCH",
            "/api/v1/orgs/acme",
            Some(json!({"display_name": "Acme Two"})),
            [401, 403, 403, 403, 403, 200, 200],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme",
            None,
            [401, 403, 403, 403, 403, 409, 409],
        ),
        row(
            "GET",
            "/api/v1/orgs/acme/members",
            None,
            [401, 403, 403, 200, 200, 200, 200],
        ),
    ]
}

/// Rows about changing and removing members and about invitations.
fn member_rows() -> Vec<Row> {
    vec![
        row(
            "PUT",
            "/api/v1/orgs/acme/members/tara",
            Some(json!({"role": "maintainer"})),
            [401, 403, 403, 403, 204, 204, 204],
        ),
        row(
            "PUT",
            "/api/v1/orgs/acme/members/cora",
            Some(json!({"role": "member"})),
            [401, 403, 403, 403, 403, 204, 204],
        ),
        row(
            "PUT",
            "/api/v1/orgs/acme/members/tara",
            Some(json!({"role": "owner"})),
            [401, 403, 403, 403, 403, 204, 204],
        ),
        row(
            "PUT",
            "/api/v1/orgs/acme/members/newbie",
            Some(json!({"role": "member"})),
            [401, 403, 403, 403, 404, 404, 404],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme/members/tara",
            None,
            [401, 403, 403, 403, 204, 204, 204],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme/members/mike",
            None,
            [401, 403, 403, 204, 204, 204, 204],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme/members/cora",
            None,
            [401, 403, 403, 403, 403, 204, 204],
        ),
    ]
}

/// Rows about inviting, withdrawing an invitation, and accepting one.
fn invitation_rows() -> Vec<Row> {
    vec![
        row(
            "GET",
            "/api/v1/orgs/acme/invitations",
            None,
            [401, 403, 403, 403, 200, 200, 200],
        ),
        row(
            "POST",
            "/api/v1/orgs/acme/invitations",
            Some(json!({"handle": "newbie", "role": "member"})),
            [401, 403, 403, 403, 201, 201, 201],
        ),
        row(
            "POST",
            "/api/v1/orgs/acme/invitations",
            Some(json!({"handle": "newbie", "role": "owner"})),
            [401, 403, 403, 403, 403, 201, 201],
        ),
        row(
            "POST",
            "/api/v1/orgs/acme/invitations",
            Some(json!({"handle": "ghost", "role": "member"})),
            [401, 403, 403, 403, 404, 404, 404],
        ),
        row(
            "POST",
            "/api/v1/orgs/acme/invitations",
            Some(json!({"handle": "mike", "role": "member"})),
            [401, 403, 403, 403, 409, 409, 409],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme/invitations/ivy",
            None,
            [401, 403, 204, 403, 204, 204, 204],
        ),
        row(
            "GET",
            "/api/v1/invitations",
            None,
            [401, 200, 200, 200, 200, 200, 200],
        ),
        row(
            "POST",
            "/api/v1/invitations/acme/accept",
            None,
            [401, 404, 200, 404, 404, 404, 404],
        ),
    ]
}

/// Rows about teams and their members.
fn team_rows() -> Vec<Row> {
    vec![
        row(
            "GET",
            "/api/v1/orgs/acme/teams",
            None,
            [401, 403, 403, 200, 200, 200, 200],
        ),
        row(
            "POST",
            "/api/v1/orgs/acme/teams",
            Some(json!({"name": "newteam"})),
            [401, 403, 403, 403, 201, 201, 201],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme/teams/core",
            None,
            [401, 403, 403, 403, 204, 204, 204],
        ),
        row(
            "GET",
            "/api/v1/orgs/acme/teams/core/members",
            None,
            [401, 403, 403, 200, 200, 200, 200],
        ),
        row(
            "PUT",
            "/api/v1/orgs/acme/teams/core/members/tess",
            None,
            [401, 403, 403, 403, 204, 204, 204],
        ),
        row(
            "DELETE",
            "/api/v1/orgs/acme/teams/core/members/tara",
            None,
            [401, 403, 403, 403, 204, 204, 204],
        ),
        // The plain member is mike, who may leave a team without the right to manage it.
        row(
            "DELETE",
            "/api/v1/orgs/acme/teams/core/members/mike",
            None,
            [401, 403, 403, 204, 204, 204, 204],
        ),
    ]
}

/// Rows about the access list of the private repository `acme/m`. A caller who cannot see the
/// repository gets 404, and only the owner and the instance administrator may change it.
fn access_rows() -> Vec<Row> {
    vec![
        row(
            "GET",
            "/api/v1/models/acme/m/access",
            None,
            [404, 404, 404, 404, 404, 200, 200],
        ),
        row(
            "PUT",
            "/api/v1/models/acme/m/access/account/tara",
            Some(json!({"role": "write"})),
            [404, 404, 404, 404, 404, 204, 204],
        ),
        row(
            "DELETE",
            "/api/v1/models/acme/m/access/account/tara",
            None,
            [404, 404, 404, 404, 404, 204, 204],
        ),
    ]
}

/// Send one row's request as `actor` on a fresh server and return the status.
async fn json_case(hash: &str, row: &Row, actor: Actor) -> u16 {
    let cast = Cast::build(hash).await;
    let token = actor.map(|handle| cast.token(handle));
    let request = api(row.method, row.path, token.as_deref(), row.body.as_ref());
    let (status, _) = call(&cast.fx, request).await;
    status.as_u16()
}

/// Run the cases on several threads, since each one starts its own server, and fail with every
/// mismatch they report.
async fn assert_none_differ<F>(cases: Vec<F>)
where
    F: Future<Output = Option<String>> + Send + 'static,
{
    let mismatches: Vec<String> = futures::stream::iter(cases)
        .map(tokio::spawn)
        .buffered(8)
        .filter_map(|done| async move { done.expect("a case panicked") })
        .collect()
        .await;
    assert!(
        mismatches.is_empty(),
        "{} pairs differ from the contract:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

/// Every JSON row against every actor, each on its own server.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_organization_route_answers_each_actor_as_the_contract_says() {
    let hash = hash_password(PASSWORD).unwrap();
    let rows: Vec<Row> = org_rows()
        .into_iter()
        .chain(member_rows())
        .chain(invitation_rows())
        .chain(team_rows())
        .chain(access_rows())
        .collect();
    let mut cases = Vec::new();
    for row in rows {
        for (index, (label, actor)) in JSON_ACTORS.into_iter().enumerate() {
            let (hash, row, want) = (hash.clone(), row.clone(), row.expect[index]);
            cases.push(async move {
                let got = json_case(&hash, &row, actor).await;
                let what = format!("{} {}", row.method, row.path);
                (got != want).then(|| format!("{what} as {label}: expected {want}, got {got}"))
            });
        }
    }
    assert_none_differ(cases).await;
}

/// What a commit of [`COMMIT_DATA`] to `acme/m` answers. An anonymous caller sends the commit
/// without any upload; everyone else goes through the upload that a push makes first, so a
/// refusal shows up at the upload, with the same status.
async fn commit(cast: &Cast, token: Option<&str>, actor: Actor) -> StatusCode {
    let author = cast.id(actor.unwrap_or("olive"));
    if let Some(token) = token {
        push_to(&cast.fx, token, author, ("acme", "m"), COMMIT_DATA).await
    } else {
        let files: [(&str, &[u8]); 1] = [("f", COMMIT_DATA)];
        let body = commit_body(&manifest(author, &files, Vec::new()), None);
        let request = api("POST", "/api/v1/models/acme/m/commit", None, Some(&body));
        call(&cast.fx, request).await.0
    }
}

/// Send one probe as `actor` and return the status.
async fn probe_case(cast: &Cast, probe: Probe, actor: Actor) -> u16 {
    let token = actor.map(|handle| cast.token(handle));
    let token = token.as_deref();
    let status = match probe {
        Probe::Get => {
            call(&cast.fx, api("GET", "/api/v1/models/acme/m", token, None))
                .await
                .0
        }
        Probe::Tree => {
            let path = "/api/v1/models/acme/m/tree/main";
            call(&cast.fx, api("GET", path, token, None)).await.0
        }
        Probe::Resolve => download(&cast.fx, token, ("acme", "m")).await,
        Probe::Commit => commit(cast, token, actor).await,
        Probe::Patch => {
            let body = json!({"visibility": "public"});
            let request = api("PATCH", "/api/v1/models/acme/m", token, Some(&body));
            call(&cast.fx, request).await.0
        }
        Probe::Delete => {
            call(
                &cast.fx,
                api("DELETE", "/api/v1/models/acme/m", token, None),
            )
            .await
            .0
        }
    };
    status.as_u16()
}

/// Every repository probe against every actor, each on its own server.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn every_probe_of_a_private_organization_repository_answers_each_actor_as_the_contract_says()
{
    let hash = hash_password(PASSWORD).unwrap();
    let mut cases = Vec::new();
    for (probe, expect) in REPO_ROWS {
        for (index, (label, actor)) in REPO_ACTORS.into_iter().enumerate() {
            let (hash, want) = (hash.clone(), expect[index]);
            cases.push(async move {
                let cast = Cast::build(&hash).await;
                let got = probe_case(&cast, probe, actor).await;
                let what = probe.request();
                (got != want).then(|| format!("{what} as {label}: expected {want}, got {got}"))
            });
        }
    }
    assert_none_differ(cases).await;
}
