// SPDX-License-Identifier: Apache-2.0
//! Tests of the list of models: the store is asked only what [`crate::models::can_see`] allows,
//! and `GET /api/v1/models` answers its parameters, aliases, sorts, cursors and limits.

use axum::http::StatusCode;
use kipu_core::{Digest, EntityId, OrgRole, RepoRole, Visibility};
use kipu_meta::{Audience, ModelFilter, ModelIndex, ModelSort, NewRepo, OrgProfile, Repo, Subject};
use serde_json::Value;

use crate::access_tests::{account, join, push_to, token_with, world, World};
use crate::audience::audience_of;
use crate::auth::{Auth, Credential, Principal};
use crate::config::DEFAULT_STORAGE;
use crate::models::can_see;
use crate::tests::{complete_setup, fixture, Fixture, PASSWORD};
use crate::transfer_tests::{api, call};

const VISIBILITIES: [Visibility; 5] = [
    Visibility::Public,
    Visibility::ViewOnly,
    Visibility::Internal,
    Visibility::Gated,
    Visibility::Private,
];
const READ: [&str; 1] = ["models:read"];
const NO_READ: [&str; 1] = ["orgs:admin"];

/// A caller of the matrix, with a label for failure messages.
struct Caller {
    label: &'static str,
    auth: Auth,
}

/// The principal of an account signed in through a browser session.
async fn session_of(fx: &Fixture, handle: &str) -> Auth {
    let account = fx
        .state
        .meta
        .get_account_by_handle(handle)
        .await
        .unwrap()
        .unwrap();
    let grants = fx.state.meta.account_grants(account.id).await.unwrap();
    Auth(Some(Principal {
        account,
        credential: Credential::Session,
        grants,
    }))
}

/// The principal of `handle` acting through a token with `scopes` and `namespaces`.
async fn token_principal(fx: &Fixture, handle: &str, scopes: &[&str], namespaces: &[&str]) -> Auth {
    let Auth(Some(mut principal)) = session_of(fx, handle).await else {
        return Auth(None);
    };
    principal.credential = Credential::Token {
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        namespaces: namespaces.iter().map(|n| (*n).to_owned()).collect(),
    };
    Auth(Some(principal))
}

/// Accounts, an organization with a team, and one repository per namespace and visibility.
///
/// `ada` is the instance administrator. `olive` owns `orchard` and `mia` is a plain member of it.
/// `tess` is in the team that holds a grant on `orchard/r-private`, and `dan` holds a direct read
/// grant on `bob/r-private`. `zed` is a stranger.
async fn matrix_world() -> Fixture {
    let fx = fixture().await;
    complete_setup(&fx, "ada", PASSWORD).await;
    let (olive, _) = account(&fx, "olive").await;
    let (mia, _) = account(&fx, "mia").await;
    let (tess, _) = account(&fx, "tess").await;
    let (dan, _) = account(&fx, "dan").await;
    account(&fx, "bob").await;
    account(&fx, "zed").await;
    let team = orchard_with_team(&fx, olive, mia, tess).await;
    make_matrix_repos(&fx).await;
    let bob_private = repo_named(&fx, "bob", "r-private").await;
    grant(&fx, &bob_private, Subject::Account(dan)).await;
    let orchard_private = repo_named(&fx, "orchard", "r-private").await;
    grant(&fx, &orchard_private, Subject::Team(team)).await;
    fx
}

/// Create the organization `orchard` owned by `owner`, with `member` in it and `tess` in its team
/// `pickers`. Returns the team id.
async fn orchard_with_team(
    fx: &Fixture,
    owner: EntityId,
    member: EntityId,
    tess: EntityId,
) -> EntityId {
    fx.state
        .meta
        .create_org("orchard", OrgProfile::named("Orchard"), owner)
        .await
        .unwrap();
    join(fx, "orchard", member, OrgRole::Member, owner).await;
    let org = fx.state.meta.get_org("orchard").await.unwrap().unwrap();
    let team = fx.state.meta.create_team(org.id, "pickers").await.unwrap();
    fx.state.meta.add_team_member(team.id, tess).await.unwrap();
    team.id
}

/// One repository `r-<visibility>` in each of `olive`, `orchard` and `bob`, for every visibility.
async fn make_matrix_repos(fx: &Fixture) {
    for namespace in ["olive", "orchard", "bob"] {
        for visibility in VISIBILITIES {
            let name = format!("r-{}", visibility.as_str());
            make_repo(fx, namespace, &name, visibility).await;
        }
    }
}

/// Create `namespace/name` directly in the store.
async fn make_repo(fx: &Fixture, namespace: &str, name: &str, visibility: Visibility) -> Repo {
    let new = NewRepo {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
        visibility,
        storage_backend: DEFAULT_STORAGE.to_owned(),
    };
    fx.state.meta.create_repo(new).await.unwrap()
}

async fn repo_named(fx: &Fixture, namespace: &str, name: &str) -> Repo {
    fx.state
        .meta
        .get_repo(namespace, name)
        .await
        .unwrap()
        .unwrap()
}

async fn grant(fx: &Fixture, repo: &Repo, subject: Subject) {
    fx.state
        .meta
        .set_grant(repo.id, subject, RepoRole::Read)
        .await
        .unwrap();
}

/// Every caller of the matrix: the ten kinds of visibility the rule distinguishes.
async fn callers(fx: &Fixture) -> Vec<Caller> {
    let mut out = vec![Caller {
        label: "anonymous",
        auth: Auth(None),
    }];
    for (label, handle) in [
        ("stranger", "zed"),
        ("namespace owner", "bob"),
        ("organization owner", "olive"),
        ("plain member", "mia"),
        ("team grant holder", "tess"),
        ("direct grant holder", "dan"),
        ("administrator", "ada"),
    ] {
        out.push(Caller {
            label,
            auth: session_of(fx, handle).await,
        });
    }
    out.push(Caller {
        label: "token limited to another namespace",
        auth: token_principal(fx, "olive", &READ, &["bob"]).await,
    });
    out.push(Caller {
        label: "token without the read scope",
        auth: token_principal(fx, "ada", &NO_READ, &[]).await,
    });
    out
}

/// Every repository of the matrix, in name order.
async fn all_repos(fx: &Fixture) -> Vec<Repo> {
    fx.state.meta.list_repos(None, 1000).await.unwrap()
}

fn key_of(repo: &Repo) -> String {
    format!("{}/{}", repo.namespace, repo.name)
}

/// Every model `auth` may list with `filter`, in name order, and the total the store reports.
async fn listed(fx: &Fixture, auth: &Auth, filter: &ModelFilter) -> (Vec<String>, u64) {
    let Some(audience) = audience_of(auth) else {
        return (Vec::new(), 0);
    };
    let page = fx
        .state
        .meta
        .find_models(
            &audience,
            filter,
            ModelSort::Name,
            kipu_meta::ModelStart::Skip(0),
            1000,
        )
        .await
        .unwrap();
    let keys = page
        .models
        .iter()
        .map(|found| key_of(&found.repo))
        .collect();
    (keys, page.total)
}

/// The owners the counts report must add up to the total of the same filter.
async fn owner_counts_total(fx: &Fixture, audience: &Audience, filter: &ModelFilter) -> u64 {
    let counts = fx
        .state
        .meta
        .count_models(audience, filter, 1000)
        .await
        .unwrap();
    counts.owners.iter().map(|(_, count)| count).sum()
}

/// The filters the matrix runs every caller through.
fn matrix_filters() -> Vec<ModelFilter> {
    vec![
        ModelFilter::default(),
        ModelFilter {
            text: "R-PRIVATE".to_owned(),
            ..ModelFilter::default()
        },
        ModelFilter {
            owner: Some("orchard".to_owned()),
            ..ModelFilter::default()
        },
    ]
}

#[tokio::test]
async fn find_models_lists_exactly_what_can_see_allows() {
    let fx = matrix_world().await;
    let repos = all_repos(&fx).await;
    assert_eq!(repos.len(), 15);
    for caller in callers(&fx).await {
        for filter in matrix_filters() {
            let (keys, total) = listed(&fx, &caller.auth, &filter).await;
            assert_eq!(total, keys.len() as u64, "{}: total", caller.label);
            for repo in &repos {
                let expected = can_see(&caller.auth, repo) && matches_filter(repo, &filter);
                assert_eq!(
                    keys.contains(&key_of(repo)),
                    expected,
                    "{}: {} with {filter:?}",
                    caller.label,
                    key_of(repo)
                );
            }
            if let Some(audience) = audience_of(&caller.auth) {
                let counted = owner_counts_total(&fx, &audience, &filter).await;
                assert_eq!(counted, total, "{}: counts", caller.label);
            }
        }
    }
}

/// Whether `repo` matches the text and owner of `filter`, as the store matches them.
fn matches_filter(repo: &Repo, filter: &ModelFilter) -> bool {
    let text = filter.text.to_lowercase();
    let text_ok = text.is_empty() || key_of(repo).to_lowercase().contains(&text);
    let owner_ok = filter.owner.as_deref().is_none_or(|o| o == repo.namespace);
    text_ok && owner_ok
}

#[tokio::test]
async fn audience_of_is_none_only_without_the_read_scope() {
    let fx = matrix_world().await;
    for caller in callers(&fx).await {
        let is_none = audience_of(&caller.auth).is_none();
        assert_eq!(is_none, caller.label == "token without the read scope");
    }
}

// The HTTP tests below use a second world with indexed models and dated revisions.

/// The index fields of a pushed test model.
struct Indexed<'a> {
    updated_at: &'a str,
    category: &'a str,
    library: &'a str,
    license: &'a str,
    body: &'a str,
}

/// Push `body` as the one file of `key` and index it with the fields of `fields`.
async fn index_model(
    fx: &Fixture,
    token: &str,
    author: EntityId,
    key: (&str, &str),
    fields: Indexed<'_>,
) {
    let data = fields.body.as_bytes();
    assert!(push_to(fx, token, author, key, data).await.is_success());
    let repo = repo_named(fx, key.0, key.1).await;
    let revision: Digest = fx
        .state
        .meta
        .get_ref(repo.id, "refs/heads/main")
        .await
        .unwrap()
        .unwrap();
    let index = ModelIndex {
        repo_id: repo.id,
        revision,
        updated_at: fields.updated_at.to_owned(),
        files: 1,
        bytes: data.len() as u64,
        categories: vec![fields.category.to_owned()],
        library: Some(fields.library.to_owned()),
        license: Some(fields.license.to_owned()),
        body: fields.body.to_owned(),
    };
    assert!(fx.state.meta.index_model(index).await.unwrap());
}

/// `GET /api/v1/models` with `query` as its query string, with an optional bearer token.
async fn list(fx: &Fixture, token: Option<&str>, query: &str) -> (StatusCode, Value) {
    call(
        fx,
        api("GET", &format!("/api/v1/models{query}"), token, None),
    )
    .await
}

/// The `namespace/name` of each model in a list response.
fn names(body: &Value) -> Vec<String> {
    body["models"]
        .as_array()
        .map(|models| {
            models
                .iter()
                .map(|m| {
                    format!(
                        "{}/{}",
                        m["namespace"].as_str().unwrap_or_default(),
                        m["name"].as_str().unwrap_or_default()
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Every page of a listing, followed by its cursor, until there is none.
async fn walk(fx: &Fixture, token: Option<&str>, query: &str) -> Vec<String> {
    let query = query.trim_start_matches('?');
    let mut seen = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let params = match &cursor {
            Some(c) => format!("{query}&cursor={c}"),
            None => query.to_owned(),
        };
        let (status, body) = list(fx, token, &format!("?{params}")).await;
        assert_eq!(status, StatusCode::OK, "{params}");
        seen.extend(names(&body));
        cursor = body["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            return seen;
        }
    }
}

/// The listing world: `ada` (administrator) owns `ada/alpha`, `ada/beta` (public) and
/// `ada/secret` (private, never pushed). `bob` owns `bob/delta` (internal) and `bob/gamma`
/// (public, never pushed). Pushed models are indexed with fixed dates and sizes.
async fn listing_world() -> (Fixture, String, EntityId, String, EntityId) {
    let World { fx, ada, ada_id } = world().await;
    let (bob_id, bob) = account(&fx, "bob").await;
    make_repo(&fx, "ada", "alpha", Visibility::Public).await;
    make_repo(&fx, "ada", "beta", Visibility::Public).await;
    make_repo(&fx, "ada", "secret", Visibility::Private).await;
    make_repo(&fx, "bob", "delta", Visibility::Internal).await;
    make_repo(&fx, "bob", "gamma", Visibility::Public).await;
    let alpha = Indexed {
        updated_at: "2026-01-01T00:00:00Z",
        category: "text-generation",
        library: "transformers",
        license: "mit",
        body: "alpha bert card",
    };
    let beta = Indexed {
        updated_at: "2026-03-01T00:00:00Z",
        category: "image-classification",
        library: "timm",
        license: "apache-2.0",
        body: "beta vision model for images",
    };
    let delta = Indexed {
        updated_at: "2026-02-01T00:00:00Z",
        category: "text-generation",
        library: "transformers",
        license: "mit",
        body: "delta small",
    };
    index_model(&fx, &ada, ada_id, ("ada", "alpha"), alpha).await;
    index_model(&fx, &ada, ada_id, ("ada", "beta"), beta).await;
    index_model(&fx, &bob, bob_id, ("bob", "delta"), delta).await;
    (fx, ada, ada_id, bob, bob_id)
}

/// The names of a listing that must be answered with 200.
async fn names_of(fx: &Fixture, token: Option<&str>, query: &str) -> Vec<String> {
    let (status, body) = list(fx, token, query).await;
    assert_eq!(status, StatusCode::OK, "{query}");
    names(&body)
}

/// A listing that must be refused with 400.
async fn refused(fx: &Fixture, token: Option<&str>, query: &str) {
    let (status, _) = list(fx, token, query).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
}

fn strs(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[tokio::test]
async fn sorts_order_the_admin_listing() {
    let (fx, ada, _, _, _) = listing_world().await;
    let by_name = [
        "ada/alpha",
        "ada/beta",
        "ada/secret",
        "bob/delta",
        "bob/gamma",
    ];
    let by_updated = [
        "ada/beta",
        "bob/delta",
        "ada/alpha",
        "ada/secret",
        "bob/gamma",
    ];
    let by_size = [
        "ada/beta",
        "ada/alpha",
        "bob/delta",
        "ada/secret",
        "bob/gamma",
    ];
    let t = Some(ada.as_str());
    assert_eq!(names_of(&fx, t, "?").await, strs(&by_name));
    assert_eq!(names_of(&fx, t, "?sort=name").await, strs(&by_name));
    assert_eq!(names_of(&fx, t, "?sort=updated").await, strs(&by_updated));
    assert_eq!(names_of(&fx, t, "?sort=size").await, strs(&by_size));
    refused(&fx, t, "?sort=newest").await;
}

#[tokio::test]
async fn every_page_is_reached_by_its_cursor_in_every_order() {
    let (fx, ada, _, _, _) = listing_world().await;
    let t = Some(ada.as_str());
    let all = strs(&[
        "ada/alpha",
        "ada/beta",
        "ada/secret",
        "bob/delta",
        "bob/gamma",
    ]);
    for query in ["?limit=2", "?limit=1&sort=name"] {
        assert_eq!(walk(&fx, t, query).await, all, "{query}");
    }
    let updated = strs(&[
        "ada/beta",
        "bob/delta",
        "ada/alpha",
        "ada/secret",
        "bob/gamma",
    ]);
    assert_eq!(walk(&fx, t, "?sort=updated&limit=2").await, updated);
    assert_eq!(walk(&fx, t, "?sort=updated&limit=1").await, updated);
    let size = strs(&[
        "ada/beta",
        "ada/alpha",
        "bob/delta",
        "ada/secret",
        "bob/gamma",
    ]);
    assert_eq!(walk(&fx, t, "?sort=size&limit=2").await, size);
}

#[tokio::test]
async fn cursors_of_another_order_or_garbage_are_refused() {
    let (fx, ada, _, _, _) = listing_world().await;
    let t = Some(ada.as_str());
    refused(&fx, t, "?cursor=updated:2").await;
    refused(&fx, t, "?cursor=garbage").await;
    refused(&fx, t, "?cursor=/x").await;
    refused(&fx, t, "?sort=updated&cursor=ada/beta").await;
    refused(&fx, t, "?sort=updated&cursor=size:2").await;
    refused(&fx, t, "?sort=updated&cursor=updated:x").await;
    refused(&fx, t, "?sort=updated&cursor=updated:-1").await;
    refused(&fx, t, "?sort=size&cursor=garbage").await;
    refused(&fx, t, "?sort=size&cursor=size:9223372036854775808").await;
}

#[tokio::test]
async fn a_name_cursor_skips_models_the_caller_cannot_see() {
    let (fx, _, _, _, _) = listing_world().await;
    assert_eq!(
        names_of(&fx, None, "?cursor=ada/alpha").await,
        strs(&["ada/beta", "bob/gamma"])
    );
    assert_eq!(
        names_of(&fx, None, "?cursor=ada/secret").await,
        strs(&["bob/gamma"])
    );
    assert_eq!(
        names_of(&fx, None, "?cursor=zzz/zzz").await,
        Vec::<String>::new()
    );
    assert_eq!(
        names_of(&fx, None, "?sort=updated&cursor=updated:99").await,
        Vec::<String>::new()
    );
}

#[tokio::test]
async fn the_visibility_of_each_caller_decides_the_listing() {
    let (fx, ada, ada_id, bob, bob_account) = listing_world().await;
    let anon = strs(&["ada/alpha", "ada/beta", "bob/gamma"]);
    assert_eq!(names_of(&fx, None, "?").await, anon);
    let signed_in = strs(&["ada/alpha", "ada/beta", "bob/delta", "bob/gamma"]);
    assert_eq!(names_of(&fx, Some(bob.as_str()), "?").await, signed_in);
    let limited = token_with(&fx, bob_account, &READ, &["ada"]).await;
    assert_eq!(
        names_of(&fx, Some(&limited), "?").await,
        strs(&["ada/alpha", "ada/beta"])
    );
    let scopeless = token_with(&fx, ada_id, &NO_READ, &[]).await;
    assert_eq!(
        names_of(&fx, Some(&scopeless), "?").await,
        Vec::<String>::new()
    );
    assert_eq!(
        names_of(&fx, Some(ada.as_str()), "?limit=200").await.len(),
        5
    );
}

#[tokio::test]
async fn filters_and_their_aliases_narrow_the_admin_listing() {
    let (fx, ada, _, _, _) = listing_world().await;
    let t = Some(ada.as_str());
    let cases = [
        ("q=gamma", vec!["bob/gamma"]),
        ("q=ALPHA", vec!["ada/alpha"]),
        ("q=bert", vec!["ada/alpha"]),
        ("q=b.e", vec![]),
        ("category=text-generation", vec!["ada/alpha", "bob/delta"]),
        ("task=text-generation", vec!["ada/alpha", "bob/delta"]),
        ("tag=text-generation", vec!["ada/alpha", "bob/delta"]),
        ("library=timm", vec!["ada/beta"]),
        ("license=APACHE-2.0", vec!["ada/beta"]),
        ("namespace=bob", vec!["bob/delta", "bob/gamma"]),
        ("owner=bob", vec!["bob/delta", "bob/gamma"]),
        ("owner=bob&task=text-generation", vec!["bob/delta"]),
    ];
    for (params, expected) in cases {
        assert_eq!(
            names_of(&fx, t, &format!("?{params}")).await,
            strs(&expected),
            "{params}"
        );
    }
    let (_, body) = list(&fx, t, "?owner=bob").await;
    assert_eq!(body["total"], 2);
}

#[tokio::test]
async fn limits_are_clamped_and_the_next_cursor_follows_the_order() {
    let (fx, ada, _, _, _) = listing_world().await;
    let t = Some(ada.as_str());
    assert_eq!(names_of(&fx, t, "?limit=0").await, strs(&["ada/alpha"]));
    assert_eq!(names_of(&fx, t, "?limit=1000").await.len(), 5);
    let (_, first) = list(&fx, t, "?limit=2").await;
    assert_eq!(first["next_cursor"], "ada/beta");
    let (_, second) = list(&fx, t, "?limit=2&cursor=ada/beta").await;
    assert_eq!(second["next_cursor"], "bob/delta");
    let (_, updated) = list(&fx, t, "?sort=updated&limit=2").await;
    assert_eq!(updated["next_cursor"], "updated:2");
    let (_, last) = list(&fx, t, "?sort=updated&limit=2&cursor=updated:4").await;
    assert!(last["next_cursor"].is_null());
    assert_eq!(last["total"], 5);
}

#[tokio::test]
async fn the_response_without_parameters_has_only_the_new_fields() {
    let (fx, _, _, _, _) = listing_world().await;
    let (status, body) = list(&fx, None, "").await;
    assert_eq!(status, StatusCode::OK);
    let keys = |v: &Value| -> Vec<String> {
        let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&body), strs(&["models", "next_cursor", "total"]));
    assert_eq!(body["total"], 3);
    let alpha = &body["models"][0];
    assert_eq!(
        keys(alpha),
        strs(&[
            "bytes",
            "default_branch",
            "head",
            "name",
            "namespace",
            "updated_at",
            "visibility"
        ])
    );
    assert_eq!(alpha["updated_at"], "2026-01-01T00:00:00Z");
    assert_eq!(alpha["bytes"], 15);
    let gamma = &body["models"][2];
    assert!(gamma["head"].is_null());
    assert_eq!(
        keys(gamma).len(),
        5,
        "nothing pushed: no updated_at or bytes"
    );
}
