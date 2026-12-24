// SPDX-License-Identifier: Apache-2.0
//! Conformance checks for the search index and the list of models. Called from
//! `run_conformance`.
//!
//! Every check names its repositories and namespaces with its own label, and it searches with
//! that label, so rows that earlier checks left behind never change what it sees.

use std::collections::BTreeMap;

use kipu_core::{Digest, EntityId, RepoRole, Visibility};

use crate::conformance::{check, commit, ctx, head, new_account, request, stage, MAIN};
use crate::search::{index_text, FoundModel};
use crate::{
    Audience, MetaError, MetadataStore, ModelFilter, ModelIndex, ModelSort, ModelStart, NewRepo,
    Repo, RepoState, Subject,
};

const AT: &str = "2026-12-20T10:00:00Z";
const LATER: &str = "2026-12-21T10:00:00Z";

/// A listed repository as (namespace, name).
type Listed = (String, String);

/// Run every check of this module.
pub(crate) async fn run<S: MetadataStore>(store: &S) -> Result<(), String> {
    visibility_per_audience(store).await?;
    name_matching(store).await?;
    literal_symbols(store).await?;
    hostile_text(store).await?;
    words_match_as_prefixes(store).await?;
    facets_filter_and_count(store).await?;
    sorts_and_paging(store).await?;
    index_refused_for_old_head(store).await?;
    models_to_index_before_and_after(store).await
}

/// The audience that sees everything.
fn administrator() -> Audience {
    Audience {
        everything: true,
        ..Audience::default()
    }
}

/// The filter that searches for `text` and nothing else.
fn text_filter(text: &str) -> ModelFilter {
    ModelFilter {
        text: text.to_owned(),
        ..ModelFilter::default()
    }
}

async fn make_repo<S: MetadataStore>(
    store: &S,
    namespace: &str,
    name: &str,
    visibility: Visibility,
) -> Result<Repo, String> {
    store
        .create_repo(NewRepo {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
            visibility,
            storage_backend: "local".to_owned(),
        })
        .await
        .map_err(ctx("create repository"))
}

async fn make_account<S: MetadataStore>(store: &S, handle: &str) -> Result<EntityId, String> {
    let made = store
        .create_account(new_account(handle))
        .await
        .map_err(ctx("search test account"))?;
    Ok(made.id)
}

/// Commit one file on the default branch, expecting `expected` as the head, and return the new
/// head.
async fn push<S: MetadataStore>(
    store: &S,
    repo: &Repo,
    author: EntityId,
    expected: Option<Digest>,
    label: &str,
) -> Result<Digest, String> {
    let entry = stage(store, "card.md", label.as_bytes()).await?;
    let req = request(repo.id, MAIN, expected, label, author, vec![entry]);
    commit(store, req).await?;
    head(store, repo.id, MAIN)
        .await?
        .ok_or_else(|| format!("check failed: {label} left no head"))
}

/// The index of `repo` at `revision`, with the given categories and body text.
fn model(
    repo: &Repo,
    revision: Digest,
    updated_at: &str,
    bytes: u64,
    categories: &[&str],
    body: &str,
) -> ModelIndex {
    ModelIndex {
        repo_id: repo.id,
        revision,
        updated_at: updated_at.to_owned(),
        files: 1,
        bytes,
        categories: categories.iter().map(|c| (*c).to_owned()).collect(),
        library: None,
        license: None,
        body: index_text(body),
    }
}

/// Store an index, and report whether the store took it.
async fn index<S: MetadataStore>(store: &S, index: ModelIndex) -> Result<bool, String> {
    store.index_model(index).await.map_err(ctx("index model"))
}

/// The repositories of one page, in order, with the total.
async fn listing<S: MetadataStore>(
    store: &S,
    audience: &Audience,
    filter: &ModelFilter,
    sort: ModelSort,
    offset: u64,
    limit: u32,
) -> Result<(Vec<Listed>, u64, Vec<FoundModel>), String> {
    let page = store
        .find_models(audience, filter, sort, ModelStart::Skip(offset), limit)
        .await
        .map_err(ctx("find models"))?;
    let names = page
        .models
        .iter()
        .map(|m| (m.repo.namespace.clone(), m.repo.name.clone()))
        .collect();
    Ok((names, page.total, page.models))
}

/// How many repositories the administrator finds for a filter.
async fn admin_total<S: MetadataStore>(store: &S, filter: &ModelFilter) -> Result<u64, String> {
    let (_, total, _) = listing(store, &administrator(), filter, ModelSort::Name, 0, 10).await?;
    Ok(total)
}

/// The owners of the listed repositories with their counts, most common first.
fn owner_counts(listed: &[Listed]) -> Vec<(String, u64)> {
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    for (namespace, _) in listed {
        *counts.entry(namespace.as_str()).or_default() += 1;
    }
    let mut out: Vec<(String, u64)> = counts
        .into_iter()
        .map(|(namespace, n)| (namespace.to_owned(), n))
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    out
}

/// Check the page, the total and the owner counts that one audience sees for a filter. `want`
/// lists the repositories it may see, as (namespace, name).
async fn expect_listing<S: MetadataStore>(
    store: &S,
    who: &str,
    audience: &Audience,
    filter: &ModelFilter,
    mut want: Vec<Listed>,
) -> Result<(), String> {
    want.sort();
    let (names, total, _) = listing(store, audience, filter, ModelSort::Name, 0, 100).await?;
    check(
        names == want,
        &format!("{who}: page shows {names:?}, want {want:?}"),
    )?;
    let count = u64::try_from(want.len()).unwrap_or(0);
    check(
        total == count,
        &format!("{who}: total {total}, want {count}"),
    )?;
    let counts = store
        .count_models(audience, filter, 100)
        .await
        .map_err(ctx("count models"))?;
    let owners = owner_counts(&want);
    check(
        counts.owners == owners,
        &format!("{who}: owner counts {:?}, want {owners:?}", counts.owners),
    )
}

/// Each `(namespace, name)` of `first` followed by those of `rest`.
fn with(first: &[Listed], rest: &[Listed]) -> Vec<Listed> {
    first.iter().chain(rest.iter()).cloned().collect()
}

/// The repositories of the visibility check: one of each visibility in the owner's namespace,
/// one granted to another account, a soft-deleted and a taken-down one, and one repository in a
/// second namespace.
struct Fixture {
    owner: String,
    other: String,
    grant: Repo,
}

async fn visibility_fixture<S: MetadataStore>(store: &S, label: &str) -> Result<Fixture, String> {
    let owner = format!("{label}own");
    let other = format!("{label}x");
    make_account(store, &owner).await?;
    make_account(store, &other).await?;
    let grantee = make_account(store, &format!("{label}grant")).await?;
    let name = |suffix: &str| format!("{label}-{suffix}");
    for (suffix, visibility) in [
        ("pub", Visibility::Public),
        ("view", Visibility::ViewOnly),
        ("gated", Visibility::Gated),
        ("int", Visibility::Internal),
        ("priv", Visibility::Private),
    ] {
        make_repo(store, &owner, &name(suffix), visibility).await?;
    }
    let grant = make_repo(store, &owner, &name("grant"), Visibility::Private).await?;
    let allowed = store
        .set_grant(grant.id, Subject::Account(grantee), RepoRole::Read)
        .await
        .map_err(ctx("grant"))?;
    check(allowed, "the grant is stored")?;
    let soft = make_repo(store, &owner, &name("soft"), Visibility::Public).await?;
    let deleted = store
        .transition_repo(soft.id, RepoState::Active, RepoState::SoftDeleted, Some(AT))
        .await
        .map_err(ctx("soft delete"))?;
    check(deleted, "the repository is soft-deleted")?;
    let taken = make_repo(store, &owner, &name("taken"), Visibility::Public).await?;
    let hidden = store
        .transition_repo(taken.id, RepoState::Active, RepoState::TakenDown, None)
        .await
        .map_err(ctx("take down"))?;
    check(hidden, "the repository is taken down")?;
    make_repo(store, &other, &name("elsewhere"), Visibility::Public).await?;
    Ok(Fixture {
        owner,
        other,
        grant,
    })
}

/// The audiences of the visibility check, with the repositories each may see.
fn visibility_cases(fixture: &Fixture, label: &str) -> Vec<(&'static str, Audience, Vec<Listed>)> {
    let own = |suffix: &str| (fixture.owner.clone(), format!("{label}-{suffix}"));
    let elsewhere = (fixture.other.clone(), format!("{label}-elsewhere"));
    let grant = own("grant");
    let open = [own("pub"), own("view"), own("gated")];
    let owner_only = Audience {
        namespaces: vec![fixture.owner.clone()],
        ..Audience::default()
    };
    let signed_in = Audience {
        signed_in: true,
        ..Audience::default()
    };
    let grant_holder = Audience {
        repos: vec![fixture.grant.id.to_string()],
        ..Audience::default()
    };
    let limited = Audience {
        only_namespaces: vec![fixture.owner.clone()],
        ..administrator()
    };
    let inside = [own("int"), own("priv"), grant.clone()];
    let everywhere = [own("int"), own("priv"), grant.clone(), elsewhere.clone()];
    vec![
        (
            "anonymous",
            Audience::default(),
            with(&open, std::slice::from_ref(&elsewhere)),
        ),
        (
            "signed-in",
            signed_in,
            with(&open, &[own("int"), elsewhere.clone()]),
        ),
        ("namespace owner", owner_only, with(&open, &everywhere)),
        (
            "grant holder",
            grant_holder,
            with(&open, &[elsewhere.clone(), grant.clone()]),
        ),
        ("administrator", administrator(), with(&open, &everywhere)),
        (
            "token limited to its namespace",
            limited,
            with(&open, &inside),
        ),
    ]
}

/// Who may see what: each audience, for the page, the total and the counts.
async fn visibility_per_audience<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "visq";
    let fixture = visibility_fixture(store, label).await?;
    let filter = text_filter(label);
    for (who, audience, want) in visibility_cases(&fixture, label) {
        expect_listing(store, who, &audience, &filter, want).await?;
    }
    let (names, _, models) =
        listing(store, &administrator(), &filter, ModelSort::Name, 0, 100).await?;
    check(
        !names
            .iter()
            .any(|(_, name)| name.ends_with("-soft") || name.ends_with("-taken")),
        "a soft-deleted or taken-down repository is never listed",
    )?;
    check(
        models.iter().all(|m| m.head.is_none()),
        "repositories without an index are found with no head",
    )
}

/// Names match case-insensitively, as substrings of `namespace/name`.
async fn name_matching<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "namq";
    let owner = format!("{label}own");
    make_account(store, &owner).await?;
    let made = make_repo(
        store,
        &owner,
        &format!("{label}-Mixed-Case"),
        Visibility::Public,
    )
    .await?;
    let want = vec![(owner.clone(), made.name.clone())];
    for text in [
        format!("{}-MIXED", label.to_uppercase()),
        format!("{owner}/{label}-mixed"),
    ] {
        finds_only(store, &text, &want).await?;
    }
    Ok(())
}

/// The administrator's search for `text` finds exactly the one repository in `want`.
async fn finds_only<S: MetadataStore>(
    store: &S,
    text: &str,
    want: &[Listed],
) -> Result<(), String> {
    let filter = text_filter(text);
    let (names, total, _) =
        listing(store, &administrator(), &filter, ModelSort::Name, 0, 10).await?;
    check(
        names == want && total == 1,
        &format!("text {text:?} finds only its repository, got {names:?}"),
    )
}

/// `%`, `_`, quotes and the apostrophe are plain characters in a search.
async fn literal_symbols<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "litq";
    let owner = format!("{label}own");
    make_account(store, &owner).await?;
    let symbol = make_repo(
        store,
        &owner,
        &format!("{label}-50%off_x'y\"z"),
        Visibility::Public,
    )
    .await?;
    let want = vec![(owner.clone(), symbol.name.clone())];
    for text in [
        format!("{label}-50%"),
        "%".to_owned(),
        "_".to_owned(),
        format!("{label}-50%off_x"),
        format!("{label}-50%off_x'y\"z"),
    ] {
        finds_only(store, &text, &want).await?;
    }
    Ok(())
}

/// Text that tries to break a query is searched as plain text: no error, and no match.
async fn hostile_text<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "hostq";
    let owner = format!("{label}own");
    make_account(store, &owner).await?;
    let made = make_repo(store, &owner, &format!("{label}-plain"), Visibility::Public).await?;
    for text in [
        format!("{label}\" OR *"),
        format!("{label}'); --"),
        "'); --".to_owned(),
    ] {
        let total = admin_total(store, &text_filter(&text)).await?;
        check(
            total == 0,
            &format!("hostile text {text:?} matches nothing, got {total}"),
        )?;
    }
    let found = store
        .find_models(
            &administrator(),
            &text_filter(label),
            ModelSort::Name,
            ModelStart::Skip(0),
            10,
        )
        .await
        .map_err(ctx("find"))?;
    check(
        found.total == 1 && found.models[0].repo.id == made.id,
        "the repository is still found by its plain name",
    )
}

/// Every word of the text must begin a word of the index text.
async fn words_match_as_prefixes<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "wordq";
    let owner = format!("{label}own");
    let owner_id = make_account(store, &owner).await?;
    let made = make_repo(store, &owner, &format!("{label}-words"), Visibility::Public).await?;
    let revision = push(store, &made, owner_id, None, &format!("{label}-words-1")).await?;
    let body = format!("pref{label}zz other");
    check(
        index(store, model(&made, revision, AT, 1, &[], &body)).await?,
        "the index is stored",
    )?;
    let cases = [
        (format!("pref{label}"), 1),
        (format!("pref{label}zz other"), 1),
        (format!("other pref{label}"), 1),
        (format!("pref{label} nothere"), 0),
        (format!("{label}zz"), 0),
    ];
    for (text, want) in cases {
        let total = admin_total(store, &text_filter(&text)).await?;
        check(
            total == want,
            &format!("text {text:?} finds {want}, got {total}"),
        )?;
    }
    Ok(())
}

/// Three repositories with facets: the first has two categories, the second a category, a
/// library and a license, and the third none.
async fn facet_fixture<S: MetadataStore>(store: &S, label: &str) -> Result<String, String> {
    let owner = format!("{label}own");
    let owner_id = make_account(store, &owner).await?;
    let one = make_repo(store, &owner, &format!("{label}-one"), Visibility::Public).await?;
    let two = make_repo(store, &owner, &format!("{label}-two"), Visibility::Public).await?;
    let three = make_repo(store, &owner, &format!("{label}-three"), Visibility::Public).await?;
    let task = format!("{label}-task");
    let tag = format!("{label}-tag");
    let r1 = push(store, &one, owner_id, None, &format!("{label}-1")).await?;
    let r2 = push(store, &two, owner_id, None, &format!("{label}-2")).await?;
    let r3 = push(store, &three, owner_id, None, &format!("{label}-3")).await?;
    index(store, model(&one, r1, AT, 1, &[&task, &tag], "card")).await?;
    index(store, model(&three, r3, AT, 1, &[], "card")).await?;
    let mut with_facets = model(&two, r2, AT, 1, &[&task], "card");
    with_facets.library = Some(format!("{label}-lib"));
    with_facets.license = Some(format!("{label}-lic"));
    check(index(store, with_facets).await?, "the facets are stored")?;
    Ok(owner)
}

/// The filters of the facet check, with how many repositories each one lists.
fn facet_cases(label: &str, owner: &str) -> Vec<(ModelFilter, u64)> {
    let labelled = text_filter(label);
    let task = format!("{label}-task");
    let tag = format!("{label}-tag");
    let lib = format!("{label}-lib");
    let lic = format!("{label}-lic");
    vec![
        (labelled.clone(), 3),
        (
            ModelFilter {
                category: Some(task.clone()),
                ..labelled.clone()
            },
            2,
        ),
        (
            ModelFilter {
                category: Some(tag),
                ..labelled.clone()
            },
            1,
        ),
        (
            ModelFilter {
                library: Some(lib.clone()),
                ..labelled.clone()
            },
            1,
        ),
        (
            ModelFilter {
                license: Some(lic),
                ..labelled.clone()
            },
            1,
        ),
        (
            ModelFilter {
                owner: Some(owner.to_owned()),
                ..labelled.clone()
            },
            3,
        ),
        (
            ModelFilter {
                owner: Some(format!("{label}x")),
                ..labelled.clone()
            },
            0,
        ),
        (
            ModelFilter {
                category: Some(task),
                library: Some(lib),
                ..labelled
            },
            1,
        ),
    ]
}

/// Tags that must all be on a model, with how many repositories have them.
fn tag_cases(label: &str) -> Vec<(ModelFilter, u64)> {
    let of = |kinds: &[&str]| ModelFilter {
        tags: kinds
            .iter()
            .map(|kind| match kind.split_once(':') {
                Some((prefix, name)) => format!("{prefix}:{label}-{name}"),
                None => format!("{label}-{kind}"),
            })
            .collect(),
        ..text_filter(label)
    };
    vec![
        (of(&["task"]), 2),
        (of(&["task", "lib"]), 1),
        (of(&["task", "library:lib", "license:lic"]), 1),
        (of(&["task", "task"]), 2),
        (of(&["lic"]), 0),
        (of(&["library:task"]), 0),
        (of(&["task", "nothing"]), 0),
    ]
}

/// Each facet filters the list.
async fn facet_filters_list<S: MetadataStore>(
    store: &S,
    label: &str,
    owner: &str,
) -> Result<(), String> {
    for (filter, want) in facet_cases(label, owner)
        .into_iter()
        .chain(tag_cases(label))
    {
        let total = admin_total(store, &filter).await?;
        check(
            total == want,
            &format!("{filter:?} lists {want}, got {total}"),
        )?;
    }
    Ok(())
}

/// The counts follow every active filter, and honour the limit.
async fn facet_counts_follow<S: MetadataStore>(
    store: &S,
    label: &str,
    owner: &str,
) -> Result<(), String> {
    let task = format!("{label}-task");
    let tag = format!("{label}-tag");
    let labelled = text_filter(label);
    let counts = store
        .count_models(&administrator(), &labelled, 10)
        .await
        .map_err(ctx("count"))?;
    check(
        counts.categories == vec![(task, 2), (tag.clone(), 1)]
            && counts.libraries == vec![(format!("{label}-lib"), 1)]
            && counts.licenses == vec![(format!("{label}-lic"), 1)]
            && counts.owners == vec![(owner.to_owned(), 3)],
        &format!("facet counts follow the list: {counts:?}"),
    )?;
    let tagged = ModelFilter {
        category: Some(tag),
        ..labelled
    };
    let counts = store
        .count_models(&administrator(), &tagged, 1)
        .await
        .map_err(ctx("count"))?;
    check(
        counts.categories.len() == 1 && counts.owners == vec![(owner.to_owned(), 1)],
        &format!("counts honour the limit and the filter: {counts:?}"),
    )
}

/// Each facet filters the list, and the counts follow every active filter.
async fn facets_filter_and_count<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "factq";
    let owner = facet_fixture(store, label).await?;
    facet_filters_list(store, label, &owner).await?;
    facet_counts_follow(store, label, &owner).await
}

/// Sorts order ties by namespace and name, unindexed repositories come last, and pages cover
/// every repository once.
async fn sorts_and_paging<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "sortq";
    let owner = format!("{label}own");
    let owner_id = make_account(store, &owner).await?;
    let name = |suffix: &str| format!("{label}-{suffix}");
    let a = make_repo(store, &owner, &name("a"), Visibility::Public).await?;
    let b = make_repo(store, &owner, &name("b"), Visibility::Public).await?;
    let c = make_repo(store, &owner, &name("c"), Visibility::Public).await?;
    make_repo(store, &owner, &name("d"), Visibility::Public).await?;
    for (repo, when, bytes) in [(&a, AT, 10), (&b, AT, 10), (&c, LATER, 5)] {
        let revision = push(store, repo, owner_id, None, &format!("{}-rev", repo.name)).await?;
        index(store, model(repo, revision, when, bytes, &[], "card")).await?;
    }
    let filter = text_filter(label);
    let listed = |names: [&str; 4]| -> Vec<Listed> {
        names.iter().map(|n| (owner.clone(), name(n))).collect()
    };
    for (sort, want) in [
        (ModelSort::Updated, listed(["c", "a", "b", "d"])),
        (ModelSort::Size, listed(["a", "b", "c", "d"])),
        (ModelSort::Name, listed(["a", "b", "c", "d"])),
    ] {
        let (names, total, _) = listing(store, &administrator(), &filter, sort, 0, 10).await?;
        check(
            names == want && total == 4,
            &format!("{sort:?} lists {want:?}, got {names:?}"),
        )?;
    }
    let mut seen = Vec::new();
    for offset in [0, 2, 4] {
        let (names, total, _) = listing(
            store,
            &administrator(),
            &filter,
            ModelSort::Updated,
            offset,
            2,
        )
        .await?;
        check(total == 4, "every page reports the same total")?;
        seen.extend(names);
    }
    let want = listed(["c", "a", "b", "d"]);
    check(
        seen == want,
        &format!("pages cover every repository once: {seen:?}"),
    )?;
    page_after_a_name(store, &filter, &owner, label).await
}

/// In the name order a page can start after a name; the other orders refuse that.
async fn page_after_a_name<S: MetadataStore>(
    store: &S,
    filter: &ModelFilter,
    owner: &str,
    label: &str,
) -> Result<(), String> {
    let first = ModelStart::After(owner.to_owned(), format!("{label}-a"));
    let page = store
        .find_models(&administrator(), filter, ModelSort::Name, first.clone(), 2)
        .await
        .map_err(ctx("find after a name"))?;
    let names: Vec<&str> = page.models.iter().map(|m| m.repo.name.as_str()).collect();
    check(
        names == [format!("{label}-b"), format!("{label}-c")] && page.total == 4,
        &format!("a page after a name starts at the next one: {names:?}"),
    )?;
    let wrong_order = store
        .find_models(&administrator(), filter, ModelSort::Size, first, 2)
        .await;
    check(
        matches!(wrong_order, Err(MetaError::Invalid(_))),
        "only the name order starts after a name",
    )
}

/// An index for an old head is refused, and a new one replaces the facets of the old.
async fn index_refused_for_old_head<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "idxq";
    let owner = format!("{label}own");
    let owner_id = make_account(store, &owner).await?;
    let made = make_repo(store, &owner, &format!("{label}-card"), Visibility::Public).await?;
    let old_facet = format!("{label}-old");
    let stale_facet = format!("{label}-stale");
    let new_facet = format!("{label}-new");
    let first = push(store, &made, owner_id, None, "idxq-first").await?;
    check(
        index(
            store,
            model(&made, first, AT, 1, &[old_facet.as_str()], "idxqalpha"),
        )
        .await?,
        "the first head is indexed",
    )?;
    let second = push(store, &made, owner_id, Some(first), "idxq-second").await?;
    check(
        !index(
            store,
            model(&made, first, AT, 1, &[stale_facet.as_str()], "idxqgamma"),
        )
        .await?,
        "an index for an old head is refused",
    )?;
    let labelled = text_filter(label);
    let counts = store
        .count_models(&administrator(), &labelled, 10)
        .await
        .map_err(ctx("count"))?;
    check(
        counts.categories == vec![(old_facet.clone(), 1)],
        &format!("a refused index changes nothing: {counts:?}"),
    )?;
    check(
        index(
            store,
            model(&made, second, LATER, 2, &[new_facet.as_str()], "idxqbeta"),
        )
        .await?,
        "the new head is indexed",
    )?;
    let counts = store
        .count_models(&administrator(), &labelled, 10)
        .await
        .map_err(ctx("count"))?;
    check(
        counts.categories == vec![(new_facet.clone(), 1)],
        &format!("the facets are replaced: {counts:?}"),
    )?;
    check(
        admin_total(store, &text_filter("idxqalpha")).await? == 0,
        "the old text leaves the index at once",
    )?;
    check(
        admin_total(store, &text_filter("idxqbeta")).await? == 1,
        "the new text is found",
    )
}

/// Walk `models_to_index` to the end and report the head it gives `repo`, if any.
async fn listed_to_index<S: MetadataStore>(
    store: &S,
    repo: EntityId,
) -> Result<Option<Digest>, String> {
    let mut after = None;
    loop {
        let page = store
            .models_to_index(after, 50)
            .await
            .map_err(ctx("models to index"))?;
        let Some(last) = page.last() else {
            return Ok(None);
        };
        if let Some((_, head)) = page.iter().find(|(found, _)| found.id == repo) {
            return Ok(Some(*head));
        }
        after = Some(last.0.id);
    }
}

/// A repository with a head and no index is listed; once indexed it no longer is.
async fn models_to_index_before_and_after<S: MetadataStore>(store: &S) -> Result<(), String> {
    let label = "mtiq";
    let owner = format!("{label}own");
    let owner_id = make_account(store, &owner).await?;
    let pending = make_repo(
        store,
        &owner,
        &format!("{label}-pending"),
        Visibility::Public,
    )
    .await?;
    let unpushed = make_repo(
        store,
        &owner,
        &format!("{label}-unpushed"),
        Visibility::Public,
    )
    .await?;
    let revision = push(store, &pending, owner_id, None, "mtiq-pending").await?;
    check(
        listed_to_index(store, pending.id).await? == Some(revision),
        "a repository whose head is not indexed is listed with that head",
    )?;
    check(
        listed_to_index(store, unpushed.id).await?.is_none(),
        "a repository with nothing pushed is not listed",
    )?;
    index(store, model(&pending, revision, AT, 1, &[], "card")).await?;
    check(
        listed_to_index(store, pending.id).await?.is_none(),
        "an indexed head is no longer listed",
    )
}
