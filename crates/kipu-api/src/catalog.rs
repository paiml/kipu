// SPDX-License-Identifier: Apache-2.0
//! The data behind the Models view and the landing page: the query and the order of the list, the
//! pages of models the caller may see, and the counts beside each sidebar choice. Everything comes
//! from the store's list of models, so no card or revision is read per model.

use kipu_core::{urls, Visibility};
use kipu_meta::{
    FoundHead, FoundModel, MetaError, ModelCounts, ModelFilter, ModelSort, ModelStart, Repo,
};
use kipu_web::catalog::{encode_query, FacetGroup, FacetItem};
use kipu_web::dates::human_date;
use kipu_web::models::human_size;
use serde::Deserialize;

use crate::audience::audience_of;
use crate::auth::Auth;
use crate::models::{can_see, default_head};
use crate::state::AppState;

/// Models shown on one page of the Models view.
pub(crate) const PAGE_SIZE: u32 = 30;
/// Most values of each kind the store counts for the sidebar.
const COUNT_LIMIT: u32 = 500;
/// Longest search or filter text kept, in characters.
const MAX_TEXT_CHARS: usize = 100;
/// Most choices shown in a sidebar group, not counting a chosen one.
const MAX_CHOICES: usize = 12;
/// Models read per store call while a namespace is listed.
const NAMESPACE_BATCH: u32 = 200;

/// One sidebar group with owned labels: (title, parameter, choices as (value, count)).
pub(crate) type Counted = (&'static str, &'static str, Vec<(String, usize)>);

/// The query string of the Models view: the search text, the filters, the order and the page.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct ViewQuery {
    #[serde(flatten)]
    pub(crate) filters: Filters,
    pub(crate) sort: Option<String>,
    pub(crate) page: Option<String>,
}

/// The search text and the filters of the Models view, as the query string carries them.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct Filters {
    pub(crate) q: Option<String>,
    pub(crate) category: Option<String>,
    pub(crate) library: Option<String>,
    pub(crate) license: Option<String>,
    pub(crate) owner: Option<String>,
}

/// The filter parameters, in the order they appear in an address.
const PARAMS: [&str; 4] = ["category", "library", "license", "owner"];

fn clean(value: Option<String>) -> Option<String> {
    let kept: String = value?.trim().chars().take(MAX_TEXT_CHARS).collect();
    Some(kept.to_lowercase()).filter(|kept| !kept.is_empty())
}

impl Filters {
    /// The same filters with blank values dropped, long ones cut and the choices lower-cased.
    /// The search text keeps its case.
    pub(crate) fn cleaned(self) -> Self {
        let q: String = self
            .q
            .unwrap_or_default()
            .trim()
            .chars()
            .take(MAX_TEXT_CHARS)
            .collect();
        Self {
            q: Some(q).filter(|q| !q.is_empty()),
            category: clean(self.category),
            library: clean(self.library),
            license: clean(self.license),
            owner: clean(self.owner),
        }
    }

    pub(crate) fn query(&self) -> &str {
        self.q.as_deref().unwrap_or_default()
    }

    fn value(&self, param: &str) -> Option<&str> {
        match param {
            "category" => self.category.as_deref(),
            "library" => self.library.as_deref(),
            "license" => self.license.as_deref(),
            "owner" => self.owner.as_deref(),
            _ => None,
        }
    }

    /// The filters that are on, as (parameter, value).
    pub(crate) fn active(&self) -> Vec<(&'static str, &str)> {
        PARAMS
            .iter()
            .filter_map(|&param| Some((param, self.value(param)?)))
            .collect()
    }

    /// These filters with `param` set to `value`, or turned off when it already is `value`.
    fn toggled(&self, param: &str, value: &str) -> Self {
        let mut next = self.clone();
        let on = self.value(param) == Some(value);
        let slot = match param {
            "category" => &mut next.category,
            "library" => &mut next.library,
            "license" => &mut next.license,
            _ => &mut next.owner,
        };
        *slot = (!on).then(|| value.to_owned());
        next
    }
}

/// The order of the Models view.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sort {
    /// Newest head revision first. The default.
    #[default]
    Updated,
    /// By namespace, then name.
    Name,
    /// Largest head revision first.
    Size,
}

impl Sort {
    /// The order a `sort` parameter asks for. An unknown value is the default: the page is HTML,
    /// so a bad link shows the default list instead of an error.
    pub(crate) fn parse(text: Option<&str>) -> Self {
        match text {
            Some("name") => Self::Name,
            Some("size") => Self::Size,
            _ => Self::Updated,
        }
    }

    /// The keyword that names the order in the address and in the select.
    pub(crate) fn keyword(self) -> &'static str {
        match self {
            Self::Updated => "updated",
            Self::Name => "name",
            Self::Size => "size",
        }
    }

    fn store(self) -> ModelSort {
        match self {
            Self::Updated => ModelSort::Updated,
            Self::Name => ModelSort::Name,
            Self::Size => ModelSort::Size,
        }
    }
}

/// The state of the Models view: its filters, its order and the page asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listing {
    pub(crate) filters: Filters,
    pub(crate) sort: Sort,
    /// The page asked for, from 1.
    pub(crate) page: u32,
}

impl Default for Listing {
    fn default() -> Self {
        Self::with_filters(Filters::default())
    }
}

/// A page number that is not a whole number from 1 is the first page.
fn parse_page(text: Option<&str>) -> u32 {
    text.and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|page| *page >= 1)
        .unwrap_or(1)
}

impl Listing {
    /// The listing a query asks for, with its filters cleaned.
    pub(crate) fn from_query(query: ViewQuery) -> Self {
        Self {
            filters: query.filters.cleaned(),
            sort: Sort::parse(query.sort.as_deref()),
            page: parse_page(query.page.as_deref()),
        }
    }

    /// The first page of `filters` in the default order.
    pub(crate) fn with_filters(filters: Filters) -> Self {
        Self {
            filters,
            sort: Sort::default(),
            page: 1,
        }
    }

    /// The same listing on page `page`.
    pub(crate) fn on_page(&self, page: u32) -> Self {
        Self {
            page,
            ..self.clone()
        }
    }

    /// The listing with `param` set to `value`, or turned off, back on the first page.
    fn toggled(&self, param: &str, value: &str) -> Self {
        Self {
            filters: self.filters.toggled(param, value),
            sort: self.sort,
            page: 1,
        }
    }

    /// The address of this listing. Values that are the default are left out.
    pub(crate) fn href(&self) -> String {
        let mut pairs: Vec<String> = Vec::new();
        if let Some(q) = &self.filters.q {
            pairs.push(format!("q={}", encode_query(q)));
        }
        for (param, value) in self.filters.active() {
            pairs.push(format!("{param}={}", encode_query(value)));
        }
        if self.sort != Sort::Updated {
            pairs.push(format!("sort={}", self.sort.keyword()));
        }
        if self.page > 1 {
            pairs.push(format!("page={}", self.page));
        }
        if pairs.is_empty() {
            "/models".to_owned()
        } else {
            format!("/models?{}", pairs.join("&"))
        }
    }

    /// The store filter of this listing.
    fn model_filter(&self) -> ModelFilter {
        ModelFilter {
            text: self.filters.query().to_owned(),
            category: self.filters.category.clone(),
            library: self.filters.library.clone(),
            license: self.filters.license.clone(),
            owner: self.filters.owner.clone(),
            tags: Vec::new(),
        }
    }

    /// How many models come before this page.
    fn offset(&self) -> u64 {
        u64::from(self.page.saturating_sub(1)) * u64::from(PAGE_SIZE)
    }
}

/// One page of models, with where it sits in the list.
#[derive(Debug, Default)]
pub(crate) struct Found {
    pub(crate) models: Vec<FoundModel>,
    /// How many models match on all pages.
    pub(crate) total: u64,
    /// The page shown: the one asked for, or the last one when that is past the end.
    pub(crate) page: u32,
    /// How many pages there are; at least one.
    pub(crate) pages: u32,
}

/// The number of pages that `total` models make, at least one.
pub(crate) fn pages_of(total: u64) -> u32 {
    let pages = total.div_ceil(u64::from(PAGE_SIZE)).max(1);
    u32::try_from(pages).unwrap_or(u32::MAX)
}

/// The page of `listing` that the caller may see. A page past the end is the last page.
pub(crate) async fn find_page(
    state: &AppState,
    auth: &Auth,
    listing: &Listing,
) -> Result<Found, MetaError> {
    let Some(audience) = audience_of(auth) else {
        return Ok(Found {
            page: 1,
            pages: 1,
            ..Found::default()
        });
    };
    let filter = listing.model_filter();
    let sort = listing.sort.store();
    let first = state
        .meta
        .find_models(
            &audience,
            &filter,
            sort,
            ModelStart::Skip(listing.offset()),
            PAGE_SIZE,
        )
        .await?;
    let pages = pages_of(first.total);
    if listing.page > pages {
        let last = listing.on_page(pages);
        let found = state
            .meta
            .find_models(
                &audience,
                &filter,
                sort,
                ModelStart::Skip(last.offset()),
                PAGE_SIZE,
            )
            .await?;
        return Ok(Found {
            models: found.models,
            total: found.total,
            page: pages,
            pages,
        });
    }
    Ok(Found {
        models: first.models,
        total: first.total,
        page: listing.page,
        pages,
    })
}

/// The newest `limit` models the caller may see, for the landing page.
pub(crate) async fn newest(
    state: &AppState,
    auth: &Auth,
    limit: u32,
) -> Result<Vec<FoundModel>, MetaError> {
    let Some(audience) = audience_of(auth) else {
        return Ok(Vec::new());
    };
    let page = state
        .meta
        .find_models(
            &audience,
            &ModelFilter::default(),
            ModelSort::Updated,
            ModelStart::Skip(0),
            limit,
        )
        .await?;
    Ok(page.models)
}

/// Every model of `namespace` the caller may see, in name order.
pub(crate) async fn namespace_models(
    state: &AppState,
    auth: &Auth,
    namespace: &str,
) -> Result<Vec<FoundModel>, MetaError> {
    let Some(audience) = audience_of(auth) else {
        return Ok(Vec::new());
    };
    let filter = ModelFilter {
        owner: Some(namespace.to_ascii_lowercase()),
        ..ModelFilter::default()
    };
    let mut all: Vec<FoundModel> = Vec::new();
    loop {
        let start = match all.last() {
            None => ModelStart::Skip(0),
            Some(last) => ModelStart::After(last.repo.namespace.clone(), last.repo.name.clone()),
        };
        let page = state
            .meta
            .find_models(&audience, &filter, ModelSort::Name, start, NAMESPACE_BATCH)
            .await?;
        let read = page.models.len();
        all.extend(page.models);
        if read < NAMESPACE_BATCH as usize {
            return Ok(all);
        }
    }
}

/// The sidebar groups for the models that match `listing`: how many carry each value.
pub(crate) async fn counts_for(
    state: &AppState,
    auth: &Auth,
    listing: &Listing,
) -> Result<Vec<Counted>, MetaError> {
    let Some(audience) = audience_of(auth) else {
        return Ok(counts_of(ModelCounts::default(), &listing.filters));
    };
    let counts = state
        .meta
        .count_models(&audience, &listing.model_filter(), COUNT_LIMIT)
        .await?;
    Ok(counts_of(counts, &listing.filters))
}

/// The sidebar groups of `counts`, each with its most common choices and the chosen one.
pub(crate) fn counts_of(counts: ModelCounts, filters: &Filters) -> Vec<Counted> {
    vec![
        (
            "Categories",
            "category",
            top(counts.categories, filters.category.as_deref()),
        ),
        (
            "Libraries",
            "library",
            top(counts.libraries, filters.library.as_deref()),
        ),
        (
            "Licenses",
            "license",
            top(counts.licenses, filters.license.as_deref()),
        ),
        (
            "Owners",
            "owner",
            top(counts.owners, filters.owner.as_deref()),
        ),
    ]
}

/// The most common choices, in the order the store gave them. `keep` stays in the list even when
/// it is not among the most common, so it can always be turned off.
fn top(counted: Vec<(String, u64)>, keep: Option<&str>) -> Vec<(String, usize)> {
    // A value the filter would cut short could never be selected, so it is not offered.
    let mut shown: Vec<(String, usize)> = counted
        .into_iter()
        .filter(|(value, _)| value.chars().count() <= MAX_TEXT_CHARS)
        .map(|(value, count)| (value, usize::try_from(count).unwrap_or(usize::MAX)))
        .collect();
    let kept = shown
        .iter()
        .skip(MAX_CHOICES)
        .find(|(value, _)| Some(value.as_str()) == keep)
        .cloned();
    shown.truncate(MAX_CHOICES);
    shown.extend(kept);
    shown
}

/// The sidebar groups for the counted choices, each link toggling its filter and going back to
/// the first page.
pub(crate) fn facet_groups<'a>(counted: &'a [Counted], listing: &Listing) -> Vec<FacetGroup<'a>> {
    counted
        .iter()
        .map(|(title, param, choices)| FacetGroup {
            title,
            items: choices
                .iter()
                .map(|(value, count)| FacetItem {
                    label: value,
                    href: listing.toggled(param, value).href(),
                    count: *count,
                    active: listing.filters.value(param) == Some(value.as_str()),
                })
                .collect(),
        })
        .collect()
}

/// The addresses of the previous and the next page, when there are those pages.
pub(crate) fn pager_links(
    listing: &Listing,
    page: u32,
    pages: u32,
) -> (Option<String>, Option<String>) {
    let prev = (page > 1).then(|| listing.on_page(page - 1).href());
    let next = (page < pages).then(|| listing.on_page(page + 1).href());
    (prev, next)
}

/// One model as the lists show it.
pub(crate) struct Shown {
    /// `namespace/name`.
    pub(crate) name: String,
    /// The page address of the model.
    pub(crate) href: String,
    pub(crate) visibility: Visibility,
    /// `Updated 16 Dec 2026 · 5 files · 2.8 MB`, or a note that nothing was pushed yet.
    pub(crate) summary: String,
    /// The first category of the model, when it has one.
    pub(crate) topic: Option<String>,
}

/// The rows of the models of `found` that the caller may see, in order. The store applies the same
/// rule, so a model the rule hides is a defect: it is logged and left out.
pub(crate) async fn shown_of(state: &AppState, auth: &Auth, found: Vec<FoundModel>) -> Vec<Shown> {
    let mut shown = Vec::with_capacity(found.len());
    for model in found {
        if !can_see(auth, &model.repo) {
            tracing::error!(
                namespace = %model.repo.namespace,
                name = %model.repo.name,
                "a listed model was hidden from the caller by the rule of the card"
            );
            continue;
        }
        shown.push(shown_one(state, model).await);
    }
    shown
}

async fn shown_one(state: &AppState, model: FoundModel) -> Shown {
    let (summary, topic) = match &model.head {
        Some(head) => (head_line(head), head.topic.clone()),
        None => (unindexed_line(state, &model.repo).await, None),
    };
    let Repo {
        namespace,
        name,
        visibility,
        ..
    } = &model.repo;
    Shown {
        name: format!("{namespace}/{name}"),
        href: urls::model_path(namespace, name),
        visibility: *visibility,
        summary,
        topic,
    }
}

/// The summary of a model whose head the index describes.
fn head_line(head: &FoundHead) -> String {
    let noun = if head.files == 1 { "file" } else { "files" };
    format!(
        "Updated {} · {} {noun} · {}",
        human_date(&head.updated_at),
        head.files,
        human_size(head.bytes)
    )
}

/// The summary of a model the index does not describe yet: nothing pushed, or not indexed yet.
async fn unindexed_line(state: &AppState, repo: &Repo) -> String {
    if default_head(state, repo).await.is_some() {
        "Details not indexed yet".to_owned()
    } else {
        "Nothing pushed yet".to_owned()
    }
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
