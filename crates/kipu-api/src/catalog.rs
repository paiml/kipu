// SPDX-License-Identifier: Apache-2.0
//! The data behind the Models view: the models a caller may see with what their cards say,
//! the filters of the sidebar, and the counts beside each choice.

use std::collections::BTreeMap;
use std::sync::Arc;

use kipu_core::card::CardMeta;
use kipu_meta::Repo;
use kipu_web::catalog::{encode_query, FacetGroup, FacetItem};
use kipu_web::dates::human_date;
use kipu_web::models::human_size;
use serde::Deserialize;

use crate::auth::Auth;
use crate::card_data::card_meta;
use crate::models::{default_head, visible_repos_matching};
use crate::state::AppState;

/// Most models the Models view reads in one request.
const CATALOG_LIMIT: usize = 500;
/// Longest search or filter text kept, in characters.
const MAX_TEXT_CHARS: usize = 100;
/// Most choices shown in a sidebar group.
const MAX_CHOICES: usize = 12;

/// One model as the Models view knows it.
pub(crate) struct Entry {
    pub(crate) repo: Repo,
    /// Creation time of the head revision; `None` when nothing was pushed.
    pub(crate) updated: Option<String>,
    /// `Updated 16 Dec 2026 · 5 files · 2.8 MB`, or a note that nothing was pushed yet.
    pub(crate) summary: String,
    /// Metadata of the head card, read for the entries that need it.
    pub(crate) meta: Option<Arc<CardMeta>>,
}

impl Entry {
    /// Categories of the model: its pipeline task first, then its tags, lower-cased, once each.
    pub(crate) fn categories(&self) -> Vec<String> {
        let Some(meta) = &self.meta else {
            return Vec::new();
        };
        let mut found: Vec<String> = Vec::new();
        for value in meta.pipeline_tag.iter().chain(&meta.tags) {
            let value = value.trim().to_lowercase();
            if !value.is_empty() && !found.contains(&value) {
                found.push(value);
            }
        }
        found
    }

    fn library(&self) -> Option<String> {
        let name = self.meta.as_ref()?.library_name.as_deref()?;
        Some(name.trim().to_lowercase()).filter(|name| !name.is_empty())
    }

    fn license(&self) -> Option<String> {
        let name = self.meta.as_ref()?.license.as_deref()?;
        Some(name.trim().to_lowercase()).filter(|name| !name.is_empty())
    }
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

    /// The address of the Models view with these filters.
    pub(crate) fn href(&self) -> String {
        let mut pairs: Vec<String> = Vec::new();
        if let Some(q) = &self.q {
            pairs.push(format!("q={}", encode_query(q)));
        }
        for (param, value) in self.active() {
            pairs.push(format!("{param}={}", encode_query(value)));
        }
        if pairs.is_empty() {
            "/models".to_owned()
        } else {
            format!("/models?{}", pairs.join("&"))
        }
    }

    /// Whether `entry` passes every filter that is on.
    pub(crate) fn matches(&self, entry: &Entry) -> bool {
        let owner = self
            .owner
            .as_deref()
            .is_none_or(|o| o == entry.repo.namespace);
        let category = self
            .category
            .as_ref()
            .is_none_or(|c| entry.categories().contains(c));
        let library = self.library.is_none() || self.library == entry.library();
        let license = self.license.is_none() || self.license == entry.license();
        owner && category && library && license
    }
}

/// Every model the caller may see whose name contains `needle`, with its head revision's date
/// and summary, newest first. Models with nothing pushed come last, by name.
/// `None` when the store could not list the repositories: that is an error to show, not an
/// empty instance.
pub(crate) async fn load_entries(
    state: &AppState,
    auth: &Auth,
    needle: &str,
) -> Option<Vec<Entry>> {
    let repos = visible_repos_matching(state, auth, None, CATALOG_LIMIT, needle)
        .await
        .ok()?;
    let mut entries = entries_of(state, repos).await;
    sort_newest_first(&mut entries);
    Some(entries)
}

/// The entries of `repos`, in the order given.
pub(crate) async fn entries_of(state: &AppState, repos: Vec<Repo>) -> Vec<Entry> {
    let mut entries = Vec::with_capacity(repos.len());
    for repo in repos {
        let (updated, summary) = head_summary(state, &repo).await;
        entries.push(Entry {
            repo,
            updated,
            summary,
            meta: None,
        });
    }
    entries
}

/// Newest head revision first; models with nothing pushed come last, by name.
fn sort_newest_first(entries: &mut [Entry]) {
    entries.sort_by(|a, b| {
        b.updated
            .cmp(&a.updated)
            .then_with(|| (&a.repo.namespace, &a.repo.name).cmp(&(&b.repo.namespace, &b.repo.name)))
    });
}

/// Read the card metadata of each entry that has a head revision.
pub(crate) async fn read_meta(state: &AppState, entries: &mut [Entry]) {
    for entry in entries {
        if let Some(head) = default_head(state, &entry.repo).await {
            entry.meta = Some(card_meta(state, &entry.repo, head).await);
        }
    }
}

/// When the head revision was made, and the one-line summary of the model.
async fn head_summary(state: &AppState, repo: &Repo) -> (Option<String>, String) {
    let Some(head) = default_head(state, repo).await else {
        return (None, "Nothing pushed yet".to_owned());
    };
    let meta = state.meta.as_ref();
    let created = meta
        .get_revision(repo.id, head)
        .await
        .ok()
        .flatten()
        .map(|record| record.created_at);
    let (files, size) = meta.revision_totals(repo.id, head).await.unwrap_or((0, 0));
    let noun = if files == 1 { "file" } else { "files" };
    let counts = format!("{files} {noun} · {}", human_size(size));
    let summary = match &created {
        Some(at) => format!("Updated {} · {counts}", human_date(at)),
        None => counts,
    };
    (created, summary)
}

/// One sidebar group with owned labels: (title, parameter, choices as (value, count)).
type Counted = (&'static str, &'static str, Vec<(String, usize)>);

/// The choices of each sidebar group over `entries`, most common first. A choice that is on is
/// kept even when it is not among the most common, so it can always be turned off.
pub(crate) fn counts_of(entries: &[Entry], filters: &Filters) -> Vec<Counted> {
    let mut categories: BTreeMap<String, usize> = BTreeMap::new();
    let mut libraries: BTreeMap<String, usize> = BTreeMap::new();
    let mut licenses: BTreeMap<String, usize> = BTreeMap::new();
    let mut owners: BTreeMap<String, usize> = BTreeMap::new();
    for entry in entries {
        for category in entry.categories() {
            *categories.entry(category).or_default() += 1;
        }
        bump(&mut libraries, entry.library());
        bump(&mut licenses, entry.license());
        bump(&mut owners, Some(entry.repo.namespace.clone()));
    }
    vec![
        (
            "Categories",
            "category",
            top(categories, filters.category.as_deref()),
        ),
        (
            "Libraries",
            "library",
            top(libraries, filters.library.as_deref()),
        ),
        (
            "Licenses",
            "license",
            top(licenses, filters.license.as_deref()),
        ),
        ("Owners", "owner", top(owners, filters.owner.as_deref())),
    ]
}

fn bump(counts: &mut BTreeMap<String, usize>, key: Option<String>) {
    if let Some(key) = key {
        *counts.entry(key).or_default() += 1;
    }
}

/// The most common choices: highest count first, then by name. `keep` stays in the list.
fn top(counts: BTreeMap<String, usize>, keep: Option<&str>) -> Vec<(String, usize)> {
    // A value the filter would cut short could never be selected, so it is not offered.
    let mut ordered: Vec<(String, usize)> = counts
        .into_iter()
        .filter(|(value, _)| value.chars().count() <= MAX_TEXT_CHARS)
        .collect();
    ordered.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let kept = ordered
        .iter()
        .skip(MAX_CHOICES)
        .find(|(value, _)| Some(value.as_str()) == keep)
        .cloned();
    ordered.truncate(MAX_CHOICES);
    ordered.extend(kept);
    ordered
}

/// The sidebar groups for the counted choices, each link toggling its filter.
pub(crate) fn facet_groups<'a>(counted: &'a [Counted], filters: &Filters) -> Vec<FacetGroup<'a>> {
    counted
        .iter()
        .map(|(title, param, choices)| FacetGroup {
            title,
            items: choices
                .iter()
                .map(|(value, count)| FacetItem {
                    label: value,
                    href: filters.toggled(param, value).href(),
                    count: *count,
                    active: filters.value(param) == Some(value.as_str()),
                })
                .collect(),
        })
        .collect()
}

#[cfg(test)]
#[path = "catalog_tests.rs"]
mod tests;
