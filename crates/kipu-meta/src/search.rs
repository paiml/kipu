// SPDX-License-Identifier: Apache-2.0
//! Records and store operations behind the list of models: the search index of each repository,
//! and finding, filtering, sorting and counting the models that one caller may see.

use async_trait::async_trait;
use kipu_core::{Digest, EntityId};

use crate::{Repo, Result};

/// Longest index text kept for one repository, in bytes.
pub const MAX_INDEX_TEXT: usize = 200 * 1024;

/// What the list of models knows about a repository, taken from the head of its default branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelIndex {
    /// The repository.
    pub repo_id: EntityId,
    /// The head revision that the rest describes.
    pub revision: Digest,
    /// Creation time of that revision, RFC 3339 UTC.
    pub updated_at: String,
    /// Files in the revision.
    pub files: u64,
    /// Bytes of those files.
    pub bytes: u64,
    /// The task followed by the tags, trimmed and lower-cased, once each. The first is the topic.
    pub categories: Vec<String>,
    /// Library name, trimmed and lower-cased.
    pub library: Option<String>,
    /// License, trimmed and lower-cased.
    pub license: Option<String>,
    /// The text that is searched, as [`index_text`] returns it.
    pub body: String,
}

/// Which repositories a caller may see in a list. The store applies it in the query, so that
/// totals, counts and pages never speak of a repository the caller may not see.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Audience {
    /// An instance administrator sees every repository.
    pub everything: bool,
    /// A signed-in caller also sees internal repositories.
    pub signed_in: bool,
    /// Namespaces whose repositories the caller sees whatever their visibility.
    pub namespaces: Vec<String>,
    /// Ids of repositories the caller holds a role on.
    pub repos: Vec<String>,
    /// When not empty, only repositories in these namespaces, whatever else is true: the limit of
    /// an API token.
    pub only_namespaces: Vec<String>,
}

/// The order of a list of models. Ties are ordered by namespace and name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ModelSort {
    /// Newest head revision first; repositories with nothing pushed come last.
    #[default]
    Updated,
    /// By namespace, then name.
    Name,
    /// Largest head revision first; repositories with nothing pushed come last.
    Size,
}

/// Where a page of models starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelStart {
    /// After this many models, in any order.
    Skip(u64),
    /// After this namespace and name. Only [`ModelSort::Name`] can start here.
    After(String, String),
}

/// The filters of the list of models. A filter that is `None` matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelFilter {
    /// Search text. A repository matches when its `namespace/name` contains the text, ignoring
    /// case, or when each word of the text begins a word of its index text.
    pub text: String,
    /// Lower-cased task or tag.
    pub category: Option<String>,
    /// Lower-cased library.
    pub library: Option<String>,
    /// Lower-cased license.
    pub license: Option<String>,
    /// Namespace.
    pub owner: Option<String>,
    /// Lower-cased values that must all be on the model: each is a task, a tag or a library, or
    /// `library:` or `license:` followed by its name.
    pub tags: Vec<String>,
}

/// One model of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundModel {
    /// The repository.
    pub repo: Repo,
    /// `None` when nothing was pushed or the index does not cover the repository yet.
    pub head: Option<FoundHead>,
}

/// What the index says about the head revision of a found model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundHead {
    /// Creation time, RFC 3339 UTC.
    pub updated_at: String,
    /// Files in the revision.
    pub files: u64,
    /// Bytes of those files.
    pub bytes: u64,
    /// The first category.
    pub topic: Option<String>,
}

/// One page of models.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelPage {
    /// The models of the page.
    pub models: Vec<FoundModel>,
    /// How many models match on all pages.
    pub total: u64,
}

/// How many matching models carry each value, most common first and then by value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelCounts {
    /// Tasks and tags.
    pub categories: Vec<(String, u64)>,
    /// Libraries.
    pub libraries: Vec<(String, u64)>,
    /// Licenses.
    pub licenses: Vec<(String, u64)>,
    /// Namespaces.
    pub owners: Vec<(String, u64)>,
}

/// The search index and the list of models. Only active repositories are ever found or counted.
#[async_trait]
pub trait SearchStore: Send + Sync {
    /// Replace the index of a repository. False, changing nothing, when `index.revision` is not
    /// the head of the default branch: a newer push has its own index on the way.
    async fn index_model(&self, index: ModelIndex) -> Result<bool>;
    /// Repositories in any state whose default branch has a head that the index does not
    /// describe, with that head, ordered by repository id and after the id `after`.
    async fn models_to_index(
        &self,
        after: Option<EntityId>,
        limit: u32,
    ) -> Result<Vec<(Repo, Digest)>>;
    /// At most `limit` of the models that match, from `start`. The total counts all of them.
    async fn find_models(
        &self,
        audience: &Audience,
        filter: &ModelFilter,
        sort: ModelSort,
        start: ModelStart,
        limit: u32,
    ) -> Result<ModelPage>;
    /// For the models that match `filter`, at most `limit` values of each kind.
    async fn count_models(
        &self,
        audience: &Audience,
        filter: &ModelFilter,
        limit: u32,
    ) -> Result<ModelCounts>;
}

/// The words of `text`: runs of letters and digits, lower-cased.
pub fn words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_lowercase)
}

/// `text` as the index stores it: its words, one space between them, cut at a word boundary
/// before [`MAX_INDEX_TEXT`]. Both databases then agree on what a word is.
#[must_use]
pub fn index_text(text: &str) -> String {
    let mut kept = String::new();
    for word in words(text) {
        if kept.len() + word.len() + 1 > MAX_INDEX_TEXT {
            break;
        }
        if !kept.is_empty() {
            kept.push(' ');
        }
        kept.push_str(&word);
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_text_keeps_lower_cased_words_only() {
        assert_eq!(
            index_text("  BERT-base, v1.5\n(Größe) "),
            "bert base v1 5 größe"
        );
        assert_eq!(index_text("--- \0 ---"), "");
    }

    #[test]
    fn index_text_is_cut_between_words() {
        let text = "word ".repeat(MAX_INDEX_TEXT);
        let kept = index_text(&text);
        assert!(kept.len() <= MAX_INDEX_TEXT);
        assert!(kept.ends_with(" word"));
    }
}
