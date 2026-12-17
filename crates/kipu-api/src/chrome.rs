// SPDX-License-Identifier: Apache-2.0
//! The facts about a model that every model page's head shows: the branches and tags of the
//! revision menu and the counters on the Files and History tabs.

use kipu_core::Digest;
use kipu_meta::Repo;
use kipu_web::models::RefLink;

use crate::state::AppState;

/// Branch and tag prefixes, removed from names shown to people.
const HEADS: &str = "refs/heads/";
const TAGS: &str = "refs/tags/";

/// Owned data behind a page head.
#[derive(Debug, Default)]
pub(crate) struct Chrome {
    /// `(name, is_tag)`, branches first.
    refs: Vec<(String, bool)>,
    pub(crate) file_count: Option<usize>,
    pub(crate) revision_count: Option<u64>,
}

impl Chrome {
    /// The links the revision menu shows, borrowing from this value.
    pub(crate) fn links(&self) -> Vec<RefLink<'_>> {
        self.refs
            .iter()
            .map(|(name, is_tag)| RefLink {
                name,
                is_tag: *is_tag,
            })
            .collect()
    }
}

/// Load the menu and counters for `repo` at `head`. A failed lookup leaves that part out; the
/// page is still worth showing.
pub(crate) async fn load(state: &AppState, repo: &Repo, head: Option<Digest>) -> Chrome {
    let meta = state.meta.as_ref();
    let refs = match meta.list_refs(repo.id).await {
        Ok(records) => records
            .into_iter()
            .filter_map(|r| short_ref(&r.name))
            .collect(),
        Err(err) => {
            tracing::warn!(error = %err, "listing references for a page failed");
            Vec::new()
        }
    };
    let revision_count = meta.count_revisions(repo.id).await.ok();
    let file_count = match head {
        Some(head) => meta
            .revision_totals(repo.id, head)
            .await
            .ok()
            .and_then(|(files, _)| usize::try_from(files).ok()),
        None => None,
    };
    Chrome {
        refs,
        file_count,
        revision_count,
    }
}

/// `(short name, is_tag)` of a full reference name.
fn short_ref(full: &str) -> Option<(String, bool)> {
    if let Some(name) = full.strip_prefix(HEADS) {
        return Some((name.to_owned(), false));
    }
    full.strip_prefix(TAGS).map(|name| (name.to_owned(), true))
}
