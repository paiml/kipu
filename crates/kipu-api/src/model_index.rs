// SPDX-License-Identifier: Apache-2.0
//! The search index of the list of models. What a repository's default branch says about itself
//! (its files, their size, the task, tags, library, license, and the words of its card) is copied
//! into the store after every move of that branch and after every purge of a file it lists. At
//! start-up [`catch_up`] fills in whatever the store does not describe yet.
//!
//! Nothing here fails a request: a repository that cannot be read is logged and left as it was.

use kipu_core::card::{parse_card, CardMeta};
use kipu_core::Digest;
use kipu_meta::{index_text, EntryRow, ModelIndex, Repo};

use crate::card_data::{read_text, CARD_PATH, MAX_CARD_BYTES};
use crate::history;
use crate::state::AppState;

/// Repositories read per page by [`catch_up`].
const CATCH_UP_PAGE: u32 = 200;

/// Any failure while reading what the index needs.
type Failure = Box<dyn std::error::Error + Send + Sync>;

/// The name of the default branch of `repo`, as a reference.
fn default_ref(repo: &Repo) -> String {
    format!("refs/heads/{}", repo.default_branch)
}

/// Index `repo` after a move of `ref_name`. Only a move of the default branch changes the index;
/// the store checks that the revision is still its head when it writes.
pub(crate) async fn after_commit(state: &AppState, repo: &Repo, ref_name: &str) {
    if ref_name == default_ref(repo) {
        refresh(state, repo).await;
    }
}

/// Index `digest`'s repositories again, after the bytes of a file were purged. Each repository
/// whose revisions list the blob is refreshed, so the words of a purged card leave the index.
pub(crate) async fn refresh_for_blob(state: &AppState, digest: Digest) {
    let owners = match state.meta.blob_repos(digest).await {
        Ok(owners) => owners,
        Err(err) => {
            tracing::error!(error = %err, "finding the repositories of a purged blob failed");
            return;
        }
    };
    for (namespace, name) in owners {
        refresh_named(state, &namespace, &name).await;
    }
}

/// Refresh the repository `namespace/name`, when it still exists.
async fn refresh_named(state: &AppState, namespace: &str, name: &str) {
    match state.meta.get_repo(namespace, name).await {
        Ok(Some(repo)) => refresh(state, &repo).await,
        Ok(None) => {}
        Err(err) => tracing::error!(error = %err, "reading a purged blob's repository failed"),
    }
}

/// Copy the head of the default branch of `repo` into the index. A failure is logged; the next
/// move or the next start-up tries again.
pub(crate) async fn refresh(state: &AppState, repo: &Repo) {
    match build(state, repo).await {
        Ok(Some(index)) => store(state, repo, index).await,
        Ok(None) => {}
        Err(err) => {
            tracing::error!(error = %err, repo_id = %repo.id, "reading the search index entry failed");
        }
    }
}

/// Index every repository whose default branch the store does not describe yet, a page at a
/// time. Meant to run in the background at start-up, so an instance that was upgraded or restored
/// fills in its index. A repository that fails is logged and passed over.
pub(crate) async fn catch_up(state: &AppState) {
    let mut after = None;
    loop {
        let page = match state.meta.models_to_index(after, CATCH_UP_PAGE).await {
            Ok(page) => page,
            Err(err) => {
                tracing::error!(error = %err, "listing the models to index failed");
                return;
            }
        };
        let full = page.len() >= usize::try_from(CATCH_UP_PAGE).unwrap_or(usize::MAX);
        for (repo, _) in &page {
            after = Some(repo.id);
            refresh(state, repo).await;
        }
        if !full {
            return;
        }
    }
}

/// The index entry of `repo` at the head of its default branch. `None` when nothing was pushed.
async fn build(state: &AppState, repo: &Repo) -> Result<Option<ModelIndex>, Failure> {
    let store = state.meta.as_ref();
    let Some(head) = store.get_ref(repo.id, &default_ref(repo)).await? else {
        return Ok(None);
    };
    let entries = store.list_entries(repo.id, head).await?;
    let manifest = history::load_manifest(store, repo.id, head)
        .await
        .map_err(|err| format!("{err:?}"))?;
    let card = card_text(state, repo, &entries)
        .await
        .map(|text| parse_card(&text))
        .unwrap_or_default();
    Ok(Some(ModelIndex {
        repo_id: repo.id,
        revision: head,
        updated_at: manifest.created_at,
        files: u64::try_from(entries.len()).unwrap_or(u64::MAX),
        bytes: entries.iter().map(|entry| entry.size).sum(),
        categories: categories(&card.meta),
        library: card.meta.library_name.as_deref().and_then(facet),
        license: card.meta.license.as_deref().and_then(facet),
        body: index_text(&searchable(&card.meta, &card.body)),
    }))
}

/// The text of the card at the head, when there is one that is small enough and still stored.
async fn card_text(state: &AppState, repo: &Repo, entries: &[EntryRow]) -> Option<String> {
    let entry = entries
        .iter()
        .find(|e| e.path == CARD_PATH && e.size <= MAX_CARD_BYTES)?;
    read_text(state, repo, &entry.blake3).await
}

/// The task, then the tags, each trimmed and lower-cased once.
fn categories(card: &CardMeta) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for value in card.pipeline_tag.iter().chain(&card.tags) {
        if let Some(value) = facet(value) {
            if !found.contains(&value) {
                found.push(value);
            }
        }
    }
    found
}

/// A facet value, trimmed and lower-cased; `None` when nothing is left.
fn facet(value: &str) -> Option<String> {
    let value = value.trim().to_lowercase();
    (!value.is_empty()).then_some(value)
}

/// Everything the card says that a search may find, then the card body, one part per line.
fn searchable(card: &CardMeta, body: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    parts.extend(
        card.pipeline_tag
            .iter()
            .chain(&card.tags)
            .chain(&card.base_model)
            .chain(&card.datasets)
            .map(String::as_str),
    );
    parts.extend(
        card.library_name
            .iter()
            .chain(&card.license)
            .map(String::as_str),
    );
    parts.push(body);
    parts.join("\n")
}

/// Write `index`, logging a write that the store refused because the head had moved on.
async fn store(state: &AppState, repo: &Repo, index: ModelIndex) {
    let revision = index.revision;
    match state.meta.index_model(index).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::info!(repo_id = %repo.id, %revision, "the index entry was not the head any more");
        }
        Err(err) => {
            tracing::error!(error = %err, repo_id = %repo.id, "writing the search index entry failed");
        }
    }
}
