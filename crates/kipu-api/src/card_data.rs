// SPDX-License-Identifier: Apache-2.0
//! What the model page shows about a revision: its card, rendered and sanitized, the metadata
//! parsed from the card's front matter, and metadata derived from the files themselves (sizes,
//! formats, safetensors parameter counts). Derived values come from the stored files and are
//! never taken from the card.

use std::collections::BTreeMap;
use std::sync::Arc;

use kipu_core::card::{parse_card, parse_model_ref, CardMeta};
use kipu_core::formats::{
    detect, merge, safetensors_header_len, summarize_safetensors, FileFormat, TensorSummary,
};
use kipu_core::{urls, Digest};
use kipu_meta::{EntryRow, Repo};
use kipu_storage::collect;

use crate::auth::Auth;
use crate::history::{self, HistoryError};
use crate::models::can_see;
use crate::state::AppState;

/// The card file at the top of a repository.
pub(crate) const CARD_PATH: &str = "README.md";
/// Largest card that is read and rendered, in bytes.
pub(crate) const MAX_CARD_BYTES: u64 = 1024 * 1024;
/// Most safetensors files whose headers are read for a parameter count.
const MAX_HEADER_FILES: usize = 16;

/// How the card file of a revision came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CardOutcome {
    /// Read, parsed and rendered.
    Rendered,
    /// The revision has no `README.md`.
    Missing,
    /// `README.md` is larger than the limit.
    TooLarge,
}

/// Everything the model page needs about one revision.
#[derive(Debug)]
pub(crate) struct CardData {
    pub(crate) outcome: CardOutcome,
    /// Sanitized HTML of the card body; empty unless rendered.
    pub(crate) html: String,
    pub(crate) warnings: Vec<String>,
    pub(crate) meta: CardMeta,
    pub(crate) total_size: u64,
    pub(crate) file_count: usize,
    pub(crate) revision_count: u64,
    pub(crate) last_update: String,
    /// File formats found, with how many files of each, in a stable order.
    pub(crate) formats: Vec<(FileFormat, usize)>,
    pub(crate) tensors: Option<TensorSummary>,
    /// Each `base_model` with the page it links to when it is a visible model on this instance.
    pub(crate) base_models: Vec<(String, Option<String>)>,
}

/// Load the card and derived metadata of `revision`. `base_path` is where relative links in the
/// card resolve, `/models/{ns}/{name}/resolve/{revision}/`.
pub(crate) async fn load(
    state: &AppState,
    auth: &Auth,
    repo: &Repo,
    revision: Digest,
    base_path: &str,
) -> Result<CardData, HistoryError> {
    let meta_store = state.meta.as_ref();
    let entries = meta_store.list_entries(repo.id, revision).await?;
    let manifest = history::load_manifest(meta_store, repo.id, revision).await?;
    let revision_count = meta_store.count_revisions(repo.id).await?;
    let (outcome, card) = read_card(state, repo, &entries, base_path).await;
    let base_models = base_model_links(state, auth, &card.meta.base_model).await;
    Ok(CardData {
        outcome,
        html: card.html,
        warnings: card.warnings,
        meta: card.meta,
        total_size: entries.iter().map(|e| e.size).sum(),
        file_count: entries.len(),
        revision_count,
        last_update: manifest.created_at,
        formats: format_counts(&entries),
        tensors: tensor_summary(state, repo, &entries).await,
        base_models,
    })
}

/// The metadata of the card at `revision`, without rendering it. A missing, oversized or broken
/// card gives empty metadata. Answers come from the cache when the revision was read before.
pub(crate) async fn card_meta(state: &AppState, repo: &Repo, revision: Digest) -> Arc<CardMeta> {
    if let Some(known) = state.card_meta.get(&revision) {
        return known;
    }
    // A store error is not remembered: the next request tries again.
    let Ok(entries) = state.meta.list_entries(repo.id, revision).await else {
        return Arc::new(CardMeta::default());
    };
    let Some(entry) = entries
        .iter()
        .find(|e| e.path == CARD_PATH && e.size <= MAX_CARD_BYTES)
    else {
        return remember(state, revision, CardMeta::default());
    };
    let Some(text) = read_text(state, repo, &entry.blake3).await else {
        return Arc::new(CardMeta::default());
    };
    remember(state, revision, parse_card(&text).meta)
}

/// Keep `meta` as the answer for `revision` and hand it back.
fn remember(state: &AppState, revision: Digest, meta: CardMeta) -> Arc<CardMeta> {
    let meta = Arc::new(meta);
    state.card_meta.put(revision, Arc::clone(&meta));
    meta
}

/// The rendered card, and what became of it.
struct ReadCard {
    html: String,
    warnings: Vec<String>,
    meta: CardMeta,
}

async fn read_card(
    state: &AppState,
    repo: &Repo,
    entries: &[EntryRow],
    base_path: &str,
) -> (CardOutcome, ReadCard) {
    let empty = || ReadCard {
        html: String::new(),
        warnings: Vec::new(),
        meta: CardMeta::default(),
    };
    let Some(entry) = entries.iter().find(|e| e.path == CARD_PATH) else {
        return (CardOutcome::Missing, empty());
    };
    if entry.size > MAX_CARD_BYTES {
        return (CardOutcome::TooLarge, empty());
    }
    let Some(text) = read_text(state, repo, &entry.blake3).await else {
        return (CardOutcome::Missing, empty());
    };
    let card = parse_card(&text);
    let html = kipu_web::markdown::render_card_html(&card.body, base_path);
    let read = ReadCard {
        html,
        warnings: card.warnings,
        meta: card.meta,
    };
    (CardOutcome::Rendered, read)
}

/// A stored blob as text, lossily decoded; `None` when it cannot be read.
pub(crate) async fn read_text(state: &AppState, repo: &Repo, blake3: &Digest) -> Option<String> {
    let store = state.blobs_of(repo).ok()?;
    let stream = store.get(blake3, None).await.ok()?;
    let bytes = collect(stream).await.ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn format_counts(entries: &[EntryRow]) -> Vec<(FileFormat, usize)> {
    let mut counts: BTreeMap<FileFormat, usize> = BTreeMap::new();
    for entry in entries {
        let format = detect(&entry.path);
        if format != FileFormat::Other {
            *counts.entry(format).or_default() += 1;
        }
    }
    counts.into_iter().collect()
}

/// Parameter count and data types from the headers of safetensors files, read with two small
/// ranged reads each.
async fn tensor_summary(
    state: &AppState,
    repo: &Repo,
    entries: &[EntryRow],
) -> Option<TensorSummary> {
    let mut total: Option<TensorSummary> = None;
    let files = entries
        .iter()
        .filter(|e| detect(&e.path) == FileFormat::Safetensors)
        .take(MAX_HEADER_FILES);
    for entry in files {
        if let Some(summary) = header_summary(state, repo, entry).await {
            merge(total.get_or_insert_with(TensorSummary::default), &summary);
        }
    }
    total
}

async fn header_summary(state: &AppState, repo: &Repo, entry: &EntryRow) -> Option<TensorSummary> {
    let first = read_range(state, repo, &entry.blake3, 0..8).await?;
    let length = safetensors_header_len(&first)?;
    if length > entry.size.saturating_sub(8) {
        return None;
    }
    let header = read_range(state, repo, &entry.blake3, 8..8 + length).await?;
    summarize_safetensors(&header)
}

async fn read_range(
    state: &AppState,
    repo: &Repo,
    blake3: &Digest,
    range: std::ops::Range<u64>,
) -> Option<Vec<u8>> {
    let store = state.blobs_of(repo).ok()?;
    let stream = store.get(blake3, Some(range)).await.ok()?;
    collect(stream).await.ok()
}

/// Each `base_model`, linked when it names a model on this instance that the caller may see.
async fn base_model_links(
    state: &AppState,
    auth: &Auth,
    base_models: &[String],
) -> Vec<(String, Option<String>)> {
    let mut links = Vec::with_capacity(base_models.len());
    for text in base_models {
        let href = match parse_model_ref(text) {
            Some((namespace, name)) => visible_href(state, auth, &namespace, &name).await,
            None => None,
        };
        links.push((text.clone(), href));
    }
    links
}

async fn visible_href(
    state: &AppState,
    auth: &Auth,
    namespace: &str,
    name: &str,
) -> Option<String> {
    let repo = state.meta.get_repo(namespace, name).await.ok().flatten()?;
    can_see(auth, &repo).then(|| urls::model_path(&repo.namespace, &repo.name))
}
