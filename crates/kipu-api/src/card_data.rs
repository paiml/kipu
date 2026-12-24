// SPDX-License-Identifier: Apache-2.0
//! What the model page shows about a revision: its card, rendered and sanitized, the metadata
//! parsed from the card's front matter, and metadata derived from the files themselves (sizes,
//! formats, safetensors parameter counts). Derived values come from the stored files and are
//! never taken from the card.

use std::collections::BTreeMap;

use kipu_core::card::{parse_card, parse_model_ref, CardMeta};
use kipu_core::formats::{
    detect, merge, safetensors_header_len, summarize_safetensors, FileFormat, TensorSummary,
};
use kipu_core::provenance::Provenance;
use kipu_core::signing::SignatureState;
use kipu_core::{urls, Digest};
use kipu_meta::{EntryRow, Repo};
use kipu_storage::collect;

use crate::apr_files::{self, AprFile};
use crate::auth::{percent_encode, Auth};
use crate::history::{self, HistoryError};
use crate::models::can_see;
use crate::signatures;
use crate::state::AppState;

/// Most base models that are looked up for one list.
const MAX_LINKED_BASES: usize = 20;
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
    /// What the signatures of the revision are worth; `None` when it is unsigned.
    pub(crate) signature: Option<SignatureState>,
    /// Provenance recorded with the revision; empty when it has none.
    pub(crate) provenance: Provenance,
    /// Each provenance base model with its link, as for `base_models`.
    pub(crate) provenance_bases: Vec<(String, Option<String>)>,
    /// The `.apr` files of the revision that could be read.
    pub(crate) apr: Vec<AprFile>,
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
    let found = signatures::read(state, repo, &[(revision, manifest.author)]).await?;
    let (outcome, card) = read_card(state, repo, &entries, base_path).await;
    let base_models = base_model_links(state, auth, &card.meta.base_model).await;
    let provenance = manifest
        .provenance
        .as_ref()
        .map_or_else(Provenance::default, Provenance::from_value);
    let provenance_bases = base_model_links(state, auth, &provenance.base_models).await;
    Ok(CardData {
        signature: found
            .get(&revision)
            .and_then(|infos| signatures::summary(infos)),
        provenance,
        provenance_bases,
        apr: apr_files::load(state, repo, &entries).await,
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

/// The rendered card, and what became of it.
struct ReadCard {
    html: String,
    warnings: Vec<String>,
    meta: CardMeta,
}

/// The metadata of the card of a revision with these files; empty without a readable card.
pub(crate) async fn card_meta(state: &AppState, repo: &Repo, entries: &[EntryRow]) -> CardMeta {
    match card_text(state, repo, entries).await {
        Ok(text) => parse_card(&text).meta,
        Err(_) => CardMeta::default(),
    }
}

/// The text of the card, or why there is none to show.
async fn card_text(
    state: &AppState,
    repo: &Repo,
    entries: &[EntryRow],
) -> Result<String, CardOutcome> {
    let entry = entries
        .iter()
        .find(|e| e.path == CARD_PATH)
        .ok_or(CardOutcome::Missing)?;
    if entry.size > MAX_CARD_BYTES {
        return Err(CardOutcome::TooLarge);
    }
    read_text(state, repo, &entry.blake3)
        .await
        .ok_or(CardOutcome::Missing)
}

async fn read_card(
    state: &AppState,
    repo: &Repo,
    entries: &[EntryRow],
    base_path: &str,
) -> (CardOutcome, ReadCard) {
    let text = match card_text(state, repo, entries).await {
        Ok(text) => text,
        Err(outcome) => {
            let empty = ReadCard {
                html: String::new(),
                warnings: Vec::new(),
                meta: CardMeta::default(),
            };
            return (outcome, empty);
        }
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

pub(crate) async fn read_range(
    state: &AppState,
    repo: &Repo,
    blake3: &Digest,
    range: std::ops::Range<u64>,
) -> Option<Vec<u8>> {
    let store = state.blobs_of(repo).ok()?;
    let stream = store.get(blake3, Some(range)).await.ok()?;
    collect(stream).await.ok()
}

/// Each base model text, linked when it names a model on this instance that the caller may see.
/// Only the first [`MAX_LINKED_BASES`] are looked up.
pub(crate) async fn base_model_links(
    state: &AppState,
    auth: &Auth,
    texts: &[String],
) -> Vec<(String, Option<String>)> {
    let mut links = Vec::with_capacity(texts.len());
    for (at, text) in texts.iter().enumerate() {
        let href = if at < MAX_LINKED_BASES {
            base_href(state, auth, text).await
        } else {
            None
        };
        links.push((text.clone(), href));
    }
    links
}

/// The page of a base model named `ns/name` or `ns/name@revision`, which is the model at that
/// revision. `None` for text that is not a model reference, a model that does not exist, and
/// one the caller may not see: all three are shown as plain text.
async fn base_href(state: &AppState, auth: &Auth, text: &str) -> Option<String> {
    let (model, revision) = match text.split_once('@') {
        Some((model, revision)) if !revision.is_empty() => (model, Some(revision)),
        Some(_) => return None,
        None => (text, None),
    };
    let (namespace, name) = parse_model_ref(model)?;
    let repo = state
        .meta
        .get_repo(&namespace, &name)
        .await
        .ok()
        .flatten()?;
    if !can_see(auth, &repo) {
        return None;
    }
    let path = urls::model_path(&repo.namespace, &repo.name);
    Some(match revision {
        Some(revision) => format!("{path}?revision={}", percent_encode(revision)),
        None => path,
    })
}
