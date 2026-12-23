// SPDX-License-Identifier: Apache-2.0
//! The card that an editor starts from, and the file that a draft becomes.
//!
//! A draft is either form fields with a Markdown body, which are applied to the file at the
//! revision the editor opened, or the whole file as text. Nothing here stores or commits
//! anything; the save path turns the composed text into a blob.

use kipu_core::card::edit::apply_fields;
use kipu_core::card::parse_card;
use kipu_core::wire_card::{CardDraft, CardProblem, DraftMode};
use kipu_core::Digest;
use kipu_meta::Repo;

use crate::card_data::{read_text, CARD_PATH, MAX_CARD_BYTES};
use crate::state::AppState;

/// Front matter warning that marks a block which is not valid YAML.
const YAML_WARNING: &str = "front matter is not valid YAML";
const TOO_LARGE: &str = "The card is larger than 1 MiB. Shorten it before saving.";
const SAVED_TOO_LARGE: &str = "The saved card is larger than 1 MiB, so it cannot be edited here.";

/// Why a draft cannot become a file.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DraftError {
    /// Values that cannot be saved, each at its field.
    Problems(Vec<CardProblem>),
    /// `expected_head` is not a revision of this repository.
    NotFound,
    /// A store failure. The reason went to `tracing`.
    Internal,
}

/// The file at a revision, as the editor starts from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Current {
    /// The revision that was read; `None` for an empty model.
    pub head: Option<Digest>,
    /// The text of `README.md`; empty when the file does not exist.
    pub text: String,
    /// Whether `README.md` exists at `head`.
    pub exists: bool,
}

/// The revision named by `draft.expected_head`. An empty string means none, as a form sends it.
pub(crate) fn head_of(draft: &CardDraft) -> Result<Option<Digest>, DraftError> {
    match draft.expected_head.as_deref() {
        None | Some("") => Ok(None),
        Some(text) => text
            .parse::<Digest>()
            .map(Some)
            .map_err(|_| DraftError::NotFound),
    }
}

/// Read `README.md` at `head`. An unknown revision is [`DraftError::NotFound`].
pub(crate) async fn current(
    state: &AppState,
    repo: &Repo,
    head: Option<Digest>,
) -> Result<Current, DraftError> {
    let missing = Current {
        head,
        text: String::new(),
        exists: false,
    };
    let Some(revision) = head else {
        return Ok(missing);
    };
    let known = state
        .meta
        .get_revision(repo.id, revision)
        .await
        .map_err(|err| internal(&err))?;
    if known.is_none() {
        return Err(DraftError::NotFound);
    }
    let entries = state
        .meta
        .list_entries(repo.id, revision)
        .await
        .map_err(|err| internal(&err))?;
    let Some(entry) = entries.iter().find(|e| e.path == CARD_PATH) else {
        return Ok(missing);
    };
    if entry.size > MAX_CARD_BYTES {
        return Err(problem("text", SAVED_TOO_LARGE));
    }
    let text = read_text(state, repo, &entry.blake3)
        .await
        .ok_or(DraftError::Internal)?;
    Ok(Current {
        head,
        text,
        exists: true,
    })
}

/// The complete file that `draft` describes. Form mode applies the fields to the file at
/// `expected_head`; source mode takes the text as it is, with line endings that match that file.
pub(crate) async fn compose(
    state: &AppState,
    repo: &Repo,
    draft: &CardDraft,
) -> Result<String, DraftError> {
    let head = head_of(draft)?;
    let saved = current(state, repo, head).await?;
    let text = match draft.mode {
        DraftMode::Form => {
            apply_fields(&saved.text, &draft.fields, &draft.body).map_err(DraftError::Problems)?
        }
        DraftMode::Source => source_text(&saved.text, &draft.text)?,
    };
    check_size(&text, draft.mode)?;
    Ok(text)
}

/// The typed text with LF endings, converted to CRLF when the file it replaces uses CRLF.
/// Front matter that is not valid YAML is a problem of `text`.
fn source_text(current: &str, typed: &str) -> Result<String, DraftError> {
    let lf = typed.replace("\r\n", "\n");
    let text = if current.contains("\r\n") {
        lf.replace('\n', "\r\n")
    } else {
        lf
    };
    let broken = parse_card(&text)
        .warnings
        .into_iter()
        .find(|warning| warning.starts_with(YAML_WARNING));
    match broken {
        Some(reason) => Err(DraftError::Problems(vec![CardProblem {
            field: "text".to_owned(),
            message: reason,
        }])),
        None => Ok(text),
    }
}

/// Refuse a composed file over the size limit, at `body` in form mode and `text` in source mode.
fn check_size(text: &str, mode: DraftMode) -> Result<(), DraftError> {
    if text.len() as u64 <= MAX_CARD_BYTES {
        return Ok(());
    }
    let field = match mode {
        DraftMode::Form => "body",
        DraftMode::Source => "text",
    };
    Err(problem(field, TOO_LARGE))
}

fn problem(field: &str, message: &str) -> DraftError {
    DraftError::Problems(vec![CardProblem {
        field: field.to_owned(),
        message: message.to_owned(),
    }])
}

fn internal(err: &kipu_meta::MetaError) -> DraftError {
    tracing::error!(error = %err, "reading the card failed");
    DraftError::Internal
}
