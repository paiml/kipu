// SPDX-License-Identifier: Apache-2.0
//! JSON bodies of the card preview route. The editor form carries the same draft.

use serde::{Deserialize, Serialize};

use crate::card::CardMeta;

/// The front matter fields that the editor has inputs for. An empty value means the key is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CardFields {
    /// SPDX license identifier, or `other`.
    pub license: String,
    /// Human-readable license name.
    pub license_name: String,
    /// Link to the license text.
    pub license_link: String,
    /// Library the model loads with.
    pub library_name: String,
    /// Task the model performs.
    pub pipeline_tag: String,
    /// Languages.
    pub language: Vec<String>,
    /// Free-form tags.
    pub tags: Vec<String>,
    /// Models this one was derived from.
    pub base_model: Vec<String>,
    /// Datasets.
    pub datasets: Vec<String>,
    /// Metric names.
    pub metrics: Vec<String>,
}

impl From<&CardMeta> for CardFields {
    fn from(meta: &CardMeta) -> Self {
        let text = |value: &Option<String>| value.clone().unwrap_or_default();
        Self {
            license: text(&meta.license),
            license_name: text(&meta.license_name),
            license_link: text(&meta.license_link),
            library_name: text(&meta.library_name),
            pipeline_tag: text(&meta.pipeline_tag),
            language: meta.language.clone(),
            tags: meta.tags.clone(),
            base_model: meta.base_model.clone(),
            datasets: meta.datasets.clone(),
            metrics: meta.metrics.clone(),
        }
    }
}

/// How a draft was written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftMode {
    /// Fields and a Markdown body. Front matter that has no field stays as it is in the file.
    #[default]
    Form,
    /// The whole file as text.
    Source,
}

/// A card that is being edited.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CardDraft {
    /// Which of the values below count.
    pub mode: DraftMode,
    /// Revision the editor was opened on, `blake3:` and 64 hex digits; `null` on an empty model.
    pub expected_head: Option<String>,
    /// `form`: the front matter fields.
    pub fields: CardFields,
    /// `form`: the Markdown after the front matter.
    pub body: String,
    /// `source`: the whole file.
    pub text: String,
}

/// `POST /api/v1/models/{ns}/{name}/card/preview` response body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardPreview {
    /// The card as the model page would show it: sanitized HTML.
    pub html: String,
    /// Metadata problems that do not stop the card from being saved.
    pub warnings: Vec<String>,
    /// Problems that do.
    pub errors: Vec<CardProblem>,
}

/// One value that cannot be saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardProblem {
    /// Name of the field in [`CardFields`], or `body`, `text` or `front_matter`.
    pub field: String,
    /// What is wrong with it.
    pub message: String,
}
