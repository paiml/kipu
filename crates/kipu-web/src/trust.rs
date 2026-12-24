// SPDX-License-Identifier: Apache-2.0
//! Trust panels: the badge for what a signature is worth, the signatures of a revision, and the
//! provenance and `.apr` panels of a model. The views hold plain text only, and maud escapes
//! every string, so a hostile name or value is shown as text.

use kipu_core::apr::AprFlag;
use kipu_core::signing::SignatureState;
use maud::{html, Markup};

use crate::card_page::{human_count, lineage_list, string_list, BaseModel};
use crate::icons;
use crate::models::dash_if_empty;

/// Class, label and icon of a signature state. `None` is an unsigned revision.
fn badge_parts(state: Option<SignatureState>) -> (&'static str, &'static str, Markup) {
    match state {
        Some(SignatureState::Verified) => ("badge-public", "Verified", icons::check()),
        Some(SignatureState::RevokedKey) => ("badge-gated", "Revoked key", icons::warning()),
        Some(SignatureState::UnknownKey) => ("badge-view-only", "Unknown key", icons::info()),
        Some(SignatureState::Invalid) => ("badge-danger", "Invalid signature", icons::x()),
        None => ("badge-private", "Unsigned", icons::lock()),
    }
}

/// Signature badge: an icon and a text label, so the state is never shown by colour alone.
#[must_use]
pub fn signature_badge(state: Option<SignatureState>) -> Markup {
    let (class, label, icon) = badge_parts(state);
    html! {
        span class=(format!("badge {class}")) {
            (icon)
            span { (label) }
        }
    }
}

/// One signature of a revision. The key name and fingerprint are empty when the key is not
/// shown to the viewer.
#[derive(Debug, Clone, Copy)]
pub struct SignatureRow<'a> {
    /// What the signature is worth.
    pub state: SignatureState,
    /// Name the key was registered under; empty when it is not shown.
    pub key_name: &'a str,
    /// Fingerprint of the key; empty when it is not shown.
    pub fingerprint: &'a str,
}

/// The trust parts of a revision page: its signatures and its provenance.
#[derive(Debug, Clone, Copy)]
pub struct RevisionTrust<'a> {
    /// Signatures of the revision, in the order the server gives them.
    pub signatures: &'a [SignatureRow<'a>],
    /// Provenance of the revision; `None` or an empty view shows no panel.
    pub provenance: Option<&'a ProvenanceView<'a>>,
}

/// The signature and provenance parts of a revision page.
#[must_use]
pub fn revision_trust(trust: &RevisionTrust<'_>) -> Markup {
    html! {
        (signature_list(trust.signatures))
        @if let Some(view) = trust.provenance {
            (provenance_panel(view))
        }
    }
}

/// The signatures of a revision, with the key name and fingerprint of each. Nothing is shown
/// when the revision has no signature.
#[must_use]
pub fn signature_list(rows: &[SignatureRow<'_>]) -> Markup {
    html! {
        @if !rows.is_empty() {
            section class="trust-panel" aria-label="Signatures" {
                h2 class="rail-title" { "Signatures" }
                ul class="model-list" {
                    @for row in rows {
                        (signature_row(row))
                    }
                }
            }
        }
    }
}

/// One signature: its badge, the key name and the fingerprint.
fn signature_row(row: &SignatureRow<'_>) -> Markup {
    html! {
        li class="model-row" {
            (signature_badge(Some(row.state)))
            span class="model-name" { (key_name_text(row.key_name)) }
            p class="model-summary mono" { (dash_if_empty(row.fingerprint)) }
        }
    }
}

/// The key name, or a sentence when the key is not shown to this viewer.
fn key_name_text(name: &str) -> &str {
    if name.is_empty() {
        "Key not shown"
    } else {
        name
    }
}

/// Provenance of a model revision: who built it, what it was derived from and trained on, and
/// any other keys of the provenance file, shown uninterpreted.
#[derive(Debug, Clone, Copy)]
pub struct ProvenanceView<'a> {
    /// Name of the tool or person that built the revision.
    pub builder: Option<&'a str>,
    /// Models the revision was derived from, linked when the viewer may see them.
    pub base_models: &'a [BaseModel<'a>],
    /// Datasets the revision was trained on.
    pub datasets: &'a [String],
    /// Digest of the training configuration, such as `sha256:...`.
    pub training_config: Option<&'a str>,
    /// Other keys as `(key, compact JSON)` pairs.
    pub other: &'a [(String, String)],
}

impl ProvenanceView<'_> {
    /// Whether nothing is known, in which case no panel is shown.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.builder.is_none()
            && self.base_models.is_empty()
            && self.datasets.is_empty()
            && self.training_config.is_none()
            && self.other.is_empty()
    }
}

/// The provenance panel of the rail or the revision page. Empty when nothing is known.
#[must_use]
pub fn provenance_panel(view: &ProvenanceView<'_>) -> Markup {
    html! {
        @if !view.is_empty() {
            section class="rail-section trust-panel" aria-label="Provenance" {
                h2 class="rail-title" { "Provenance" }
                dl class="rail-facts" {
                    @if let Some(builder) = view.builder {
                        dt { "Built with" }
                        dd { (builder) }
                    }
                    @if !view.base_models.is_empty() {
                        dt { "Base models" }
                        dd { (lineage_list(view.base_models)) }
                    }
                    @if !view.datasets.is_empty() {
                        dt { "Datasets" }
                        dd { (string_list(view.datasets)) }
                    }
                    @if let Some(digest) = view.training_config {
                        dt { "Training config" }
                        dd { code { (digest) } }
                    }
                    @for (key, value) in view.other {
                        dt { (key) }
                        dd { code { (value) } }
                    }
                }
            }
        }
    }
}

/// What a `.apr` file header and its metadata say. Optional fields are `None` when the file
/// does not carry them or they could not be read.
#[derive(Debug, Clone, Copy)]
pub struct AprView<'a> {
    /// Path of the file in the revision.
    pub file: &'a str,
    /// Format version as `(major, minor)`.
    pub version: (u8, u8),
    /// Flags the header sets.
    pub flags: &'a [AprFlag],
    /// Number of tensors in the file.
    pub tensors: Option<u32>,
    /// Model name from the metadata.
    pub name: Option<&'a str>,
    /// Model type from the metadata.
    pub model_type: Option<&'a str>,
    /// Architecture from the metadata.
    pub architecture: Option<&'a str>,
    /// Quantization scheme from the metadata.
    pub quantization: Option<&'a str>,
    /// License from the metadata.
    pub license: Option<&'a str>,
    /// Parameter count from the metadata.
    pub parameters: Option<u64>,
    /// Number of layers from the metadata.
    pub layers: Option<u64>,
    /// Hidden size from the metadata.
    pub hidden_size: Option<u64>,
    /// Context length from the metadata.
    pub context_length: Option<u64>,
    /// Vocabulary size from the metadata.
    pub vocab_size: Option<u64>,
}

/// The `.apr` panel of the rail: one block per file that was read. Empty when no file was read.
#[must_use]
pub fn apr_panel(views: &[AprView<'_>]) -> Markup {
    html! {
        @if !views.is_empty() {
            section class="rail-section trust-panel" aria-label="APR files" {
                h2 class="rail-title" { "APR files" }
                @for view in views {
                    (apr_file(view))
                }
            }
        }
    }
}

/// One `.apr` file: its path, its facts and the notes its header makes.
fn apr_file(view: &AprView<'_>) -> Markup {
    html! {
        div class="apr-file" {
            p { code { (view.file) } }
            dl class="rail-facts" {
                @for (term, value) in apr_rows(view) {
                    dt { (term) }
                    dd { (value) }
                }
            }
            @if view.flags.contains(&AprFlag::Signed) {
                p class="field-hint" { "Signed inside the file; Kipu does not check it." }
            }
            @if view.flags.contains(&AprFlag::Encrypted) {
                p class="field-hint" { "Encrypted; Kipu cannot show what it holds." }
            }
        }
    }
}

/// The rows of one `.apr` file that have a value, in display order.
fn apr_rows(view: &AprView<'_>) -> Vec<(&'static str, String)> {
    let mut rows = vec![(
        "Format",
        format!("APR v{}.{}", view.version.0, view.version.1),
    )];
    let texts = [
        ("Name", view.name),
        ("Model type", view.model_type),
        ("Architecture", view.architecture),
        ("Quantization", view.quantization),
        ("License", view.license),
    ];
    rows.extend(
        texts
            .into_iter()
            .filter_map(|(term, value)| Some((term, value?.to_owned()))),
    );
    let numbers = [
        ("Parameters", view.parameters.map(human_count)),
        ("Tensors", view.tensors.map(|n| n.to_string())),
        ("Layers", view.layers.map(|n| n.to_string())),
        ("Hidden size", view.hidden_size.map(|n| n.to_string())),
        ("Context length", view.context_length.map(|n| n.to_string())),
        ("Vocabulary", view.vocab_size.map(|n| n.to_string())),
    ];
    rows.extend(
        numbers
            .into_iter()
            .filter_map(|(term, value)| Some((term, value?))),
    );
    if view.flags.contains(&AprFlag::Quantized) && view.quantization.is_none() {
        rows.push(("Quantized", "yes".to_owned()));
    }
    if view.flags.contains(&AprFlag::Sharded) {
        rows.push(("Sharded", "yes".to_owned()));
    }
    rows
}

#[cfg(test)]
#[path = "trust_tests.rs"]
pub(crate) mod trust_tests;
