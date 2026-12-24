// SPDX-License-Identifier: Apache-2.0
//! Tests for the trust panels: badge labels and icons, escaping of hostile key names and
//! provenance, the empty states, and the `.apr` rows.

use kipu_core::signing::SignatureState;

use super::*;
use crate::card_page::BaseModel;
use crate::models::models_tests::{ESCAPED, PAYLOAD};

/// Every signature state, with the label its badge shows.
const STATES: [(SignatureState, &str); 4] = [
    (SignatureState::Verified, "Verified"),
    (SignatureState::RevokedKey, "Revoked key"),
    (SignatureState::UnknownKey, "Unknown key"),
    (SignatureState::Invalid, "Invalid signature"),
];

/// A signature row with a plain key name and fingerprint.
fn row(state: SignatureState) -> SignatureRow<'static> {
    SignatureRow {
        state,
        key_name: "laptop",
        fingerprint: "SHA256:abc123",
    }
}

/// A provenance view with nothing in it.
pub(crate) fn empty_provenance() -> ProvenanceView<'static> {
    ProvenanceView {
        builder: None,
        base_models: &[],
        datasets: &[],
        training_config: None,
        other: &[],
    }
}

/// An `.apr` view with nothing but a path and a version.
pub(crate) fn bare_apr(file: &str) -> AprView<'_> {
    AprView {
        file,
        version: (2, 0),
        flags: &[],
        tensors: None,
        name: None,
        model_type: None,
        architecture: None,
        quantization: None,
        license: None,
        parameters: None,
        layers: None,
        hidden_size: None,
        context_length: None,
        vocab_size: None,
    }
}

#[test]
fn every_state_has_its_label_text_and_an_icon() {
    for (state, label) in STATES {
        let out = signature_badge(Some(state)).into_string();
        assert!(out.contains(&format!("<span>{label}</span>")), "{out}");
        assert!(out.contains("<svg"), "no icon for {label}: {out}");
    }
}

#[test]
fn unsigned_is_labelled_as_text() {
    let out = signature_badge(None).into_string();
    assert!(out.contains("<span>Unsigned</span>"), "{out}");
    assert!(out.contains("badge-private"), "{out}");
}

#[test]
fn badge_classes_follow_the_state() {
    let class = |state: Option<SignatureState>| signature_badge(state).into_string();
    assert!(class(Some(SignatureState::Verified)).contains("badge-public"));
    assert!(class(Some(SignatureState::RevokedKey)).contains("badge-gated"));
    assert!(class(Some(SignatureState::UnknownKey)).contains("badge-view-only"));
    assert!(class(Some(SignatureState::Invalid)).contains("badge-danger"));
}

#[test]
fn empty_signature_list_shows_nothing() {
    assert_eq!(signature_list(&[]).into_string(), "");
}

#[test]
fn signature_list_shows_key_name_and_fingerprint() {
    let rows = [row(SignatureState::Verified)];
    let out = signature_list(&rows).into_string();
    assert!(out.contains("laptop"), "{out}");
    assert!(out.contains("SHA256:abc123"), "{out}");
    assert!(out.contains("<span>Verified</span>"), "{out}");
}

#[test]
fn hidden_key_says_so_instead_of_showing_a_name() {
    let rows = [SignatureRow {
        state: SignatureState::UnknownKey,
        key_name: "",
        fingerprint: "",
    }];
    let out = signature_list(&rows).into_string();
    assert!(out.contains("Key not shown"), "{out}");
    assert!(
        out.contains("<p class=\"model-summary mono\">-</p>"),
        "{out}"
    );
}

#[test]
fn hostile_key_name_and_fingerprint_are_escaped() {
    let rows = [SignatureRow {
        state: SignatureState::Verified,
        key_name: PAYLOAD,
        fingerprint: PAYLOAD,
    }];
    let out = signature_list(&rows).into_string();
    assert!(out.contains(ESCAPED), "{out}");
    assert!(!out.contains(PAYLOAD), "raw payload: {out}");
}

#[test]
fn revision_trust_without_provenance_shows_only_signatures() {
    let rows = [row(SignatureState::Invalid)];
    let trust = RevisionTrust {
        signatures: &rows,
        provenance: None,
    };
    let out = revision_trust(&trust).into_string();
    assert!(out.contains("Signatures"), "{out}");
    assert!(!out.contains("Provenance"), "{out}");
}

#[test]
fn empty_provenance_shows_no_panel() {
    let view = empty_provenance();
    assert!(view.is_empty());
    assert_eq!(provenance_panel(&view).into_string(), "");
}

#[test]
fn provenance_with_one_field_shows_the_panel() {
    let view = ProvenanceView {
        builder: Some("kipu push 0.4"),
        ..empty_provenance()
    };
    assert!(!view.is_empty());
    let out = provenance_panel(&view).into_string();
    assert!(out.contains("Provenance"), "{out}");
    assert!(out.contains("<dt>Built with</dt>"), "{out}");
}

#[test]
fn hostile_provenance_is_escaped_everywhere() {
    let models = [BaseModel {
        text: PAYLOAD,
        href: None,
    }];
    let datasets = [PAYLOAD.to_owned()];
    let other = [(PAYLOAD.to_owned(), PAYLOAD.to_owned())];
    let view = ProvenanceView {
        builder: Some(PAYLOAD),
        base_models: &models,
        datasets: &datasets,
        training_config: Some(PAYLOAD),
        other: &other,
    };
    let out = provenance_panel(&view).into_string();
    assert!(!out.contains(PAYLOAD), "raw payload: {out}");
    assert_eq!(out.matches(ESCAPED).count(), 6, "{out}");
}

#[test]
fn base_model_links_only_when_an_href_is_given() {
    let models = [
        BaseModel {
            text: "ada/base",
            href: Some("/models/ada/base"),
        },
        BaseModel {
            text: "hidden/one",
            href: None,
        },
    ];
    let view = ProvenanceView {
        base_models: &models,
        ..empty_provenance()
    };
    let out = provenance_panel(&view).into_string();
    assert!(
        out.contains("<a href=\"/models/ada/base\">ada/base</a>"),
        "{out}"
    );
    assert!(out.contains("hidden/one"), "{out}");
    assert!(!out.contains("<a href=\"\">hidden/one"), "{out}");
}

#[test]
fn empty_apr_list_shows_no_panel() {
    assert_eq!(apr_panel(&[]).into_string(), "");
}

#[test]
fn signed_apr_is_described_as_unchecked() {
    let file = AprView {
        flags: &[AprFlag::Signed],
        ..bare_apr("model.apr")
    };
    let out = apr_panel(&[file]).into_string();
    assert!(
        out.contains("Signed inside the file; Kipu does not check it."),
        "{out}"
    );
}

#[test]
fn apr_rows_show_only_known_values() {
    let file = AprView {
        name: Some("tiny"),
        parameters: Some(7_200_000_000),
        tensors: Some(12),
        ..bare_apr("tiny.apr")
    };
    let out = apr_panel(&[file]).into_string();
    assert!(out.contains("<dt>Format</dt><dd>APR v2.0</dd>"), "{out}");
    assert!(out.contains("<dd>7.2B</dd>"), "{out}");
    assert!(out.contains("<dt>Tensors</dt>"), "{out}");
    assert!(!out.contains("Layers"), "{out}");
    assert!(!out.contains("Sharded"), "{out}");
}

#[test]
fn hostile_apr_metadata_is_escaped() {
    let file = AprView {
        name: Some(PAYLOAD),
        architecture: Some(PAYLOAD),
        ..bare_apr(PAYLOAD)
    };
    let out = apr_panel(&[file]).into_string();
    assert!(!out.contains(PAYLOAD), "raw payload: {out}");
    assert!(out.contains(ESCAPED), "{out}");
}

#[test]
fn encrypted_apr_says_its_contents_are_not_shown() {
    let file = AprView {
        flags: &[AprFlag::Encrypted],
        ..bare_apr("secret.apr")
    };
    let out = apr_panel(&[file]).into_string();
    assert!(out.contains("Encrypted"), "{out}");
}
