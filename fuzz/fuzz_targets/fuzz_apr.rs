// SPDX-License-Identifier: Apache-2.0
//! `.apr` files and their provenance objects are untrusted input. The header and metadata
//! readers never panic, a metadata range stays inside the file and under the size limit, the
//! metadata text fields are cut to their limit, and the provenance lists stay bounded.

#![no_main]

use kipu_core::apr::{parse_header, parse_metadata, AprHeader, HEADER_LEN, MAX_METADATA};
use kipu_core::provenance::Provenance;
use libfuzzer_sys::fuzz_target;

/// The bytes of the metadata section that a header points at, when they lie inside `data`.
fn metadata_slice<'data>(data: &'data [u8], header: &AprHeader) -> Option<&'data [u8]> {
    let range = header.metadata.as_ref()?;
    let start = usize::try_from(range.start).ok()?;
    let end = usize::try_from(range.end).ok()?;
    data.get(start..end)
}

/// Checks that hold for every header the reader returns.
fn check_header(header: &AprHeader, file_size: u64) {
    if let Some(range) = &header.metadata {
        assert!(range.start >= HEADER_LEN, "{range:?}");
        assert!(range.start < range.end, "{range:?}");
        assert!(range.end <= file_size, "{range:?} in {file_size}");
        assert!(range.end - range.start <= MAX_METADATA, "{range:?}");
    }
}

fn check_provenance(value: &serde_json::Value) {
    let provenance = Provenance::from_value(value);
    assert!(provenance.base_models.len() <= 100);
    assert!(provenance.datasets.len() <= 100);
    assert!(provenance.other.len() <= 100);
    let texts = provenance
        .builder
        .iter()
        .chain(&provenance.base_models)
        .chain(&provenance.datasets)
        .chain(provenance.training_config.iter());
    for text in texts {
        assert!(text.chars().count() <= 500);
    }
}

fuzz_target!(|data: &[u8]| {
    let file_size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if let Some(header) = parse_header(data, file_size) {
        check_header(&header, file_size);
        if let Some(json) = metadata_slice(data, &header) {
            if let Some(metadata) = parse_metadata(json) {
                assert!(metadata.name.map_or(0, |name| name.chars().count()) <= 500);
            }
        }
    }
    let _ = parse_metadata(data);
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) {
        check_provenance(&value);
    }
});
