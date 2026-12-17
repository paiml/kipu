// SPDX-License-Identifier: Apache-2.0
//! Arbitrary bytes into the manifest readers. Accepted canonical bytes must re-encode to the
//! same bytes, because the server stores exactly what it received and recomputes the id from it.

#![no_main]

use kipu_core::manifest::Manifest;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    if let Ok(manifest) = Manifest::from_canonical_bytes(data) {
        let again = manifest
            .to_canonical_bytes()
            .expect("a decoded manifest encodes");
        assert_eq!(again, data, "accepted bytes were not canonical");
        assert!(manifest.revision_id().is_ok());
    }
    if let Ok(value) = serde_json::from_slice::<Value>(data) {
        if let Ok(manifest) = Manifest::from_value(value) {
            let bytes = manifest
                .to_canonical_bytes()
                .expect("a normalized manifest encodes");
            let decoded = Manifest::from_canonical_bytes(&bytes).expect("own output decodes");
            assert_eq!(decoded, manifest);
        }
    }
});
