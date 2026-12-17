// SPDX-License-Identifier: Apache-2.0
//! Identifier, digest and timestamp parsers: no panics, and whatever parses prints back to
//! something that parses to the same value.

#![no_main]

use kipu_core::timestamp::is_canonical;
use kipu_core::{Digest, EntityId};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if let Ok(digest) = text.parse::<Digest>() {
        assert_eq!(digest.to_string().parse::<Digest>(), Ok(digest));
    }
    if let Ok(id) = text.parse::<EntityId>() {
        assert_eq!(id.to_string().parse::<EntityId>(), Ok(id));
    }
    if is_canonical(text) {
        assert_eq!(text.len(), 20);
        assert!(text.ends_with('Z'));
    }
});
