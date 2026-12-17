// SPDX-License-Identifier: Apache-2.0
//! Path and name validators: no panics, and normalization is idempotent and lands on a value the
//! validator accepts.

#![no_main]

use kipu_core::names::{normalize_namespace, validate_ref_name, validate_repo_name};
use kipu_core::path::{normalize_path, validate_path};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };

    if validate_path(text).is_ok() {
        assert_eq!(normalize_path(text).as_deref(), Ok(text));
    }
    if let Ok(normal) = normalize_path(text) {
        assert!(
            validate_path(&normal).is_ok(),
            "normalized path was refused"
        );
        assert_eq!(normalize_path(&normal).as_deref(), Ok(normal.as_str()));
    }

    if let Ok(namespace) = normalize_namespace(text) {
        assert_eq!(
            normalize_namespace(&namespace).as_deref(),
            Ok(namespace.as_str())
        );
        assert_eq!(namespace, namespace.to_lowercase());
    }
    let _ = validate_repo_name(text);
    let _ = validate_ref_name(text);
});
