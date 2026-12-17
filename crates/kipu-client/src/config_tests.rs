// SPDX-License-Identifier: Apache-2.0
//! Tests for configuration, endpoint normalization and the cache location rule.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::config::{cache_dir_from, normalize_endpoint};
use crate::{ClientConfig, ClientError};

#[test]
fn kipu_cache_dir_wins_over_xdg_and_home() {
    let dir = cache_dir_from(
        Some(OsString::from("/srv/cache")),
        Some(OsString::from("/xdg")),
        Some(OsString::from("/home/u")),
    );
    assert_eq!(dir, PathBuf::from("/srv/cache"));
}

#[test]
fn xdg_cache_home_wins_over_home() {
    let dir = cache_dir_from(
        None,
        Some(OsString::from("/xdg")),
        Some(OsString::from("/home/u")),
    );
    assert_eq!(dir, PathBuf::from("/xdg/kipu"));
}

#[test]
fn home_is_the_last_absolute_choice() {
    let dir = cache_dir_from(None, None, Some(OsString::from("/home/u")));
    assert_eq!(dir, PathBuf::from("/home/u/.cache/kipu"));
}

#[test]
fn empty_and_relative_values_are_ignored() {
    let dir = cache_dir_from(
        Some(OsString::from("")),
        Some(OsString::from("relative/xdg")),
        Some(OsString::from("/home/u")),
    );
    assert_eq!(dir, PathBuf::from("/home/u/.cache/kipu"));
}

#[test]
fn without_any_variable_the_fallback_is_relative() {
    assert_eq!(
        cache_dir_from(None, None, None),
        PathBuf::from(".cache/kipu")
    );
}

#[test]
fn endpoint_loses_trailing_slashes() {
    assert_eq!(
        normalize_endpoint("https://kipu.example.internal//").ok(),
        Some("https://kipu.example.internal".to_owned())
    );
    assert_eq!(
        normalize_endpoint("http://127.0.0.1:8080").ok(),
        Some("http://127.0.0.1:8080".to_owned())
    );
}

#[test]
fn endpoint_without_an_http_scheme_or_host_is_refused() {
    for bad in ["", "localhost:8080", "ftp://host", "https://", "https:///"] {
        assert!(
            matches!(normalize_endpoint(bad), Err(ClientError::Config(_))),
            "{bad:?} was accepted"
        );
    }
}

#[test]
fn debug_never_prints_the_token() {
    let config = ClientConfig {
        endpoint: "https://kipu.example.internal".to_owned(),
        token: Some("kipu_secret_value".to_owned()),
        cache_dir: PathBuf::from("/c"),
    };
    let text = format!("{config:?}");
    assert!(!text.contains("kipu_secret_value"), "{text}");
    assert!(text.contains("<redacted>"), "{text}");
}

#[test]
fn debug_shows_an_absent_token_as_none() {
    let config = ClientConfig {
        endpoint: "https://kipu.example.internal".to_owned(),
        token: None,
        cache_dir: PathBuf::from("/c"),
    };
    assert!(format!("{config:?}").contains("token: None"));
}
