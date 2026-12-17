// SPDX-License-Identifier: Apache-2.0
//! Repository path validation.

use unicode_normalization::{is_nfc, UnicodeNormalization};

use crate::error::{CoreError, Result};

/// Maximum length of a whole path, in bytes.
const MAX_PATH_BYTES: usize = 1024;
/// Maximum length of one path segment, in bytes.
const MAX_SEGMENT_BYTES: usize = 255;

/// Validate a repository file path (see the data reference, "Canonical manifest").
///
/// The path must be non-empty UTF-8 in Unicode NFC form, use `/` as the only
/// separator, and have no empty, `.` or `..` segment, no leading or trailing
/// `/`, no backslash and no control characters. It may be at most 1024 bytes
/// in total and 255 bytes per segment. Paths are case-sensitive.
pub fn validate_path(path: &str) -> Result<()> {
    const CHECKS: [fn(&str) -> Result<()>; 8] = [
        check_not_empty,
        check_total_length,
        check_no_leading_slash,
        check_no_trailing_slash,
        check_no_backslash,
        check_no_control_characters,
        check_nfc,
        check_segments,
    ];
    CHECKS.iter().try_for_each(|check| check(path))
}

/// Return the NFC form of `path`, provided it is a valid repository path.
///
/// The input is converted to NFC first, so decomposed input such as `e` followed
/// by U+0301 is accepted and returned as the precomposed character.
pub fn normalize_path(path: &str) -> Result<String> {
    let normalized: String = path.nfc().collect();
    validate_path(&normalized)?;
    Ok(normalized)
}

fn invalid(reason: impl Into<String>) -> CoreError {
    CoreError::InvalidPath(reason.into())
}

fn check_not_empty(path: &str) -> Result<()> {
    if path.is_empty() {
        return Err(invalid("path is empty"));
    }
    Ok(())
}

fn check_total_length(path: &str) -> Result<()> {
    match path.len() {
        len if len > MAX_PATH_BYTES => Err(invalid(format!(
            "path is {len} bytes, the limit is {MAX_PATH_BYTES}"
        ))),
        _ => Ok(()),
    }
}

fn check_no_leading_slash(path: &str) -> Result<()> {
    if path.starts_with('/') {
        return Err(invalid("path must not start with '/'"));
    }
    Ok(())
}

fn check_no_trailing_slash(path: &str) -> Result<()> {
    if path.ends_with('/') {
        return Err(invalid("path must not end with '/'"));
    }
    Ok(())
}

fn check_no_backslash(path: &str) -> Result<()> {
    if path.contains('\\') {
        return Err(invalid(
            "backslash is not allowed, use '/' as the separator",
        ));
    }
    Ok(())
}

fn check_no_control_characters(path: &str) -> Result<()> {
    match path.chars().find(|c| c.is_control()) {
        Some(c) => Err(invalid(format!(
            "control character U+{:04X} is not allowed",
            u32::from(c)
        ))),
        None => Ok(()),
    }
}

fn check_nfc(path: &str) -> Result<()> {
    if !is_nfc(path) {
        return Err(invalid(
            "path is not in Unicode NFC form (use normalize_path to convert it)",
        ));
    }
    Ok(())
}

fn check_segments(path: &str) -> Result<()> {
    path.split('/')
        .enumerate()
        .try_for_each(|(index, segment)| check_segment(index + 1, segment))
}

fn check_segment(number: usize, segment: &str) -> Result<()> {
    match segment {
        "" => Err(invalid(format!("segment {number} is empty"))),
        "." | ".." => Err(invalid(format!(
            "segment {number} is {segment:?}, which is not allowed"
        ))),
        _ => check_segment_length(number, segment),
    }
}

fn check_segment_length(number: usize, segment: &str) -> Result<()> {
    match segment.len() {
        len if len > MAX_SEGMENT_BYTES => Err(invalid(format!(
            "segment {number} is {len} bytes, the limit is {MAX_SEGMENT_BYTES}"
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::strategy::ValueTree;

    fn is_invalid_path(path: &str) -> bool {
        matches!(validate_path(path), Err(CoreError::InvalidPath(_)))
    }

    /// Build a path whose segments have the given byte lengths, joined by `/`.
    fn with_segments(lengths: &[usize]) -> String {
        lengths
            .iter()
            .map(|n| "a".repeat(*n))
            .collect::<Vec<_>>()
            .join("/")
    }

    #[test]
    fn accepts_ordinary_relative_paths() {
        for path in [
            "README.md",
            "config.json",
            "weights/model.apr",
            "a/b/c/d.txt",
            "...",
            ".hidden",
            "a-b_c.d",
            "モデル/重み.apr",
        ] {
            assert_eq!(validate_path(path), Ok(()), "{path}");
        }
    }

    #[test]
    fn rejects_empty_path() {
        assert_eq!(
            validate_path(""),
            Err(CoreError::InvalidPath("path is empty".into()))
        );
    }

    #[test]
    fn rejects_dot_and_dotdot_segments() {
        for path in ["a/../b", "..", "../a", "a/..", "./a", "a/.", "."] {
            assert!(is_invalid_path(path), "{path}");
        }
        assert_eq!(
            validate_path("a/../b"),
            Err(CoreError::InvalidPath(
                "segment 2 is \"..\", which is not allowed".into()
            ))
        );
    }

    #[test]
    fn rejects_empty_segments() {
        assert!(is_invalid_path("a//b"));
        assert!(is_invalid_path("a///b"));
        assert_eq!(
            validate_path("a//b"),
            Err(CoreError::InvalidPath("segment 2 is empty".into()))
        );
    }

    #[test]
    fn rejects_leading_and_trailing_slash() {
        assert!(is_invalid_path("/a"));
        assert!(is_invalid_path("a/"));
        assert!(is_invalid_path("/"));
        assert!(is_invalid_path("//"));
    }

    #[test]
    fn rejects_backslash() {
        assert!(is_invalid_path("a\\b"));
        assert!(is_invalid_path("\\"));
        assert!(is_invalid_path("a/..\\b"));
    }

    #[test]
    fn rejects_control_characters() {
        for c in ['\0', '\t', '\n', '\r', '\u{1b}', '\u{7f}', '\u{9f}'] {
            let path = format!("a{c}b");
            assert!(is_invalid_path(&path), "{c:?}");
        }
        assert_eq!(
            validate_path("a\0b"),
            Err(CoreError::InvalidPath(
                "control character U+0000 is not allowed".into()
            ))
        );
    }

    #[test]
    fn requires_nfc_and_normalize_converts_nfd() {
        assert!(is_invalid_path("cafe\u{301}.txt"));
        assert_eq!(validate_path("caf\u{e9}.txt"), Ok(()));
        assert_eq!(
            normalize_path("cafe\u{301}.txt"),
            Ok("caf\u{e9}.txt".to_string())
        );
    }

    #[test]
    fn segment_limit_is_255_bytes() {
        assert_eq!(validate_path(&"a".repeat(255)), Ok(()));
        assert_eq!(
            validate_path(&"a".repeat(256)),
            Err(CoreError::InvalidPath(
                "segment 1 is 256 bytes, the limit is 255".into()
            ))
        );
    }

    #[test]
    fn segment_limit_counts_bytes_not_characters() {
        // "é" is two bytes in UTF-8: 127 of them fit, 128 do not.
        assert_eq!(validate_path(&"é".repeat(127)), Ok(()));
        assert!(is_invalid_path(&"é".repeat(128)));
    }

    #[test]
    fn path_limit_is_1024_bytes() {
        // Every segment is under 255 bytes, so only the total length can fail.
        let at_limit = with_segments(&[255, 255, 255, 254, 1]);
        assert_eq!(at_limit.len(), 1024);
        assert_eq!(validate_path(&at_limit), Ok(()));

        let over_limit = with_segments(&[255, 255, 255, 255, 1]);
        assert_eq!(over_limit.len(), 1025);
        assert_eq!(
            validate_path(&over_limit),
            Err(CoreError::InvalidPath(
                "path is 1025 bytes, the limit is 1024".into()
            ))
        );
    }

    #[test]
    fn paths_are_case_sensitive() {
        assert_eq!(validate_path("Model.apr"), Ok(()));
        assert_eq!(validate_path("model.apr"), Ok(()));
        assert_eq!(normalize_path("Model.apr"), Ok("Model.apr".to_string()));
    }

    #[test]
    fn normalize_rejects_what_validate_rejects() {
        assert!(normalize_path("").is_err());
        assert!(normalize_path("a/../b").is_err());
        assert!(normalize_path("a\\b").is_err());
        assert!(normalize_path(&"a".repeat(256)).is_err());
    }

    #[test]
    fn normalize_checks_length_after_composition() {
        // 128 copies of "e" + U+0301 are 384 bytes decomposed but 256 bytes
        // composed, so the composed form exceeds the 255-byte segment limit.
        let decomposed = "e\u{301}".repeat(128);
        assert!(normalize_path(&decomposed).is_err());
    }

    fn segment() -> impl Strategy<Value = String> {
        // Weighted so that a useful share of generated paths is accepted.
        prop_oneof![
            6 => "[a-z0-9 ._-]{1,8}",
            1 => Just(String::new()),
            1 => Just(".".to_string()),
            1 => Just("..".to_string()),
            1 => Just("\\".to_string()),
            1 => Just("a\u{7}b".to_string()),
            1 => Just("e\u{301}".to_string()),
            1 => Just("\u{e9}".to_string()),
        ]
    }

    fn path_soup() -> impl Strategy<Value = String> {
        prop::collection::vec(segment(), 1..6).prop_map(|parts| parts.join("/"))
    }

    #[test]
    fn generated_paths_include_accepted_ones() {
        let mut runner = proptest::test_runner::TestRunner::default();
        let accepted = (0..200)
            .filter(|_| {
                let tree = path_soup().new_tree(&mut runner).expect("generate");
                validate_path(&tree.current()).is_ok()
            })
            .count();
        assert!(
            accepted >= 20,
            "only {accepted} of 200 generated paths were accepted"
        );
    }

    proptest! {
        #[test]
        fn accepted_paths_have_no_empty_or_dot_segments(path in path_soup()) {
            if validate_path(&path).is_ok() {
                prop_assert!(path
                    .split('/')
                    .all(|s| !s.is_empty() && s != "." && s != ".."));
            }
        }

        #[test]
        fn normalize_path_is_idempotent(path in path_soup()) {
            if let Ok(once) = normalize_path(&path) {
                prop_assert_eq!(normalize_path(&once), Ok(once.clone()));
            }
        }

        #[test]
        fn normalized_output_is_valid_and_nfc(path in path_soup()) {
            if let Ok(out) = normalize_path(&path) {
                prop_assert!(validate_path(&out).is_ok());
                prop_assert!(is_nfc(&out));
            }
        }

        #[test]
        fn arbitrary_strings_never_panic(path in any::<String>()) {
            let _ = validate_path(&path);
            let _ = normalize_path(&path);
        }
    }
}
