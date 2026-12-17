// SPDX-License-Identifier: Apache-2.0
//! Namespace, repository and reference name validation.

use std::ops::RangeInclusive;

use crate::error::{CoreError, Result};
use crate::path::validate_path;

/// Allowed length of a namespace handle, in characters.
const NAMESPACE_LENGTH: RangeInclusive<usize> = 2..=39;
/// Allowed length of a repository name, in characters.
const REPO_NAME_LENGTH: RangeInclusive<usize> = 1..=96;
/// Handles that cannot be claimed because they collide with URL routes.
const RESERVED_NAMESPACES: [&str; 12] = [
    "api", "settings", "orgs", "explore", "admin", "static", "login", "logout", "unlock", "setup",
    "healthz", "new",
];
/// Prefixes that every reference name must start with.
const REF_PREFIXES: [&str; 2] = ["refs/heads/", "refs/tags/"];

/// Validate and case-fold a namespace handle.
///
/// The handle must be ASCII, 2 to 39 characters of `a-z`, `0-9` and `-`, starting
/// with a letter or digit. Upper case is folded to lower case before the checks,
/// and reserved names are refused after folding.
pub fn normalize_namespace(handle: &str) -> Result<String> {
    check_namespace_ascii(handle)?;
    let folded = handle.to_ascii_lowercase();
    check_namespace_length(&folded)?;
    check_namespace_charset(&folded)?;
    check_namespace_start(&folded)?;
    check_not_reserved(&folded)?;
    Ok(folded)
}

/// Validate a repository name: 1 to 96 characters of `a-z`, `A-Z`, `0-9`, `-`, `_` and `.`.
///
/// The name must not start with `.` (which also rules out `.` and `..`) and must
/// not end with `.git`, compared case-insensitively.
pub fn validate_repo_name(name: &str) -> Result<()> {
    check_repo_charset(name)?;
    check_repo_length(name)?;
    check_repo_not_dot_prefixed(name)?;
    check_repo_not_git_suffix(name)
}

/// Validate a full reference name, `refs/heads/<name>` or `refs/tags/<name>`.
///
/// The part after the prefix must be a non-empty path that passes the same rules
/// as a repository file path, so a reference cannot contain traversal.
pub fn validate_ref_name(name: &str) -> Result<()> {
    let rest = REF_PREFIXES
        .iter()
        .find_map(|prefix| name.strip_prefix(*prefix))
        .ok_or_else(|| {
            CoreError::InvalidName(format!(
                "reference {name:?} must start with refs/heads/ or refs/tags/"
            ))
        })?;
    if rest.is_empty() {
        return Err(CoreError::InvalidName(format!(
            "reference {name:?} has no name after its prefix"
        )));
    }
    validate_path(rest).map_err(|err| CoreError::InvalidName(format!("reference {name:?}: {err}")))
}

fn check_namespace_ascii(handle: &str) -> Result<()> {
    match handle.chars().find(|c| !c.is_ascii()) {
        Some(c) => Err(CoreError::InvalidName(format!(
            "namespace contains non-ASCII character {c:?}; only ASCII is allowed"
        ))),
        None => Ok(()),
    }
}

fn check_namespace_length(folded: &str) -> Result<()> {
    let len = folded.len();
    if !NAMESPACE_LENGTH.contains(&len) {
        return Err(CoreError::InvalidName(format!(
            "namespace must be 2 to 39 characters, got {len}"
        )));
    }
    Ok(())
}

fn check_namespace_charset(folded: &str) -> Result<()> {
    match folded
        .chars()
        .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-'))
    {
        Some(c) => Err(CoreError::InvalidName(format!(
            "namespace contains {c:?}; only a-z, 0-9 and '-' are allowed"
        ))),
        None => Ok(()),
    }
}

fn check_namespace_start(folded: &str) -> Result<()> {
    if !folded
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return Err(CoreError::InvalidName(
            "namespace must start with a letter or digit".into(),
        ));
    }
    Ok(())
}

fn check_not_reserved(folded: &str) -> Result<()> {
    if RESERVED_NAMESPACES.contains(&folded) {
        return Err(CoreError::InvalidName(format!(
            "namespace {folded:?} is reserved"
        )));
    }
    Ok(())
}

fn check_repo_charset(name: &str) -> Result<()> {
    match name
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(*c, '-' | '_' | '.')))
    {
        Some(c) => Err(CoreError::InvalidName(format!(
            "repository name contains {c:?}; only a-z, A-Z, 0-9, '-', '_' and '.' are allowed"
        ))),
        None => Ok(()),
    }
}

fn check_repo_length(name: &str) -> Result<()> {
    let len = name.len();
    if !REPO_NAME_LENGTH.contains(&len) {
        return Err(CoreError::InvalidName(format!(
            "repository name must be 1 to 96 characters, got {len}"
        )));
    }
    Ok(())
}

fn check_repo_not_dot_prefixed(name: &str) -> Result<()> {
    if name.starts_with('.') {
        return Err(CoreError::InvalidName(
            "repository name must not start with '.'".into(),
        ));
    }
    Ok(())
}

fn check_repo_not_git_suffix(name: &str) -> Result<()> {
    if name.to_ascii_lowercase().ends_with(".git") {
        return Err(CoreError::InvalidName(
            "repository name must not end with .git".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn namespace_is_invalid(handle: &str) -> bool {
        matches!(normalize_namespace(handle), Err(CoreError::InvalidName(_)))
    }

    fn repo_is_invalid(name: &str) -> bool {
        matches!(validate_repo_name(name), Err(CoreError::InvalidName(_)))
    }

    fn ref_is_invalid(name: &str) -> bool {
        matches!(validate_ref_name(name), Err(CoreError::InvalidName(_)))
    }

    #[test]
    fn accepts_valid_namespaces() {
        let longest = "a".repeat(39);
        for handle in ["ab", "acme", "a-b", "9lives", "team-42", longest.as_str()] {
            assert_eq!(
                normalize_namespace(handle),
                Ok(handle.to_string()),
                "{handle}"
            );
        }
    }

    #[test]
    fn folds_namespace_case_before_checks() {
        assert_eq!(normalize_namespace("ACME"), Ok("acme".to_string()));
        assert_eq!(normalize_namespace("Team-42"), Ok("team-42".to_string()));
        assert_eq!(normalize_namespace("AB"), Ok("ab".to_string()));
    }

    #[test]
    fn rejects_namespace_shorter_than_two_characters() {
        assert!(namespace_is_invalid(""));
        assert!(namespace_is_invalid("a"));
    }

    #[test]
    fn rejects_namespace_longer_than_39_characters() {
        assert_eq!(
            normalize_namespace(&"a".repeat(39)).map(|s| s.len()),
            Ok(39)
        );
        assert!(namespace_is_invalid(&"a".repeat(40)));
    }

    #[test]
    fn rejects_leading_hyphen_and_non_alphanumeric_start() {
        assert!(namespace_is_invalid("-abc"));
        assert!(namespace_is_invalid("-"));
        assert_eq!(
            normalize_namespace("-abc"),
            Err(CoreError::InvalidName(
                "namespace must start with a letter or digit".into()
            ))
        );
    }

    #[test]
    fn rejects_characters_outside_the_charset() {
        for handle in ["ab_c", "ab.c", "ab c", "ab/c", "ab@c", "ab!"] {
            assert!(namespace_is_invalid(handle), "{handle}");
        }
    }

    #[test]
    fn rejects_non_ascii_handles() {
        // Cyrillic a, fullwidth letters, accented letters, and the Kelvin sign
        // (which Unicode lowercasing would turn into ASCII 'k').
        for handle in [
            "\u{430}pple",
            "\u{ff21}\u{ff22}\u{ff23}",
            "caf\u{e9}",
            "\u{212a}ey",
            "\u{130}stanbul",
        ] {
            assert!(namespace_is_invalid(handle), "{handle}");
        }
    }

    #[test]
    fn rejects_reserved_namespaces_in_any_case() {
        for handle in RESERVED_NAMESPACES {
            assert!(namespace_is_invalid(handle), "{handle}");
        }
        assert!(namespace_is_invalid("API"));
        assert!(namespace_is_invalid("Settings"));
        assert_eq!(
            normalize_namespace("Admin"),
            Err(CoreError::InvalidName(
                "namespace \"admin\" is reserved".into()
            ))
        );
    }

    #[test]
    fn reserved_check_is_exact_not_prefix() {
        assert_eq!(normalize_namespace("apis"), Ok("apis".to_string()));
        assert_eq!(normalize_namespace("admins"), Ok("admins".to_string()));
    }

    #[test]
    fn accepts_valid_repo_names() {
        let longest = "x".repeat(96);
        for name in [
            "model",
            "my-model_v1.2",
            "A",
            "UPPER",
            "x.y",
            "git",
            "foo.gitx",
            longest.as_str(),
        ] {
            assert_eq!(validate_repo_name(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn rejects_repo_names_out_of_length_range() {
        assert!(repo_is_invalid(""));
        assert!(repo_is_invalid(&"x".repeat(97)));
    }

    #[test]
    fn rejects_repo_names_with_bad_characters() {
        for name in ["a/b", "a b", "naé", "a:b", "a\0b", "a\\b"] {
            assert!(repo_is_invalid(name), "{name:?}");
        }
    }

    #[test]
    fn rejects_repo_names_starting_with_dot() {
        assert!(repo_is_invalid("."));
        assert!(repo_is_invalid(".."));
        assert!(repo_is_invalid(".hidden"));
        assert!(repo_is_invalid(".git"));
    }

    #[test]
    fn rejects_repo_names_ending_with_git() {
        assert!(repo_is_invalid("foo.git"));
        assert!(repo_is_invalid("foo.GIT"));
        assert!(repo_is_invalid("a.b.git"));
    }

    #[test]
    fn accepts_valid_ref_names() {
        for name in [
            "refs/heads/main",
            "refs/tags/v1.0",
            "refs/heads/feature/x",
            "refs/heads/.x",
        ] {
            assert_eq!(validate_ref_name(name), Ok(()), "{name}");
        }
    }

    #[test]
    fn rejects_ref_names_without_a_known_prefix() {
        for name in [
            "main",
            "heads/main",
            "refs/remotes/x",
            "refs/heads",
            "refs/headsx/a",
            "/refs/heads/a",
        ] {
            assert!(ref_is_invalid(name), "{name}");
        }
    }

    #[test]
    fn rejects_empty_ref_remainder() {
        assert!(ref_is_invalid("refs/heads/"));
        assert!(ref_is_invalid("refs/tags/"));
    }

    #[test]
    fn rejects_traversal_in_ref_names() {
        for name in [
            "refs/heads/a/../b",
            "refs/heads/..",
            "refs/heads/../x",
            "refs/tags/./v1",
            "refs/heads/a//b",
            "refs/heads/a/",
            "refs/heads/a\\b",
            "refs/heads/e\u{301}",
        ] {
            assert!(ref_is_invalid(name), "{name}");
        }
    }

    #[test]
    fn ref_error_names_the_offending_reference() {
        match validate_ref_name("refs/heads/a/../b") {
            Err(CoreError::InvalidName(msg)) => {
                assert!(msg.contains("refs/heads/a/../b"), "{msg}");
                assert!(msg.contains("segment 2"), "{msg}");
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    fn namespace_soup() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-zA-Z0-9_. -]{0,45}",
            "[a-z0-9-]{1,40}",
            Just("API".to_string()),
            Just("\u{212a}ey".to_string()),
        ]
    }

    proptest! {
        #[test]
        fn accepted_namespaces_match_the_grammar(handle in namespace_soup()) {
            if let Ok(folded) = normalize_namespace(&handle) {
                prop_assert!(NAMESPACE_LENGTH.contains(&folded.len()));
                prop_assert!(folded.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'));
                prop_assert!(folded.starts_with(|c: char| c.is_ascii_alphanumeric()));
                prop_assert!(!RESERVED_NAMESPACES.contains(&folded.as_str()));
            }
        }

        #[test]
        fn normalize_namespace_is_idempotent(handle in namespace_soup()) {
            if let Ok(once) = normalize_namespace(&handle) {
                prop_assert_eq!(normalize_namespace(&once), Ok(once.clone()));
            }
        }

        #[test]
        fn arbitrary_names_never_panic(text in any::<String>()) {
            let _ = normalize_namespace(&text);
            let _ = validate_repo_name(&text);
            let _ = validate_ref_name(&text);
        }
    }
}
