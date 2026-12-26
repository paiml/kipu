// SPDX-License-Identifier: Apache-2.0
//! Validation of setup input: the wizard form and the bootstrap password file.
//!
//! Each rule is a small function that returns a [`FieldError`] naming the form field it
//! concerns. [`answers_from_form`] collects every error at once, so the wizard can show them all.

use kipu_core::names::normalize_namespace;
use kipu_core::Visibility;
use kipu_meta::PSEUDONYM_PREFIX;

use crate::config::normalize_base_url;
use crate::models::CREATABLE;
use crate::setup::SetupAnswers;
use crate::wizard::SetupForm;

/// Fewest characters a password may have.
pub const MIN_PASSWORD_CHARS: usize = 12;
/// Most bytes a password may have; longer input is refused before hashing.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Longest email address accepted.
pub const MAX_EMAIL_BYTES: usize = 254;

const HANDLE_MESSAGE: &str = "Use 2 to 39 letters, digits or hyphens, starting with a letter \
     or digit. Reserved words such as admin are not available.";
pub(crate) const PSEUDONYM_MESSAGE: &str =
    "Handles that start with deleted-user- are kept for erased \
     accounts. Choose another handle.";
const EMAIL_MESSAGE: &str = "Enter an address with one @, such as admin@example.org.";
const PASSWORD_MESSAGE: &str = "Use at least 12 characters, and at most 1024 bytes.";
const MISMATCH_MESSAGE: &str = "The two passwords do not match.";
const BASE_URL_MESSAGE: &str = "Use an http:// or https:// address with a host name.";
const ANONYMOUS_MESSAGE: &str = "Leave empty for off, or tick the box to allow anonymous access.";
const ORG_MESSAGE: &str = "Type admins or members.";
const VISIBILITY_MESSAGE: &str = "Choose public, view_only, internal or private.";

/// One invalid form field and the message to show beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// Name of the form field.
    pub field: &'static str,
    /// Plain-language explanation, safe to show as text.
    pub message: &'static str,
}

impl FieldError {
    /// An error for `field` with `message`.
    #[must_use]
    pub fn new(field: &'static str, message: &'static str) -> Self {
        Self { field, message }
    }
}

/// Who may create organizations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgCreation {
    /// Only instance administrators (the default).
    AdminsOnly,
    /// Any member.
    Members,
}

impl OrgCreation {
    /// Stable name stored in the settings table.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdminsOnly => "admins",
            Self::Members => "members",
        }
    }
}

/// Validate and case-fold an administrator handle. Handles that start with the pseudonym prefix
/// of erased accounts are refused, so that nobody can take over an erased name.
pub fn validate_handle(raw: &str) -> Result<String, FieldError> {
    let handle =
        normalize_namespace(raw.trim()).map_err(|_| FieldError::new("handle", HANDLE_MESSAGE))?;
    if is_pseudonym_handle(&handle) {
        return Err(FieldError::new("handle", PSEUDONYM_MESSAGE));
    }
    Ok(handle)
}

/// Whether a folded handle is in the range that erased accounts are given. Such a handle cannot
/// be claimed by an account or an organization.
#[must_use]
pub fn is_pseudonym_handle(handle: &str) -> bool {
    handle.starts_with(PSEUDONYM_PREFIX)
}

/// Check an email address: one `@`, text on both sides, no whitespace, at most 254 bytes.
pub fn validate_email(raw: &str) -> Result<String, FieldError> {
    let email = raw.trim();
    if is_plausible_email(email) {
        Ok(email.to_owned())
    } else {
        Err(FieldError::new("email", EMAIL_MESSAGE))
    }
}

/// Whether `text` can be shown on one line as it was typed: no control characters, and none of the
/// characters that turn the direction of the text around, which can make a name read as another.
#[must_use]
pub(crate) fn is_plain_text(text: &str) -> bool {
    let turns = |c: char| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    !text.chars().any(|c| c.is_control() || turns(c))
}

/// Whether `email` has one `@`, text on both sides, no whitespace and at most 254 bytes.
#[must_use]
pub(crate) fn is_plausible_email(email: &str) -> bool {
    email.len() <= MAX_EMAIL_BYTES
        && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
}

/// Length rules for a password: at least 12 characters and at most 1024 bytes.
pub fn validate_password_policy(password: &str) -> Result<(), FieldError> {
    let long_enough = password.chars().count() >= MIN_PASSWORD_CHARS;
    let short_enough = password.len() <= MAX_PASSWORD_BYTES;
    if long_enough && short_enough {
        Ok(())
    } else {
        Err(FieldError::new("password", PASSWORD_MESSAGE))
    }
}

/// Check the password against the policy and against its confirmation.
pub fn validate_password(password: &str, confirm: &str) -> Result<String, FieldError> {
    validate_password_policy(password)?;
    if password == confirm {
        Ok(password.to_owned())
    } else {
        Err(FieldError::new("password_confirm", MISMATCH_MESSAGE))
    }
}

/// The public base URL, or `default` when the field is left blank.
pub fn validate_base_url(raw: &str, default: &str) -> Result<String, FieldError> {
    let text = raw.trim();
    if text.is_empty() {
        return Ok(default.to_owned());
    }
    normalize_base_url(text).ok_or_else(|| FieldError::new("base_url", BASE_URL_MESSAGE))
}

/// Anonymous access: blank or off is `false`, `on` or `true` is `true`.
pub fn parse_anonymous(raw: Option<&str>) -> Result<bool, FieldError> {
    match raw.map(str::trim).unwrap_or_default() {
        "" | "off" | "false" => Ok(false),
        "on" | "true" => Ok(true),
        _ => Err(FieldError::new("anonymous_access", ANONYMOUS_MESSAGE)),
    }
}

/// Organization creation: blank or `admins` is the default, `members` allows everyone.
pub fn parse_org_creation(raw: Option<&str>) -> Result<OrgCreation, FieldError> {
    match raw.map(str::trim).unwrap_or_default() {
        "" | "admins" => Ok(OrgCreation::AdminsOnly),
        "members" => Ok(OrgCreation::Members),
        _ => Err(FieldError::new("org_creation", ORG_MESSAGE)),
    }
}

/// Default visibility: blank is `private`, anything else must name a level that a model can be
/// created with.
pub fn parse_visibility(raw: Option<&str>) -> Result<Visibility, FieldError> {
    match raw.map(str::trim).unwrap_or_default() {
        "" => Ok(Visibility::Private),
        text => text
            .parse::<Visibility>()
            .ok()
            .filter(|level| CREATABLE.contains(level))
            .ok_or_else(|| FieldError::new("default_visibility", VISIBILITY_MESSAGE)),
    }
}

/// Validate the whole wizard form. Every invalid field is reported, not just the first.
pub(crate) fn answers_from_form(
    form: &SetupForm,
    default_base_url: &str,
) -> Result<SetupAnswers, Vec<FieldError>> {
    let mut errors = Vec::new();
    let handle = keep(validate_handle(text(form.handle.as_deref())), &mut errors);
    let email = keep(validate_email(text(form.email.as_deref())), &mut errors);
    let password = keep(
        validate_password(
            text(form.password.as_deref()),
            text(form.password_confirm.as_deref()),
        ),
        &mut errors,
    );
    let base_url = keep(
        validate_base_url(text(form.base_url.as_deref()), default_base_url),
        &mut errors,
    );
    let anonymous = keep(
        parse_anonymous(form.anonymous_access.as_deref()),
        &mut errors,
    );
    let org = keep(
        parse_org_creation(form.org_creation.as_deref()),
        &mut errors,
    );
    let visibility = keep(
        parse_visibility(form.default_visibility.as_deref()),
        &mut errors,
    );
    match (
        handle, email, password, base_url, anonymous, org, visibility,
    ) {
        (
            Some(handle),
            Some(email),
            Some(password),
            Some(base_url),
            Some(anonymous_access),
            Some(org_creation),
            Some(default_visibility),
        ) => Ok(SetupAnswers {
            handle,
            email,
            password,
            base_url,
            anonymous_access,
            org_creation,
            default_visibility,
            source: "wizard",
        }),
        _ => Err(errors),
    }
}

/// A form value as text; a missing field counts as empty.
fn text(value: Option<&str>) -> &str {
    value.unwrap_or("")
}

/// Keep a valid value, or record its error and return `None`.
fn keep<T>(result: Result<T, FieldError>, errors: &mut Vec<FieldError>) -> Option<T> {
    result.map_err(|error| errors.push(error)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(password: &str, confirm: &str) -> SetupForm {
        SetupForm {
            token: Some("t".to_owned()),
            csrf: Some("c".to_owned()),
            handle: Some("Ada-Lovelace".to_owned()),
            email: Some("ada@example.org".to_owned()),
            password: Some(password.to_owned()),
            password_confirm: Some(confirm.to_owned()),
            base_url: None,
            anonymous_access: None,
            org_creation: None,
            default_visibility: None,
        }
    }

    #[test]
    fn handle_is_case_folded_and_reserved_names_refused() {
        assert_eq!(validate_handle(" Ada-Lovelace ").unwrap(), "ada-lovelace");
        assert_eq!(validate_handle("admin").unwrap_err().field, "handle");
        assert!(validate_handle("a").is_err());
        assert!(validate_handle("bad name").is_err());
        assert!(validate_handle("-leading").is_err());
    }

    #[test]
    fn email_needs_one_at_sign_with_text_on_both_sides() {
        assert!(validate_email("a@b").is_ok());
        assert!(validate_email("no-at-sign").is_err());
        assert!(validate_email("@host").is_err());
        assert!(validate_email("user@").is_err());
        assert!(validate_email("a@b@c").is_err());
        assert!(validate_email("a b@c").is_err());
    }

    #[test]
    fn password_needs_twelve_characters_and_a_matching_confirmation() {
        assert!(validate_password("elevenchars", "elevenchars").is_err());
        assert_eq!(
            validate_password("twelvechars!", "twelvechars!").unwrap(),
            "twelvechars!"
        );
        let mismatch = validate_password("twelvechars!", "twelvechars?").unwrap_err();
        assert_eq!(mismatch.field, "password_confirm");
    }

    #[test]
    fn password_length_is_counted_in_characters_and_capped_in_bytes() {
        assert!(validate_password_policy("ééééééééééééé").is_ok());
        let too_long = "x".repeat(MAX_PASSWORD_BYTES + 1);
        assert!(validate_password_policy(&too_long).is_err());
    }

    #[test]
    fn base_url_defaults_when_blank_and_is_normalized_otherwise() {
        assert_eq!(validate_base_url("  ", "http://d").unwrap(), "http://d");
        assert_eq!(
            validate_base_url("https://kipu.example.org/", "http://d").unwrap(),
            "https://kipu.example.org"
        );
        assert_eq!(
            validate_base_url("ftp://x", "http://d").unwrap_err().field,
            "base_url"
        );
    }

    #[test]
    fn anonymous_access_is_off_unless_ticked() {
        assert_eq!(parse_anonymous(None), Ok(false));
        assert_eq!(parse_anonymous(Some("")), Ok(false));
        assert_eq!(parse_anonymous(Some("on")), Ok(true));
        assert!(parse_anonymous(Some("yes")).is_err());
    }

    #[test]
    fn org_creation_defaults_to_admins() {
        assert_eq!(parse_org_creation(None), Ok(OrgCreation::AdminsOnly));
        assert_eq!(
            parse_org_creation(Some("members")),
            Ok(OrgCreation::Members)
        );
        assert!(parse_org_creation(Some("everyone")).is_err());
    }

    #[test]
    fn visibility_defaults_to_private_and_uses_storage_names() {
        assert_eq!(parse_visibility(None), Ok(Visibility::Private));
        assert_eq!(
            parse_visibility(Some("view_only")),
            Ok(Visibility::ViewOnly)
        );
        assert!(parse_visibility(Some("view-only")).is_err());
        assert!(parse_visibility(Some("gated")).is_err());
    }

    #[test]
    fn valid_form_becomes_answers_with_defaults_applied() {
        let answers = answers_from_form(&form("twelvechars!", "twelvechars!"), "http://d").unwrap();
        assert_eq!(answers.handle, "ada-lovelace");
        assert_eq!(answers.base_url, "http://d");
        assert!(!answers.anonymous_access);
        assert_eq!(answers.org_creation, OrgCreation::AdminsOnly);
        assert_eq!(answers.default_visibility, Visibility::Private);
        assert_eq!(answers.source, "wizard");
    }

    #[test]
    fn every_invalid_field_is_reported_together() {
        let mut bad = form("short", "other");
        bad.email = Some("nope".to_owned());
        let errors = answers_from_form(&bad, "http://d").unwrap_err();
        let names: Vec<&str> = errors.iter().map(|e| e.field).collect();
        assert!(names.contains(&"email"));
        assert!(names.contains(&"password"));
        assert_eq!(names.len(), 2);
    }
}
