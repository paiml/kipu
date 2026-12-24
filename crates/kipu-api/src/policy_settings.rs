// SPDX-License-Identifier: Apache-2.0
//! The `[retention]` and `[notices]` tables: how long sessions and audit events are kept, and the
//! links the pages show in their footer. Each value is checked here, so a bad value stops the
//! server at startup and names the key that is wrong.

use std::ops::RangeInclusive;

use kipu_web::notices::SiteNotices;
use serde::Deserialize;

use crate::config::ConfigError;
use crate::validate::is_plausible_email;

/// Sessions may last from one day to a year.
const SESSION_DAYS: RangeInclusive<i64> = 1..=365;
/// Audit events may be kept for up to one hundred years; 0 keeps them for good.
const AUDIT_DAYS: RangeInclusive<i64> = 1..=36_500;
/// Session lifetime when the table does not name one: seven days.
const DEFAULT_SESSION_DAYS: i64 = 7;
const SESSION_RULE: &str = "a whole number of days from 1 to 365";
const AUDIT_RULE: &str =
    "0 to keep audit events for good, or a whole number of days from 1 to 36500";
const LINK_RULE: &str = "an http:// or https:// address with a host name and no spaces";
const CONTACT_RULE: &str =
    "an email address, or an http:// or https:// address with a host name and no spaces";

/// The `[retention]` table, after validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetentionConfig {
    /// Days a web sign-in lasts. Afterwards the session, its address and its browser name are
    /// deleted, and the cookie no longer signs anyone in.
    pub session_days: i64,
    /// Days audit events are kept. Zero keeps them for good.
    pub audit_days: i64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            session_days: DEFAULT_SESSION_DAYS,
            audit_days: 0,
        }
    }
}

/// The raw `[notices]` table. Every key is optional; an empty value is refused.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub(crate) struct RawNotices {
    privacy_url: Option<String>,
    terms_url: Option<String>,
    abuse_contact: Option<String>,
}

/// Check the `[retention]` values against their ranges.
pub(crate) fn resolve_retention(raw: RetentionConfig) -> Result<RetentionConfig, ConfigError> {
    if !SESSION_DAYS.contains(&raw.session_days) {
        return Err(retention_error("session_days", SESSION_RULE));
    }
    if raw.audit_days != 0 && !AUDIT_DAYS.contains(&raw.audit_days) {
        return Err(retention_error("audit_days", AUDIT_RULE));
    }
    Ok(raw)
}

fn retention_error(key: &'static str, rule: &'static str) -> ConfigError {
    ConfigError::Retention { key, rule }
}

/// Check the `[notices]` values and return the links the pages show.
pub(crate) fn resolve_notices(raw: RawNotices) -> Result<SiteNotices, ConfigError> {
    Ok(SiteNotices {
        privacy_url: checked("privacy_url", raw.privacy_url, is_web_address, LINK_RULE)?,
        terms_url: checked("terms_url", raw.terms_url, is_web_address, LINK_RULE)?,
        abuse_contact: checked("abuse_contact", raw.abuse_contact, is_contact, CONTACT_RULE)?,
        sign_in_service: None,
    })
}

/// Keep `value` when it is absent or passes `accepts`; otherwise name `key` and its rule.
fn checked(
    key: &'static str,
    value: Option<String>,
    accepts: fn(&str) -> bool,
    rule: &'static str,
) -> Result<Option<String>, ConfigError> {
    match value {
        None => Ok(None),
        Some(text) if accepts(&text) => Ok(Some(text)),
        Some(_) => Err(ConfigError::Notice { key, rule }),
    }
}

/// Whether `text` has no whitespace or control characters.
fn is_clean(text: &str) -> bool {
    !text.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether `text` is an http or https address with a host name.
#[must_use]
pub fn is_web_address(text: &str) -> bool {
    let rest = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"));
    rest.is_some_and(|rest| {
        let host = rest.split(['/', '?', '#', ':']).next().unwrap_or_default();
        !host.is_empty() && is_clean(text)
    })
}

/// Whether `text` is a contact the report link can use: an email address with no scheme, or a
/// web address. A colon or a slash in an address is refused, so `javascript:` never gets through.
fn is_contact(text: &str) -> bool {
    is_web_address(text)
        || (is_clean(text) && !text.contains([':', '/']) && is_plausible_email(text))
}
