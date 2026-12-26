// SPDX-License-Identifier: Apache-2.0
//! The person in the claims of an external sign-in: which claims are read, how they are checked
//! and cut, and which of the ID token and the userinfo answer wins.

use std::fmt;

use serde_json::Value;

use crate::oidc_jwt::Claims;
use crate::validate::{is_plain_text, validate_email};

/// The most groups that one person can bring in.
const MAX_GROUPS: usize = 1000;
/// The longest name that is kept, in characters.
const MAX_NAME: usize = 100;

/// A person as the service describes them, checked and cut to what the accounts use.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Person {
    /// The issuer of the ID token, which is the configured one.
    pub issuer: String,
    /// The subject: the identifier that the service gives this person.
    pub subject: String,
    /// The preferred user name, when the service gives a usable one.
    pub preferred_username: Option<String>,
    /// The display name, when the service gives a usable one.
    pub name: Option<String>,
    /// The email address, unless the service says it is not verified.
    pub email: Option<String>,
    /// The groups of the person, in the order given.
    pub groups: Vec<String>,
}

/// Personal data stays out of logs.
impl fmt::Debug for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Person(..)")
    }
}

impl Person {
    /// The person from the ID token, with the userinfo claims filling the gaps. The groups come
    /// from the claim `groups_claim`, and there are none without one.
    pub(crate) fn from_claims(
        issuer: &str,
        id: &Claims,
        info: Option<&Claims>,
        groups_claim: Option<&str>,
    ) -> Self {
        let email = merged(id, info, "email")
            .and_then(Value::as_str)
            .filter(|_| !unverified(id, info))
            .and_then(|email| validate_email(email).ok());
        Self {
            issuer: issuer.to_owned(),
            subject: id
                .get("sub")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            preferred_username: plain_name(merged(id, info, "preferred_username")),
            name: plain_name(merged(id, info, "name")),
            email,
            groups: groups_claim.map_or_else(Vec::new, |path| groups(id, info, path)),
        }
    }
}

/// The groups at `path`. The ID token wins over userinfo.
fn groups(id: &Claims, info: Option<&Claims>, path: &str) -> Vec<String> {
    group_values(id, path)
        .or_else(|| info.and_then(|info| group_values(info, path)))
        .unwrap_or_default()
}

/// The value of a claim by its name, or else by a path of claims separated by dots.
fn claim_at<'a>(claims: &'a Claims, path: &str) -> Option<&'a Value> {
    if let Some(value) = claims.get(path) {
        return Some(value);
    }
    let mut parts = path.split('.');
    let mut current = claims.get(parts.next()?)?;
    for part in parts {
        current = current.get(part)?;
    }
    Some(current)
}

/// The groups in a claim: a list of text, or one text. `None` when the claim is missing.
fn group_values(claims: &Claims, path: &str) -> Option<Vec<String>> {
    let value = claim_at(claims, path)?;
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    Some(
        items
            .into_iter()
            .filter_map(Value::as_str)
            .filter(|group| !group.trim().is_empty() && is_plain_text(group))
            .take(MAX_GROUPS)
            .map(str::to_owned)
            .collect(),
    )
}

/// A top-level claim from the ID token, or else from userinfo.
fn merged<'a>(id: &'a Claims, info: Option<&'a Claims>, name: &str) -> Option<&'a Value> {
    id.get(name)
        .or_else(|| info.and_then(|info| info.get(name)))
}

/// A display text, trimmed and cut to [`MAX_NAME`] characters, when it is plain.
fn plain_name(value: Option<&Value>) -> Option<String> {
    let text = value?.as_str()?.trim();
    if text.is_empty() || !is_plain_text(text) {
        return None;
    }
    Some(text.chars().take(MAX_NAME).collect())
}

/// Whether the service says that the email address is not verified.
fn unverified(id: &Claims, info: Option<&Claims>) -> bool {
    match merged(id, info, "email_verified") {
        Some(Value::Bool(verified)) => !verified,
        Some(Value::String(text)) => text == "false",
        _ => false,
    }
}

/// Whether the ID token lacks something that userinfo can give.
pub(crate) fn lacks_claims(id: &Claims, groups_claim: Option<&str>) -> bool {
    let groups_missing = groups_claim.is_some_and(|path| group_values(id, path).is_none());
    !id.contains_key("preferred_username") || !id.contains_key("email") || groups_missing
}
