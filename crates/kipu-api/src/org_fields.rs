// SPDX-License-Identifier: Apache-2.0
//! The rules for an organization's profile fields, and applying an update to a profile.

use kipu_core::wire_orgs::UpdateOrgRequest;
use kipu_meta::{FieldVisibility, OrgProfile};

use crate::validate::{is_plain_text, FieldError};

const MAX_DISPLAY_NAME: usize = 100;
const MAX_DESCRIPTION: usize = 500;
const MAX_WEBSITE: usize = 200;
const DISPLAY_NAME_MESSAGE: &str = "Use 1 to 100 characters without control characters.";
const DESCRIPTION_MESSAGE: &str = "Use up to 500 characters without control characters.";
const WEBSITE_MESSAGE: &str = "Use an http:// or https:// address of up to 200 characters.";
const VISIBILITY_MESSAGE: &str = "Type one of public, signed_in or members.";

/// The display name given, trimmed, or the handle when it is absent or blank.
pub(crate) fn display_name_or_handle(
    raw: Option<&str>,
    handle: &str,
) -> Result<String, FieldError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(handle.to_owned()),
        Some(name) => display_name(name),
    }
}

/// A display name of 1 to 100 characters with no control characters.
fn display_name(raw: &str) -> Result<String, FieldError> {
    let name = raw.trim();
    let valid = (1..=MAX_DISPLAY_NAME).contains(&name.chars().count()) && no_controls(name);
    if valid {
        Ok(name.to_owned())
    } else {
        Err(FieldError::new("display_name", DISPLAY_NAME_MESSAGE))
    }
}

/// A description of up to 500 characters with no control characters; blank is allowed.
fn description(raw: &str) -> Result<String, FieldError> {
    let text = raw.trim();
    if text.chars().count() <= MAX_DESCRIPTION && no_controls(text) {
        Ok(text.to_owned())
    } else {
        Err(FieldError::new("description", DESCRIPTION_MESSAGE))
    }
}

/// A website that is empty, or an `http://` or `https://` address of up to 200 characters.
fn website(raw: &str) -> Result<String, FieldError> {
    let text = raw.trim();
    let is_web_address = ["http://", "https://"]
        .iter()
        .any(|scheme| text.starts_with(scheme) && text.len() > scheme.len());
    let valid = text.is_empty()
        || (is_web_address && text.len() <= MAX_WEBSITE && no_controls_or_spaces(text));
    if valid {
        Ok(text.to_owned())
    } else {
        Err(FieldError::new("website", WEBSITE_MESSAGE))
    }
}

/// Whether `text` has no control characters.
fn no_controls(text: &str) -> bool {
    is_plain_text(text)
}

/// Whether `text` has no control characters and no spaces.
fn no_controls_or_spaces(text: &str) -> bool {
    no_controls(text) && !text.contains(' ')
}

/// A visibility keyword, or `current` when the request did not send the field.
fn visibility(
    field: &'static str,
    raw: Option<&str>,
    current: FieldVisibility,
) -> Result<FieldVisibility, FieldError> {
    raw.map_or(Ok(current), |text| {
        text.parse::<FieldVisibility>()
            .map_err(|_| FieldError::new(field, VISIBILITY_MESSAGE))
    })
}

/// Apply the text fields of an update. Each absent field keeps its stored value.
fn apply_text(profile: &mut OrgProfile, request: &UpdateOrgRequest) -> Result<(), FieldError> {
    let name = request
        .display_name
        .as_deref()
        .unwrap_or(&profile.display_name);
    profile.display_name = display_name(name)?;
    let text = request
        .description
        .as_deref()
        .unwrap_or(&profile.description);
    profile.description = description(text)?;
    let address = request.website.as_deref().unwrap_or(&profile.website);
    profile.website = website(address)?;
    Ok(())
}

/// Apply the visibility and policy fields of an update.
fn apply_flags(profile: &mut OrgProfile, request: &UpdateOrgRequest) -> Result<(), FieldError> {
    profile.display_name_visibility = visibility(
        "display_name_visibility",
        request.display_name_visibility.as_deref(),
        profile.display_name_visibility,
    )?;
    profile.description_visibility = visibility(
        "description_visibility",
        request.description_visibility.as_deref(),
        profile.description_visibility,
    )?;
    profile.website_visibility = visibility(
        "website_visibility",
        request.website_visibility.as_deref(),
        profile.website_visibility,
    )?;
    profile.members_visibility = visibility(
        "members_visibility",
        request.members_visibility.as_deref(),
        profile.members_visibility,
    )?;
    profile.allow_member_repo_create = request
        .allow_member_repo_create
        .unwrap_or(profile.allow_member_repo_create);
    profile.require_signatures = request
        .require_signatures
        .unwrap_or(profile.require_signatures);
    Ok(())
}

/// Validate an update and apply it to `profile`. Nothing changes when a field is invalid.
pub(crate) fn apply_update(
    profile: &mut OrgProfile,
    request: &UpdateOrgRequest,
) -> Result<(), FieldError> {
    let mut next = profile.clone();
    apply_text(&mut next, request)?;
    apply_flags(&mut next, request)?;
    *profile = next;
    Ok(())
}

/// The names of the profile fields that differ, for the audit detail.
pub(crate) fn changed_fields(old: &OrgProfile, new: &OrgProfile) -> Vec<&'static str> {
    [
        ("display_name", old.display_name != new.display_name),
        (
            "display_name_visibility",
            old.display_name_visibility != new.display_name_visibility,
        ),
        ("description", old.description != new.description),
        (
            "description_visibility",
            old.description_visibility != new.description_visibility,
        ),
        ("website", old.website != new.website),
        (
            "website_visibility",
            old.website_visibility != new.website_visibility,
        ),
        (
            "members_visibility",
            old.members_visibility != new.members_visibility,
        ),
        (
            "allow_member_repo_create",
            old.allow_member_repo_create != new.allow_member_repo_create,
        ),
        (
            "require_signatures",
            old.require_signatures != new.require_signatures,
        ),
    ]
    .into_iter()
    .filter(|(_, changed)| *changed)
    .map(|(name, _)| name)
    .collect()
}
