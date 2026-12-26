// SPDX-License-Identifier: Apache-2.0
//! The `[oidc]` table: the external sign-in service, and the teams that its groups stand for.

use std::collections::BTreeMap;
use std::path::PathBuf;

use kipu_meta::MappedTeam;
use serde::Deserialize;

use crate::config::ConfigError;
use crate::s3_settings::{parse_ref, CredentialRef};
use crate::validate::{is_plain_text, validate_handle};

/// Longest button name, in characters.
const MAX_NAME: usize = 40;
const DEFAULT_NAME: &str = "single sign-on";
const DEFAULT_SCOPES: [&str; 3] = ["openid", "profile", "email"];
const ISSUER_RULE: &str =
    "the https:// address that the service calls itself by, without a query, \
     or an http:// address on this machine";
const CLIENT_RULE: &str = "the client id that the service gave out";
const SECRET_RULE: &str = "env:NAME or file:/absolute/path; a secret is not accepted inline";
const NAME_RULE: &str = "1 to 40 characters without line breaks";
const SCOPES_RULE: &str = "a list of scope names that holds openid";
const CA_RULE: &str = "an absolute path to a PEM file";
const CLAIM_RULE: &str = "the name of the claim that lists the groups";
const CHECK_RULE: &str = "a number of minutes from 1 to 720";
const DEFAULT_CHECK: u16 = 5;
// At most half of the day after which access lapses.
const CHECK_RANGE: std::ops::RangeInclusive<u16> = 1..=720;
const GROUPS_RULE: &str =
    "a table of group = \"organization/team\", together with oidc.groups_claim";

/// What happens when somebody signs in whose identity opens no account yet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NewPeople {
    /// They are refused. People link their identity in their account settings.
    #[default]
    Existing,
    /// They get an account.
    Create,
}

/// The validated `[oidc]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// The address the service calls itself by, compared exactly.
    pub issuer: String,
    /// Client id that the service gave to this server.
    pub client_id: String,
    /// Where the client secret is read from, at startup.
    pub client_secret: CredentialRef,
    /// Name of the service on the sign-in button.
    pub name: String,
    /// Scopes to ask for, `openid` among them.
    pub scopes: Vec<String>,
    /// What happens to people without an account.
    pub accounts: NewPeople,
    /// The claim that lists the groups of a person.
    pub groups_claim: Option<String>,
    /// Teams by group.
    pub groups: BTreeMap<String, MappedTeam>,
    /// Minutes between two checks that the people let in still have access.
    pub check_minutes: u16,
    /// Extra certificate authority to trust for the service, as a PEM file.
    pub ca_file: Option<PathBuf>,
}

/// The `[oidc]` table as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawOidc {
    issuer: String,
    client_id: String,
    client_secret: String,
    name: Option<String>,
    scopes: Option<Vec<String>>,
    #[serde(default)]
    accounts: NewPeople,
    groups_claim: Option<String>,
    #[serde(default)]
    groups: BTreeMap<String, String>,
    check_minutes: Option<u16>,
    ca_file: Option<PathBuf>,
}

fn refuse(key: &'static str, rule: &'static str) -> ConfigError {
    ConfigError::Oidc { key, rule }
}

/// `value` when `ok`, otherwise the refusal of `key`.
fn accept<T>(ok: bool, value: T, key: &'static str, rule: &'static str) -> Result<T, ConfigError> {
    if ok {
        Ok(value)
    } else {
        Err(refuse(key, rule))
    }
}

/// Validate the `[oidc]` table. The secret is not read here.
pub(crate) fn resolve_oidc(raw: RawOidc) -> Result<OidcConfig, ConfigError> {
    let issuer_ok = is_service_address(&raw.issuer) && !raw.issuer.contains(['?', '#']);
    let name = raw.name.unwrap_or_else(|| DEFAULT_NAME.to_owned());
    let name_ok = is_word(&name, MAX_NAME);
    let scopes = raw
        .scopes
        .unwrap_or_else(|| DEFAULT_SCOPES.map(str::to_owned).to_vec());
    let scopes_ok = scopes.iter().any(|scope| scope == "openid")
        && scopes
            .iter()
            .all(|scope| !scope.is_empty() && scope.bytes().all(|b| b.is_ascii_graphic()));
    let ca_ok = raw.ca_file.as_ref().is_none_or(|path| path.is_absolute());
    let claim_ok = raw
        .groups_claim
        .as_deref()
        .is_none_or(|claim| is_word(claim, 200));
    let check_minutes = raw.check_minutes.unwrap_or(DEFAULT_CHECK);
    let groups = resolve_groups(raw.groups, raw.groups_claim.is_some())?;
    Ok(OidcConfig {
        issuer: accept(issuer_ok, raw.issuer, "issuer", ISSUER_RULE)?,
        client_id: accept(
            is_word(&raw.client_id, 500),
            raw.client_id,
            "client_id",
            CLIENT_RULE,
        )?,
        client_secret: parse_ref(&raw.client_secret)
            .map_err(|_| refuse("client_secret", SECRET_RULE))?,
        name: accept(name_ok, name, "name", NAME_RULE)?,
        scopes: accept(scopes_ok, scopes, "scopes", SCOPES_RULE)?,
        accounts: raw.accounts,
        groups_claim: accept(claim_ok, raw.groups_claim, "groups_claim", CLAIM_RULE)?,
        groups,
        check_minutes: accept(
            CHECK_RANGE.contains(&check_minutes),
            check_minutes,
            "check_minutes",
            CHECK_RULE,
        )?,
        ca_file: accept(ca_ok, raw.ca_file, "ca_file", CA_RULE)?,
    })
}

/// Text with 1 to `max` characters, none of them invisible, and not only spaces.
fn is_word(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.chars().count() <= max && is_plain_text(text)
}

/// Read `group = "organization/team"`. Groups without the claim that lists them would do nothing.
fn resolve_groups(
    raw: BTreeMap<String, String>,
    has_claim: bool,
) -> Result<BTreeMap<String, MappedTeam>, ConfigError> {
    let bad = || refuse("groups", GROUPS_RULE);
    if !raw.is_empty() && !has_claim {
        return Err(bad());
    }
    raw.into_iter()
        .map(|(group, target)| {
            let (org, team) = target.split_once('/').ok_or_else(bad)?;
            let org = validate_handle(org).map_err(|_| bad())?;
            if team.is_empty() || team.contains('/') {
                return Err(bad());
            }
            let team = team.to_owned();
            Ok((group, MappedTeam { org, team }))
        })
        .collect()
}

/// Whether secrets may be sent to `address`: https, or http to this machine, for a service that
/// runs next to the server. An address with a user name or a password is refused.
pub(crate) fn is_service_address(address: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(address) else {
        return false;
    };
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    let scheme_ok = url.scheme() == "https" || (url.scheme() == "http" && local);
    scheme_ok && url.host_str().is_some() && url.username().is_empty() && url.password().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    const GOOD: &str = "[oidc]\nissuer = \"https://id.example.org\"\nclient_id = \"kipu\"\n\
         client_secret = \"env:KIPU_OIDC\"\n";

    fn load(extra: &str) -> Result<OidcConfig, ConfigError> {
        Config::from_toml_str(&format!("{GOOD}{extra}")).map(|config| config.oidc.unwrap())
    }

    #[test]
    fn a_minimal_table_gets_careful_defaults() {
        let config = load("").unwrap();
        assert_eq!(config.accounts, NewPeople::Existing);
        assert_eq!(config.scopes, ["openid", "profile", "email"]);
        assert_eq!(config.name, "single sign-on");
        assert_eq!(config.check_minutes, 5);
        assert!(config.groups.is_empty() && config.ca_file.is_none());
        assert!(Config::from_toml_str("").unwrap().oidc.is_none());
    }

    #[test]
    fn groups_name_an_organization_and_a_team() {
        let config = load(
            "accounts = \"create\"\ngroups_claim = \"groups\"\n\
             [oidc.groups]\n\"ML people\" = \"Acme/research\"\n",
        )
        .unwrap();
        assert_eq!(config.accounts, NewPeople::Create);
        let team = &config.groups["ML people"];
        assert_eq!(
            (team.org.as_str(), team.team.as_str()),
            ("acme", "research")
        );
    }

    #[test]
    fn values_that_cannot_work_are_refused_by_name() {
        let cases = [
            ("name = \"\"", "oidc.name"),
            ("name = \"a\\nb\"", "oidc.name"),
            ("scopes = [\"email\"]", "oidc.scopes"),
            ("scopes = [\"openid\", \"a b\"]", "oidc.scopes"),
            ("ca_file = \"ca.pem\"", "oidc.ca_file"),
            ("groups_claim = \" \"", "oidc.groups_claim"),
            ("[oidc.groups]\na = \"acme/x\"", "oidc.groups"),
            (
                "groups_claim = \"g\"\n[oidc.groups]\na = \"acme\"",
                "oidc.groups",
            ),
            (
                "groups_claim = \"g\"\n[oidc.groups]\na = \"acme/x/y\"",
                "oidc.groups",
            ),
            ("check_minutes = 0", "oidc.check_minutes"),
            ("check_minutes = 721", "oidc.check_minutes"),
            ("surprise = 1", "surprise"),
        ];
        for (extra, key) in cases {
            let message = load(extra).unwrap_err().to_string();
            assert!(message.contains(key), "{extra}: {message}");
        }
    }

    #[test]
    fn an_inline_secret_is_refused_and_not_shown() {
        let text = GOOD.replace("env:KIPU_OIDC", "hunter2");
        let message = Config::from_toml_str(&text).unwrap_err().to_string();
        assert!(message.contains("oidc.client_secret"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
    }

    #[test]
    fn secrets_go_only_to_https_or_this_machine() {
        for good in [
            "https://id.example.org/realms/a",
            "http://127.0.0.1:5556/dex",
            "http://localhost:80",
            "http://[::1]:9000",
        ] {
            assert!(is_service_address(good), "{good}");
        }
        for bad in [
            "http://id.example.org",
            "http://127.0.0.1.example.org",
            "http://localhost@example.org",
            "https://user:pass@id.example.org",
            "ftp://localhost",
            "id.example.org",
            "",
        ] {
            assert!(!is_service_address(bad), "{bad}");
        }
    }
}
