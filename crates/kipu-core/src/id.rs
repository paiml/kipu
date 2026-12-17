// SPDX-License-Identifier: Apache-2.0
//! Entity identifiers: a type prefix and a `UUIDv7`.

use std::fmt;
use std::str::FromStr;

use uuid::Uuid;

use crate::error::{CoreError, Result};

/// The kind of entity an id names, which fixes its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdKind {
    /// Account (`acct_`).
    Account,
    /// Organization (`org_`).
    Org,
    /// Repository (`repo_`).
    Repo,
    /// Team (`team_`).
    Team,
    /// Signing key (`key_`).
    Key,
    /// API token (`tok_`).
    Token,
    /// Upload session (`up_`).
    Upload,
    /// Request (`req_`).
    Request,
}

impl IdKind {
    const ALL: [IdKind; 8] = [
        IdKind::Account,
        IdKind::Org,
        IdKind::Repo,
        IdKind::Team,
        IdKind::Key,
        IdKind::Token,
        IdKind::Upload,
        IdKind::Request,
    ];

    /// The prefix including the trailing underscore.
    #[must_use]
    pub fn prefix(self) -> &'static str {
        match self {
            IdKind::Account => "acct_",
            IdKind::Org => "org_",
            IdKind::Repo => "repo_",
            IdKind::Team => "team_",
            IdKind::Key => "key_",
            IdKind::Token => "tok_",
            IdKind::Upload => "up_",
            IdKind::Request => "req_",
        }
    }
}

/// A typed identifier such as `acct_0194f3c2-...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntityId {
    kind: IdKind,
    uuid: Uuid,
}

impl EntityId {
    /// Mint a fresh id of `kind` from a `UUIDv7`.
    #[must_use]
    pub fn generate(kind: IdKind) -> Self {
        Self {
            kind,
            uuid: Uuid::now_v7(),
        }
    }

    /// The kind of entity.
    #[must_use]
    pub fn kind(&self) -> IdKind {
        self.kind
    }

    /// The underlying UUID.
    #[must_use]
    pub fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// Parse `text`, requiring it to carry the prefix of `expected`.
    pub fn parse_as(expected: IdKind, text: &str) -> Result<Self> {
        let id: Self = text.parse()?;
        if id.kind == expected {
            Ok(id)
        } else {
            Err(CoreError::InvalidId(text.to_owned()))
        }
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.kind.prefix(), self.uuid.hyphenated())
    }
}

impl FromStr for EntityId {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self> {
        let bad = || CoreError::InvalidId(s.to_owned());
        let kind = IdKind::ALL
            .into_iter()
            .find(|k| s.starts_with(k.prefix()))
            .ok_or_else(bad)?;
        let rest = &s[kind.prefix().len()..];
        let uuid = Uuid::parse_str(rest).map_err(|_| bad())?;
        if rest != uuid.hyphenated().to_string() {
            return Err(bad());
        }
        Ok(Self { kind, uuid })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_round_trip_for_every_kind() {
        for kind in IdKind::ALL {
            let id = EntityId::generate(kind);
            assert_eq!(id.to_string().parse::<EntityId>().unwrap(), id);
            assert!(id.to_string().starts_with(kind.prefix()));
        }
    }

    #[test]
    fn parse_as_rejects_wrong_kind_and_garbage() {
        let id = EntityId::generate(IdKind::Repo).to_string();
        assert!(EntityId::parse_as(IdKind::Account, &id).is_err());
        assert!("acct_not-a-uuid".parse::<EntityId>().is_err());
        assert!("zzz_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11"
            .parse::<EntityId>()
            .is_err());
    }
}
