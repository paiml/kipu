// SPDX-License-Identifier: Apache-2.0
//! Roles and visibility levels.

use std::fmt;
use std::str::FromStr;

use crate::error::CoreError;

macro_rules! string_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            /// Stable lowercase name used in storage and the API.
            #[must_use]
            pub fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = CoreError;
            fn from_str(s: &str) -> Result<Self, CoreError> {
                match s {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(CoreError::UnknownValue(s.to_owned())),
                }
            }
        }
    };
}

string_enum!(
    /// Role within an organization, lowest to highest.
    OrgRole { Member => "member", Maintainer => "maintainer", Owner => "owner" }
);

string_enum!(
    /// Role on a repository, lowest to highest. The highest granted role applies.
    RepoRole { Read => "read", Write => "write", Admin => "admin" }
);

string_enum!(
    /// Repository visibility level.
    Visibility {
        Public => "public",
        ViewOnly => "view_only",
        Internal => "internal",
        Gated => "gated",
        Private => "private",
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_are_ordered_lowest_to_highest() {
        assert!(RepoRole::Read < RepoRole::Write && RepoRole::Write < RepoRole::Admin);
        assert!(OrgRole::Member < OrgRole::Maintainer && OrgRole::Maintainer < OrgRole::Owner);
    }

    #[test]
    fn visibility_round_trips_and_rejects_unknown() {
        for v in [
            Visibility::Public,
            Visibility::ViewOnly,
            Visibility::Internal,
            Visibility::Gated,
            Visibility::Private,
        ] {
            assert_eq!(v.to_string().parse::<Visibility>().unwrap(), v);
        }
        assert!("secret".parse::<Visibility>().is_err());
    }
}
