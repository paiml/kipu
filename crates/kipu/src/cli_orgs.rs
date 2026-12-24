// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar of organizations, members, invitations, teams and repository access.
//! Their bodies live in `commands_orgs`.

use std::str::FromStr;

use clap::{ArgGroup, Args, Subcommand};
use kipu_client::AccessKind;
use kipu_core::{OrgRole, RepoRole};

use crate::remote::{self, RepoRef};

/// Role an invitation gives when `--role` is not passed.
pub(crate) const DEFAULT_ORG_ROLE: &str = "member";
/// Role a repository grant gives when `--role` is not passed.
pub(crate) const DEFAULT_REPO_ROLE: &str = "read";

/// `kipu org`: organizations, their members and their invitations.
#[derive(Debug, Subcommand)]
pub(crate) enum OrgCommand {
    /// Create an organization. You become its owner.
    Create {
        /// Handle of the organization, the first part of its models' addresses.
        #[arg(value_name = "HANDLE")]
        handle: String,
        /// Name shown on the profile. The handle is shown when omitted.
        #[arg(long, value_name = "NAME")]
        display_name: Option<String>,
    },
    /// List the organizations you belong to, with your role.
    Ls,
    /// Show the profile of one organization.
    Show {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
    },
    /// Delete an organization. It needs `--yes`, and it must have no models.
    Rm {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Delete the organization. Without it, nothing is removed.
        #[arg(long)]
        yes: bool,
    },
    /// List and change the members of an organization.
    #[command(subcommand)]
    Members(MemberCommand),
    /// Invite an account to an organization. It joins only when it accepts.
    Invite {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Handle of the account to invite.
        #[arg(value_name = "HANDLE")]
        handle: String,
        /// Role the account gets on accepting: owner, maintainer or member.
        #[arg(long, value_name = "ROLE", value_parser = parse_org_role, default_value = DEFAULT_ORG_ROLE)]
        role: String,
    },
    /// List open invitations: yours without ORG, or those of an organization with it.
    Invitations {
        /// Handle of the organization whose open invitations to list.
        #[arg(value_name = "ORG")]
        org: Option<String>,
    },
    /// Accept your invitation to an organization.
    Accept {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
    },
    /// Decline your invitation to an organization.
    Decline {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
    },
}

/// `kipu org members`.
#[derive(Debug, Subcommand)]
pub(crate) enum MemberCommand {
    /// List the members with their roles.
    Ls {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
    },
    /// Change the role of a member.
    SetRole {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Handle of the member.
        #[arg(value_name = "HANDLE")]
        handle: String,
        /// The new role: owner, maintainer or member.
        #[arg(long, value_name = "ROLE", value_parser = parse_org_role)]
        role: String,
    },
    /// Remove a member. Members may remove themselves.
    Rm {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Handle of the member.
        #[arg(value_name = "HANDLE")]
        handle: String,
    },
}

/// `kipu team`: teams of an organization.
#[derive(Debug, Subcommand)]
pub(crate) enum TeamCommand {
    /// Create a team in an organization.
    Create {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Team name: letters, digits and dashes, starting with a letter or digit.
        #[arg(value_name = "TEAM")]
        team: String,
    },
    /// List the teams of an organization.
    Ls {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
    },
    /// Delete a team. Its members stay in the organization.
    Rm {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Name of the team.
        #[arg(value_name = "TEAM")]
        team: String,
    },
    /// List the members of a team.
    Members {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Name of the team.
        #[arg(value_name = "TEAM")]
        team: String,
    },
    /// Add an organization member to a team.
    Add {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Name of the team.
        #[arg(value_name = "TEAM")]
        team: String,
        /// Handle of the member to add.
        #[arg(value_name = "HANDLE")]
        handle: String,
    },
    /// Remove an account from a team.
    Remove {
        /// Handle of the organization.
        #[arg(value_name = "ORG")]
        org: String,
        /// Name of the team.
        #[arg(value_name = "TEAM")]
        team: String,
        /// Handle of the account to remove.
        #[arg(value_name = "HANDLE")]
        handle: String,
    },
}

/// `kipu model access`: the accounts and teams with a role on a repository.
#[derive(Debug, Subcommand)]
pub(crate) enum AccessCommand {
    /// List the roles given on a repository.
    Ls {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
    },
    /// Give an account or a team a role on a repository.
    Grant {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
        /// The account or team that gets the role.
        #[command(flatten)]
        subject: SubjectArgs,
        /// The role: read, write or admin.
        #[arg(long, value_name = "ROLE", value_parser = parse_repo_role, default_value = DEFAULT_REPO_ROLE)]
        role: String,
    },
    /// Take away the role of an account or a team on a repository.
    Revoke {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
        /// The account or team that loses the role.
        #[command(flatten)]
        subject: SubjectArgs,
    },
}

/// Exactly one of `--user` and `--team`.
#[derive(Debug, Args)]
#[command(group(
    ArgGroup::new("subject")
        .required(true)
        .args(["user", "team"])
))]
pub(crate) struct SubjectArgs {
    /// Handle of the account.
    #[arg(long, value_name = "HANDLE")]
    pub(crate) user: Option<String>,
    /// Name of a team of the repository's organization.
    #[arg(long, value_name = "TEAM")]
    pub(crate) team: Option<String>,
}

impl SubjectArgs {
    /// The kind and name of the subject that was given, `None` when neither flag was.
    pub(crate) fn target(&self) -> Option<(AccessKind, String)> {
        subject_of(self.user.as_deref(), self.team.as_deref())
    }
}

/// The kind and name of an access subject from its two optional flags.
pub(crate) fn subject_of(user: Option<&str>, team: Option<&str>) -> Option<(AccessKind, String)> {
    match (user, team) {
        (Some(user), _) => Some((AccessKind::Account, user.to_owned())),
        (None, Some(team)) => Some((AccessKind::Team, team.to_owned())),
        (None, None) => None,
    }
}

/// An organization role keyword: `owner`, `maintainer` or `member`.
pub(crate) fn parse_org_role(text: &str) -> Result<String, String> {
    OrgRole::from_str(text)
        .map(|role| role.as_str().to_owned())
        .map_err(|_| "expected owner, maintainer or member".to_owned())
}

/// A repository role keyword: `read`, `write` or `admin`.
pub(crate) fn parse_repo_role(text: &str) -> Result<String, String> {
    RepoRole::from_str(text)
        .map(|role| role.as_str().to_owned())
        .map_err(|_| "expected read, write or admin".to_owned())
}
