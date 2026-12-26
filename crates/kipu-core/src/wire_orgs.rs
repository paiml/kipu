// SPDX-License-Identifier: Apache-2.0
//! JSON bodies of the organization, team, invitation and repository-access routes.

use serde::{Deserialize, Serialize};

/// An organization as one caller may see it. A field the caller may not read is `null`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgInfo {
    /// Handle, the first part of its models' addresses.
    pub handle: String,
    /// Name shown on the profile.
    pub display_name: Option<String>,
    /// What the organization is about.
    pub description: Option<String>,
    /// Address of its website.
    pub website: Option<String>,
    /// The caller's role, `null` when they are not a member.
    pub role: Option<String>,
    /// Whether default branches and tags take only signed revisions.
    #[serde(default)]
    pub require_signatures: bool,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// `GET /api/v1/orgs` response body: the caller's organizations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgList {
    /// Organizations ordered by handle.
    pub orgs: Vec<OrgInfo>,
}

/// `POST /api/v1/orgs` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateOrgRequest {
    /// Requested handle.
    pub handle: String,
    /// Name shown on the profile; the handle when absent or blank.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

/// `PATCH /api/v1/orgs/{org}` request body; absent fields stay as they are. Each `*_visibility`
/// is `public`, `signed_in` or `members`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateOrgRequest {
    /// New display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Who may read the display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name_visibility: Option<String>,
    /// New description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Who may read the description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description_visibility: Option<String>,
    /// New website address, or an empty string to remove it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    /// Who may read the website.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website_visibility: Option<String>,
    /// Who may read the member list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members_visibility: Option<String>,
    /// Whether plain members may create repositories.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_member_repo_create: Option<bool>,
    /// Whether default branches and tags take only revisions signed by a key of the author or of
    /// the organization.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub require_signatures: Option<bool>,
}

/// One member of an organization or a team. `role` is `null` for a team.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInfo {
    /// Account handle.
    pub handle: String,
    /// Name shown on the account's profile.
    pub display_name: String,
    /// `owner`, `maintainer` or `member`.
    pub role: Option<String>,
}

/// Members of an organization or a team, ordered by handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberList {
    /// The members.
    pub members: Vec<MemberInfo>,
}

/// Request body that sets a role: an organization role on members, a repository role on access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleRequest {
    /// The role keyword.
    pub role: String,
}

/// `POST /api/v1/orgs/{org}/invitations` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRequest {
    /// Handle of the account to invite.
    pub handle: String,
    /// Role it gets on accepting.
    pub role: String,
}

/// An invitation that has not been answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationInfo {
    /// Organization handle.
    pub org: String,
    /// Invited account.
    pub handle: String,
    /// Role it gets on accepting.
    pub role: String,
    /// Handle of the account that sent it.
    pub invited_by: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// Open invitations, of an organization or of the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitationList {
    /// The invitations.
    pub invitations: Vec<InvitationInfo>,
}

/// `POST /api/v1/orgs/{org}/teams` request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateTeamRequest {
    /// Team name: 1 to 39 characters of `a-z`, `0-9` and `-`.
    pub name: String,
}

/// A team with its size.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamInfo {
    /// Team name.
    pub name: String,
    /// How many members it has.
    pub members: u64,
}

/// Teams of an organization, ordered by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamList {
    /// The teams.
    pub teams: Vec<TeamInfo>,
}

/// One role on a repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessInfo {
    /// `account` or `team`.
    pub kind: String,
    /// The account's handle or the team's name.
    pub name: String,
    /// `read`, `write` or `admin`.
    pub role: String,
}

/// `GET /api/v1/models/{ns}/{name}/access` response body: accounts first, then teams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessList {
    /// Roles given on the repository. Its owner is not listed.
    pub access: Vec<AccessInfo>,
}
