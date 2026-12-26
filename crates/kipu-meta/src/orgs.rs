// SPDX-License-Identifier: Apache-2.0
//! Organizations, their members and the invitations that make someone a member.

use std::str::FromStr;

use async_trait::async_trait;
use kipu_core::{CoreError, EntityId, OrgRole};

use crate::Result;

/// Who may read one field of an organization's profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldVisibility {
    /// Anyone.
    Public,
    /// Anyone with an account.
    SignedIn,
    /// Members of the organization only.
    Members,
}

impl FieldVisibility {
    /// Stable lowercase name used in storage and on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::SignedIn => "signed_in",
            Self::Members => "members",
        }
    }
}

impl FromStr for FieldVisibility {
    type Err = CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, CoreError> {
        match s {
            "public" => Ok(Self::Public),
            "signed_in" => Ok(Self::SignedIn),
            "members" => Ok(Self::Members),
            _ => Err(CoreError::UnknownValue(s.to_owned())),
        }
    }
}

/// The editable part of an organization: its profile, who may read each field, and its policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgProfile {
    /// Name shown on the profile.
    pub display_name: String,
    /// Who may read the display name.
    pub display_name_visibility: FieldVisibility,
    /// What the organization is about.
    pub description: String,
    /// Who may read the description.
    pub description_visibility: FieldVisibility,
    /// Address of its website, or empty.
    pub website: String,
    /// Who may read the website.
    pub website_visibility: FieldVisibility,
    /// Who may read the member list.
    pub members_visibility: FieldVisibility,
    /// Whether plain members may create repositories.
    pub allow_member_repo_create: bool,
    /// Whether default branches and tags take only revisions with a verified signature.
    pub require_signatures: bool,
}

impl OrgProfile {
    /// The profile of a new organization: public fields, a member list only members can read, and
    /// repository creation left to maintainers and owners.
    #[must_use]
    pub fn named(display_name: &str) -> Self {
        Self {
            display_name: display_name.to_owned(),
            display_name_visibility: FieldVisibility::Public,
            description: String::new(),
            description_visibility: FieldVisibility::Public,
            website: String::new(),
            website_visibility: FieldVisibility::Public,
            members_visibility: FieldVisibility::Members,
            allow_member_repo_create: false,
            require_signatures: false,
        }
    }
}

/// A stored organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Org {
    /// Identifier with the `org_` prefix.
    pub id: EntityId,
    /// Case-folded handle, unique among accounts and organizations.
    pub handle: String,
    /// Profile and policy.
    pub profile: OrgProfile,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// One member of an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The account.
    pub account_id: EntityId,
    /// Its handle.
    pub handle: String,
    /// Its display name.
    pub display_name: String,
    /// Role in the organization.
    pub role: OrgRole,
}

/// An invitation that has not been answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    /// The organization.
    pub org_id: EntityId,
    /// Its handle.
    pub org_handle: String,
    /// The invited account.
    pub account_id: EntityId,
    /// Its handle.
    pub handle: String,
    /// Role the account gets on accepting.
    pub role: OrgRole,
    /// Handle of the account that sent it.
    pub invited_by: String,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// What a change to a membership did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberChange {
    /// The membership was changed or removed.
    Changed,
    /// The member already held that role.
    Unchanged,
    /// Refused: the account is the last owner, and an organization needs one.
    LastOwner,
    /// The account is not a member.
    NotFound,
}

/// What [`OrgStore::invite`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteOutcome {
    /// The invitation was stored, replacing an earlier one for the same account.
    Invited,
    /// The account already is a member.
    AlreadyMember,
}

/// What [`OrgStore::delete_org`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgDeletion {
    /// The organization is gone and its handle is free.
    Deleted,
    /// Refused: the namespace still holds repositories, counting deleted ones.
    HasRepos,
    /// No such organization.
    NotFound,
}

/// Organizations and memberships.
#[async_trait]
pub trait OrgStore: Send + Sync {
    /// Create an organization with `owner` as its only owner. The handle is case-folded;
    /// `NameTaken` when an account or organization uses it.
    async fn create_org(&self, handle: &str, profile: OrgProfile, owner: EntityId) -> Result<Org>;
    /// Look up an organization by handle, ignoring case.
    async fn get_org(&self, handle: &str) -> Result<Option<Org>>;
    /// Organizations the account belongs to with its role in each, ordered by handle.
    async fn list_orgs_of(&self, account_id: EntityId) -> Result<Vec<(Org, OrgRole)>>;
    /// Replace the profile and policy. False when the organization does not exist.
    async fn update_org(&self, org_id: EntityId, profile: OrgProfile) -> Result<bool>;
    /// Delete an organization that has no repositories in any state, with its teams, members and
    /// invitations, and free its handle.
    async fn delete_org(&self, org_id: EntityId) -> Result<OrgDeletion>;
    /// Members, ordered by handle.
    async fn list_members(&self, org_id: EntityId) -> Result<Vec<Member>>;
    /// Change a member's role. The last owner keeps theirs.
    async fn set_member_role(
        &self,
        org_id: EntityId,
        account_id: EntityId,
        role: OrgRole,
    ) -> Result<MemberChange>;
    /// Remove a member, along with their places in the organization's teams and their own grants
    /// on its repositories. The last owner stays.
    async fn remove_member(&self, org_id: EntityId, account_id: EntityId) -> Result<MemberChange>;
    /// Invite an account, replacing an earlier open invitation.
    async fn invite(
        &self,
        org_id: EntityId,
        account_id: EntityId,
        role: OrgRole,
        invited_by: EntityId,
        at: &str,
    ) -> Result<InviteOutcome>;
    /// Open invitations of an organization, ordered by handle.
    async fn list_invitations(&self, org_id: EntityId) -> Result<Vec<Invitation>>;
    /// Open invitations of an account, ordered by organization handle.
    async fn invitations_of(&self, account_id: EntityId) -> Result<Vec<Invitation>>;
    /// Turn an open invitation into a membership and return the role; `None` when there is none.
    async fn accept_invitation(
        &self,
        org_id: EntityId,
        account_id: EntityId,
    ) -> Result<Option<OrgRole>>;
    /// Remove an open invitation, whether declined or withdrawn. False when there is none.
    async fn delete_invitation(&self, org_id: EntityId, account_id: EntityId) -> Result<bool>;
}
