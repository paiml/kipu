// SPDX-License-Identifier: Apache-2.0
//! Organizations, their members and invitations, teams, and the roles given on repositories.

use kipu_core::wire_orgs::{
    AccessList, CreateOrgRequest, CreateTeamRequest, InvitationInfo, InvitationList, InviteRequest,
    MemberList, OrgInfo, OrgList, RoleRequest, TeamInfo, TeamList, UpdateOrgRequest,
};

use super::repo;
use crate::error::ClientError;
use crate::http::encode;
use crate::Client;

/// Who a repository role is given to: an account or a team of the owning organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    /// An account, by handle.
    Account,
    /// A team, by name.
    Team,
}

impl AccessKind {
    /// The path segment the API uses for this kind.
    fn segment(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::Team => "team",
        }
    }
}

/// The API path of an organization, `/api/v1/orgs/{org}`.
fn org_path(org: &str) -> String {
    format!("/api/v1/orgs/{}", encode(org))
}

/// The API path of a team of an organization, `/api/v1/orgs/{org}/teams/{team}`.
fn team_path(org: &str, team: &str) -> String {
    format!("{}/teams/{}", org_path(org), encode(team))
}

impl Client {
    /// The organizations the caller belongs to.
    pub async fn list_orgs(&self) -> Result<OrgList, ClientError> {
        self.http.json(self.http.get("/api/v1/orgs")).await
    }

    /// Create an organization. The caller becomes its owner. A blank or absent display name
    /// means the handle is shown.
    pub async fn create_org(
        &self,
        handle: &str,
        display_name: Option<&str>,
    ) -> Result<OrgInfo, ClientError> {
        let body = CreateOrgRequest {
            handle: handle.to_owned(),
            display_name: display_name.map(str::to_owned),
        };
        self.http
            .json(self.http.post("/api/v1/orgs").json(&body))
            .await
    }

    /// One organization, with the fields the caller may read.
    pub async fn get_org(&self, org: &str) -> Result<OrgInfo, ClientError> {
        self.http.json(self.http.get(&org_path(org))).await
    }

    /// Change the profile or the visibility settings of an organization.
    pub async fn update_org(
        &self,
        org: &str,
        body: &UpdateOrgRequest,
    ) -> Result<OrgInfo, ClientError> {
        self.http
            .json(self.http.patch(&org_path(org)).json(body))
            .await
    }

    /// Delete an organization. The server refuses while any of its models exists.
    pub async fn delete_org(&self, org: &str) -> Result<(), ClientError> {
        let request = self.http.delete(&org_path(org));
        self.http.send(request).await?;
        Ok(())
    }

    /// The members of an organization with their roles.
    pub async fn org_members(&self, org: &str) -> Result<MemberList, ClientError> {
        let path = format!("{}/members", org_path(org));
        self.http.json(self.http.get(&path)).await
    }

    /// Give an account a role in an organization. The account must already be a member.
    pub async fn set_member_role(
        &self,
        org: &str,
        handle: &str,
        role: &str,
    ) -> Result<(), ClientError> {
        let body = RoleRequest {
            role: role.to_owned(),
        };
        let path = format!("{}/members/{}", org_path(org), encode(handle));
        let request = self.http.put(&path).json(&body);
        self.http.send(request).await?;
        Ok(())
    }

    /// Remove an account from an organization. Members may remove themselves.
    pub async fn remove_member(&self, org: &str, handle: &str) -> Result<(), ClientError> {
        let path = format!("{}/members/{}", org_path(org), encode(handle));
        let request = self.http.delete(&path);
        self.http.send(request).await?;
        Ok(())
    }

    /// The open invitations of an organization.
    pub async fn org_invitations(&self, org: &str) -> Result<InvitationList, ClientError> {
        let path = format!("{}/invitations", org_path(org));
        self.http.json(self.http.get(&path)).await
    }

    /// Invite an account to an organization with a role. It becomes a member only by accepting.
    pub async fn invite(
        &self,
        org: &str,
        handle: &str,
        role: &str,
    ) -> Result<InvitationInfo, ClientError> {
        let body = InviteRequest {
            handle: handle.to_owned(),
            role: role.to_owned(),
        };
        let path = format!("{}/invitations", org_path(org));
        self.http.json(self.http.post(&path).json(&body)).await
    }

    /// Withdraw the invitation of `handle`. The invited account may use this to decline.
    pub async fn withdraw_invitation(&self, org: &str, handle: &str) -> Result<(), ClientError> {
        let path = format!("{}/invitations/{}", org_path(org), encode(handle));
        let request = self.http.delete(&path);
        self.http.send(request).await?;
        Ok(())
    }

    /// The invitations addressed to the caller.
    pub async fn my_invitations(&self) -> Result<InvitationList, ClientError> {
        self.http.json(self.http.get("/api/v1/invitations")).await
    }

    /// Accept the caller's invitation to `org` and become a member with its role.
    pub async fn accept_invitation(&self, org: &str) -> Result<OrgInfo, ClientError> {
        let path = format!("/api/v1/invitations/{}/accept", encode(org));
        self.http.json(self.http.post(&path)).await
    }

    /// Decline the caller's invitation to `org`. The caller's own handle is looked up first,
    /// because the withdraw route is keyed by the invited account.
    pub async fn decline_invitation(&self, org: &str) -> Result<(), ClientError> {
        let me = self.whoami().await?;
        self.withdraw_invitation(org, &me.handle).await
    }

    /// The teams of an organization.
    pub async fn list_teams(&self, org: &str) -> Result<TeamList, ClientError> {
        let path = format!("{}/teams", org_path(org));
        self.http.json(self.http.get(&path)).await
    }

    /// Create a team in an organization.
    pub async fn create_team(&self, org: &str, name: &str) -> Result<TeamInfo, ClientError> {
        let body = CreateTeamRequest {
            name: name.to_owned(),
        };
        let path = format!("{}/teams", org_path(org));
        self.http.json(self.http.post(&path).json(&body)).await
    }

    /// Delete a team. Its members stay in the organization.
    pub async fn delete_team(&self, org: &str, team: &str) -> Result<(), ClientError> {
        let request = self.http.delete(&team_path(org, team));
        self.http.send(request).await?;
        Ok(())
    }

    /// The members of a team. Their role is `null`.
    pub async fn team_members(&self, org: &str, team: &str) -> Result<MemberList, ClientError> {
        let path = format!("{}/members", team_path(org, team));
        self.http.json(self.http.get(&path)).await
    }

    /// Add an organization member to a team.
    pub async fn add_team_member(
        &self,
        org: &str,
        team: &str,
        handle: &str,
    ) -> Result<(), ClientError> {
        let path = format!("{}/members/{}", team_path(org, team), encode(handle));
        let request = self.http.put(&path);
        self.http.send(request).await?;
        Ok(())
    }

    /// Remove an account from a team.
    pub async fn remove_team_member(
        &self,
        org: &str,
        team: &str,
        handle: &str,
    ) -> Result<(), ClientError> {
        let path = format!("{}/members/{}", team_path(org, team), encode(handle));
        let request = self.http.delete(&path);
        self.http.send(request).await?;
        Ok(())
    }

    /// The roles given on a repository, accounts first and then teams.
    pub async fn model_access(
        &self,
        namespace: &str,
        name: &str,
    ) -> Result<AccessList, ClientError> {
        let path = format!("{}/access", repo(namespace, name).api());
        self.http.json(self.http.get(&path)).await
    }

    /// Give an account or a team a role on a repository. `role` is `read`, `write` or `admin`.
    pub async fn grant_access(
        &self,
        namespace: &str,
        name: &str,
        target: (AccessKind, &str),
        role: &str,
    ) -> Result<(), ClientError> {
        let body = RoleRequest {
            role: role.to_owned(),
        };
        let request = self
            .http
            .put(&access_path(namespace, name, target))
            .json(&body);
        self.http.send(request).await?;
        Ok(())
    }

    /// Take away the role of an account or a team on a repository.
    pub async fn revoke_access(
        &self,
        namespace: &str,
        name: &str,
        target: (AccessKind, &str),
    ) -> Result<(), ClientError> {
        let request = self.http.delete(&access_path(namespace, name, target));
        self.http.send(request).await?;
        Ok(())
    }
}

/// The access path of one subject on a repository, `.../access/{kind}/{subject}`.
fn access_path(namespace: &str, name: &str, (kind, subject): (AccessKind, &str)) -> String {
    format!(
        "{}/access/{}/{}",
        repo(namespace, name).api(),
        kind.segment(),
        encode(subject)
    )
}
