// SPDX-License-Identifier: Apache-2.0
//! Bodies and output text of the organization, team and repository-access commands. The text
//! functions are pure so the tests can check them without a server.

use anyhow::{anyhow, bail, Result};
use kipu_client::{AccessKind, Client};
use kipu_core::wire_orgs::{AccessInfo, InvitationInfo, MemberInfo, OrgInfo, TeamInfo};

use crate::cli_orgs::{AccessCommand, MemberCommand, OrgCommand, TeamCommand};
use crate::commands::remote_error;
use crate::remote::RepoRef;

/// Shown in place of an empty field.
const NONE: &str = "-";

/// Run a `kipu org` command.
pub(crate) async fn org(client: &Client, command: OrgCommand) -> Result<()> {
    match command {
        OrgCommand::Create {
            handle,
            display_name,
        } => {
            let made = client
                .create_org(&handle, display_name.as_deref())
                .await
                .map_err(remote_error)?;
            println!("created organization {}", made.handle);
        }
        OrgCommand::Ls => {
            let list = client.list_orgs().await.map_err(remote_error)?;
            print_lines(
                &list.orgs.iter().map(org_line).collect::<Vec<_>>(),
                "no organizations",
            );
        }
        OrgCommand::Show { org } => {
            let info = client.get_org(&org).await.map_err(remote_error)?;
            println!("{}", org_details(&info));
        }
        OrgCommand::Rm { org, yes } => {
            if !yes {
                bail!(org_rm_refusal(&org));
            }
            client.delete_org(&org).await.map_err(remote_error)?;
            println!("deleted organization {org}");
        }
        OrgCommand::Members(command) => members(client, command).await?,
        OrgCommand::Invite { org, handle, role } => {
            let invited = client
                .invite(&org, &handle, &role)
                .await
                .map_err(remote_error)?;
            println!("{}", invitation_sent(&invited));
        }
        OrgCommand::Invitations { org } => invitations(client, org).await?,
        OrgCommand::Accept { org } => {
            client.accept_invitation(&org).await.map_err(remote_error)?;
            println!("joined organization {org}");
        }
        OrgCommand::Decline { org } => {
            client
                .decline_invitation(&org)
                .await
                .map_err(remote_error)?;
            println!("declined the invitation to {org}");
        }
    }
    Ok(())
}

/// Run a `kipu org members` command.
async fn members(client: &Client, command: MemberCommand) -> Result<()> {
    match command {
        MemberCommand::Ls { org } => {
            let list = client.org_members(&org).await.map_err(remote_error)?;
            print_lines(
                &list.members.iter().map(member_line).collect::<Vec<_>>(),
                "no members",
            );
        }
        MemberCommand::SetRole { org, handle, role } => {
            client
                .set_member_role(&org, &handle, &role)
                .await
                .map_err(remote_error)?;
            println!("{handle} is now {role} of {org}");
        }
        MemberCommand::Rm { org, handle } => {
            client
                .remove_member(&org, &handle)
                .await
                .map_err(remote_error)?;
            println!("removed {handle} from {org}");
        }
    }
    Ok(())
}

/// The open invitations of an organization, or the caller's own when `org` is `None`.
async fn invitations(client: &Client, org: Option<String>) -> Result<()> {
    let list = match &org {
        Some(org) => client.org_invitations(org).await,
        None => client.my_invitations().await,
    }
    .map_err(remote_error)?;
    let lines: Vec<String> = list.invitations.iter().map(invitation_line).collect();
    print_lines(&lines, "no open invitations");
    Ok(())
}

/// Run a `kipu team` command.
pub(crate) async fn team(client: &Client, command: TeamCommand) -> Result<()> {
    match command {
        TeamCommand::Create { org, team } => {
            client
                .create_team(&org, &team)
                .await
                .map_err(remote_error)?;
            println!("created team {team} in {org}");
        }
        TeamCommand::Ls { org } => {
            let list = client.list_teams(&org).await.map_err(remote_error)?;
            print_lines(
                &list.teams.iter().map(team_line).collect::<Vec<_>>(),
                "no teams",
            );
        }
        TeamCommand::Rm { org, team } => {
            client
                .delete_team(&org, &team)
                .await
                .map_err(remote_error)?;
            println!("deleted team {team} from {org}");
        }
        TeamCommand::Members { org, team } => {
            let list = client
                .team_members(&org, &team)
                .await
                .map_err(remote_error)?;
            print_lines(
                &list.members.iter().map(member_line).collect::<Vec<_>>(),
                "no members",
            );
        }
        TeamCommand::Add { org, team, handle } => {
            client
                .add_team_member(&org, &team, &handle)
                .await
                .map_err(remote_error)?;
            println!("added {handle} to team {team}");
        }
        TeamCommand::Remove { org, team, handle } => {
            client
                .remove_team_member(&org, &team, &handle)
                .await
                .map_err(remote_error)?;
            println!("removed {handle} from team {team}");
        }
    }
    Ok(())
}

/// Run a `kipu model access` command.
pub(crate) async fn access(client: &Client, command: AccessCommand) -> Result<()> {
    match command {
        AccessCommand::Ls { repo } => {
            let list = client
                .model_access(&repo.namespace, &repo.name)
                .await
                .map_err(remote_error)?;
            print_lines(
                &list.access.iter().map(access_line).collect::<Vec<_>>(),
                "no roles given",
            );
        }
        AccessCommand::Grant {
            repo,
            subject,
            role,
        } => {
            let target = subject_or_error(subject.target())?;
            client
                .grant_access(&repo.namespace, &repo.name, (target.0, &target.1), &role)
                .await
                .map_err(remote_error)?;
            println!("{}", granted(target.0, &target.1, &role, &repo));
        }
        AccessCommand::Revoke { repo, subject } => {
            let target = subject_or_error(subject.target())?;
            client
                .revoke_access(&repo.namespace, &repo.name, (target.0, &target.1))
                .await
                .map_err(remote_error)?;
            println!("{}", revoked(target.0, &target.1, &repo));
        }
    }
    Ok(())
}

/// The subject of an access command, or an error when neither `--user` nor `--team` was given.
fn subject_or_error(subject: Option<(AccessKind, String)>) -> Result<(AccessKind, String)> {
    subject.ok_or_else(|| anyhow!(subject_missing()))
}

/// Print each line, or say that the list is empty on stderr.
fn print_lines(lines: &[String], empty: &str) {
    if lines.is_empty() {
        eprintln!("{empty}");
    }
    for line in lines {
        println!("{line}");
    }
}

/// `HANDLE  ROLE`, with `-` for a team member, who has no organization role.
pub(crate) fn member_line(member: &MemberInfo) -> String {
    let role = member.role.as_deref().unwrap_or(NONE);
    format!("{}  {role}", member.handle)
}

/// `NAME  ROLE  DISPLAY NAME`, the caller's role in each organization they belong to.
pub(crate) fn org_line(org: &OrgInfo) -> String {
    let role = org.role.as_deref().unwrap_or(NONE);
    let name = org.display_name.as_deref().unwrap_or(&org.handle);
    format!("{}  {role}  {name}", org.handle)
}

/// The profile of one organization, one field per line.
pub(crate) fn org_details(org: &OrgInfo) -> String {
    let field = |value: Option<&str>| value.unwrap_or(NONE).to_owned();
    format!(
        "handle: {}\nname: {}\ndescription: {}\nwebsite: {}\nyour role: {}",
        org.handle,
        field(org.display_name.as_deref()),
        field(org.description.as_deref()),
        field(org.website.as_deref()),
        field(org.role.as_deref()),
    )
}

/// `ORG  HANDLE as ROLE, invited by INVITER at TIME`, one open invitation.
pub(crate) fn invitation_line(invitation: &InvitationInfo) -> String {
    format!(
        "{}  {} as {}, invited by {} at {}",
        invitation.org,
        invitation.handle,
        invitation.role,
        invitation.invited_by,
        invitation.created_at
    )
}

/// The answer to `org invite`.
pub(crate) fn invitation_sent(invitation: &InvitationInfo) -> String {
    format!(
        "invited {} to {} as {}",
        invitation.handle, invitation.org, invitation.role
    )
}

/// `NAME  N member` or `N members`, one team.
pub(crate) fn team_line(team: &TeamInfo) -> String {
    let count = match team.members {
        1 => "1 member".to_owned(),
        n => format!("{n} members"),
    };
    format!("{}  {count}", team.name)
}

/// `account HANDLE  ROLE` or `team NAME  ROLE`, one role given on a repository.
pub(crate) fn access_line(access: &AccessInfo) -> String {
    format!("{} {}  {}", access.kind, access.name, access.role)
}

/// The answer to `model access grant`.
pub(crate) fn granted(kind: AccessKind, subject: &str, role: &str, repo: &RepoRef) -> String {
    format!("granted {role} to {} {subject} on {repo}", kind_word(kind))
}

/// The answer to `model access revoke`.
pub(crate) fn revoked(kind: AccessKind, subject: &str, repo: &RepoRef) -> String {
    format!("revoked {} {subject} on {repo}", kind_word(kind))
}

/// The word the output uses for a subject kind.
fn kind_word(kind: AccessKind) -> &'static str {
    match kind {
        AccessKind::Account => "account",
        AccessKind::Team => "team",
    }
}

/// The refusal printed by `org rm` without `--yes`. Nothing is removed.
pub(crate) fn org_rm_refusal(org: &str) -> String {
    format!("pass --yes to delete the organization {org}; nothing was removed")
}

/// The error for an access command given neither `--user` nor `--team`.
pub(crate) fn subject_missing() -> String {
    "pass --user HANDLE or --team NAME".to_owned()
}
