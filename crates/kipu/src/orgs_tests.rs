// SPDX-License-Identifier: Apache-2.0
//! Tests for the organization, team and access commands: the argument grammar and the output text.

use clap::Parser;
use kipu_client::AccessKind;
use kipu_core::wire_orgs::{AccessInfo, InvitationInfo, MemberInfo, OrgInfo, TeamInfo};

use crate::cli::{Cli, Command, ModelCommand, RemoteCommand};
use crate::cli_orgs::{
    parse_org_role, parse_repo_role, subject_of, AccessCommand, MemberCommand, OrgCommand,
    TeamCommand, DEFAULT_ORG_ROLE, DEFAULT_REPO_ROLE,
};
use crate::commands_orgs::{
    access_line, granted, invitation_line, invitation_sent, member_line, org_details, org_line,
    org_rm_refusal, revoked, team_line,
};
use crate::remote::RepoRef;

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
}

fn remote(args: &[&str]) -> RemoteCommand {
    match parse(args).unwrap().command {
        Command::Remote(command) => command,
        other => panic!("expected a remote command, got {other:?}"),
    }
}

fn org_cmd(args: &[&str]) -> OrgCommand {
    match remote(args) {
        RemoteCommand::Org(command) => command,
        other => panic!("expected kipu org, got {other:?}"),
    }
}

fn team_cmd(args: &[&str]) -> TeamCommand {
    match remote(args) {
        RemoteCommand::Team(command) => command,
        other => panic!("expected kipu team, got {other:?}"),
    }
}

fn access_cmd(args: &[&str]) -> AccessCommand {
    match remote(args) {
        RemoteCommand::Model(ModelCommand::Access(command)) => command,
        other => panic!("expected kipu model access, got {other:?}"),
    }
}

fn repo() -> RepoRef {
    RepoRef {
        namespace: "ada".to_owned(),
        name: "bert".to_owned(),
    }
}

fn org_info(role: Option<&str>, display: Option<&str>) -> OrgInfo {
    OrgInfo {
        handle: "acme".to_owned(),
        display_name: display.map(str::to_owned),
        description: None,
        website: Some("https://acme.example.internal".to_owned()),
        role: role.map(str::to_owned),
        require_signatures: false,
        created_at: "2026-01-01T00:00:00Z".to_owned(),
    }
}

#[test]
fn org_create_takes_a_handle_and_an_optional_display_name() {
    let OrgCommand::Create {
        handle,
        display_name,
    } = org_cmd(&["org", "create", "acme"])
    else {
        panic!("expected create");
    };
    assert_eq!((handle.as_str(), display_name), ("acme", None));
    let OrgCommand::Create { display_name, .. } =
        org_cmd(&["org", "create", "acme", "--display-name", "Acme Labs"])
    else {
        panic!("expected create");
    };
    assert_eq!(display_name.as_deref(), Some("Acme Labs"));
    assert!(parse(&["org", "create"]).is_err());
}

#[test]
fn org_rm_needs_yes_to_remove_anything() {
    let OrgCommand::Rm { org, yes } = org_cmd(&["org", "rm", "acme"]) else {
        panic!("expected rm");
    };
    assert_eq!((org.as_str(), yes), ("acme", false));
    let OrgCommand::Rm { yes, .. } = org_cmd(&["org", "rm", "acme", "--yes"]) else {
        panic!("expected rm");
    };
    assert!(yes);
}

#[test]
fn org_invite_takes_the_organization_then_the_account() {
    let OrgCommand::Invite { org, handle, role } = org_cmd(&["org", "invite", "acme", "bob"])
    else {
        panic!("expected invite");
    };
    assert_eq!(
        (org.as_str(), handle.as_str(), role.as_str()),
        ("acme", "bob", DEFAULT_ORG_ROLE)
    );
    let OrgCommand::Invite { role, .. } =
        org_cmd(&["org", "invite", "acme", "bob", "--role", "maintainer"])
    else {
        panic!("expected invite");
    };
    assert_eq!(role, "maintainer");
    assert!(parse(&["org", "invite", "acme", "bob", "--role", "boss"]).is_err());
    assert!(parse(&["org", "invite", "acme"]).is_err());
}

#[test]
fn org_invitations_takes_an_optional_organization() {
    let OrgCommand::Invitations { org } = org_cmd(&["org", "invitations"]) else {
        panic!("expected invitations");
    };
    assert!(org.is_none());
    let OrgCommand::Invitations { org } = org_cmd(&["org", "invitations", "acme"]) else {
        panic!("expected invitations");
    };
    assert_eq!(org.as_deref(), Some("acme"));
}

#[test]
fn org_accept_and_decline_take_an_organization() {
    assert!(matches!(
        org_cmd(&["org", "accept", "acme"]),
        OrgCommand::Accept { ref org } if org == "acme"
    ));
    assert!(matches!(
        org_cmd(&["org", "decline", "acme"]),
        OrgCommand::Decline { ref org } if org == "acme"
    ));
    assert!(parse(&["org", "accept"]).is_err());
}

#[test]
fn org_members_set_role_needs_a_role_from_the_list() {
    let OrgCommand::Members(MemberCommand::SetRole { org, handle, role }) = org_cmd(&[
        "org", "members", "set-role", "acme", "bob", "--role", "owner",
    ]) else {
        panic!("expected set-role");
    };
    assert_eq!(
        (org.as_str(), handle.as_str(), role.as_str()),
        ("acme", "bob", "owner")
    );
    assert!(parse(&["org", "members", "set-role", "acme", "bob", "--role", "admin"]).is_err());
    assert!(parse(&["org", "members", "set-role", "acme", "bob"]).is_err());
}

#[test]
fn org_members_ls_and_rm_take_the_organization_and_a_handle() {
    assert!(matches!(
        org_cmd(&["org", "members", "ls", "acme"]),
        OrgCommand::Members(MemberCommand::Ls { ref org }) if org == "acme"
    ));
    assert!(matches!(
        org_cmd(&["org", "members", "rm", "acme", "bob"]),
        OrgCommand::Members(MemberCommand::Rm { ref handle, .. }) if handle == "bob"
    ));
}

#[test]
fn team_commands_take_the_organization_and_the_team() {
    assert!(matches!(
        team_cmd(&["team", "create", "acme", "core"]),
        TeamCommand::Create { ref org, ref team } if org == "acme" && team == "core"
    ));
    assert!(matches!(
        team_cmd(&["team", "ls", "acme"]),
        TeamCommand::Ls { ref org } if org == "acme"
    ));
    assert!(matches!(
        team_cmd(&["team", "rm", "acme", "core"]),
        TeamCommand::Rm { ref team, .. } if team == "core"
    ));
    assert!(matches!(
        team_cmd(&["team", "members", "acme", "core"]),
        TeamCommand::Members { ref team, .. } if team == "core"
    ));
}

#[test]
fn team_add_and_remove_take_a_handle_after_the_team() {
    let TeamCommand::Add { org, team, handle } = team_cmd(&["team", "add", "acme", "core", "bob"])
    else {
        panic!("expected add");
    };
    assert_eq!(
        (org.as_str(), team.as_str(), handle.as_str()),
        ("acme", "core", "bob")
    );
    assert!(matches!(
        team_cmd(&["team", "remove", "acme", "core", "bob"]),
        TeamCommand::Remove { ref handle, .. } if handle == "bob"
    ));
    assert!(parse(&["team", "add", "acme", "core"]).is_err());
}

#[test]
fn model_access_ls_takes_a_repository() {
    assert!(matches!(
        access_cmd(&["model", "access", "ls", "ada/bert"]),
        AccessCommand::Ls { ref repo } if repo.to_string() == "ada/bert"
    ));
}

#[test]
fn model_access_grant_defaults_to_read_and_needs_user_or_team() {
    let AccessCommand::Grant { subject, role, .. } =
        access_cmd(&["model", "access", "grant", "ada/bert", "--user", "bob"])
    else {
        panic!("expected grant");
    };
    assert_eq!(
        (subject.user.as_deref(), role.as_str()),
        (Some("bob"), DEFAULT_REPO_ROLE)
    );
    let AccessCommand::Grant { subject, .. } = access_cmd(&[
        "model", "access", "grant", "ada/bert", "--team", "core", "--role", "write",
    ]) else {
        panic!("expected grant");
    };
    assert_eq!(subject.team.as_deref(), Some("core"));
    assert!(parse(&["model", "access", "grant", "ada/bert"]).is_err());
    assert!(
        parse(&["model", "access", "grant", "ada/bert", "--user", "bob", "--team", "core",])
            .is_err()
    );
}

#[test]
fn model_access_revoke_takes_user_or_team_and_no_role() {
    assert!(matches!(
        access_cmd(&["model", "access", "revoke", "ada/bert", "--team", "core"]),
        AccessCommand::Revoke { ref subject, .. } if subject.team.as_deref() == Some("core")
    ));
    assert!(parse(&["model", "access", "revoke", "ada/bert", "--role", "read"]).is_err());
}

#[test]
fn role_keywords_are_checked_against_the_roles_of_each_kind() {
    assert_eq!(parse_org_role("maintainer").as_deref(), Ok("maintainer"));
    assert!(parse_org_role("admin").is_err());
    assert_eq!(parse_repo_role("admin").as_deref(), Ok("admin"));
    assert!(parse_repo_role("owner").is_err());
}

#[test]
fn subject_flags_map_to_one_kind_and_name() {
    assert_eq!(
        subject_of(Some("bob"), None),
        Some((AccessKind::Account, "bob".to_owned()))
    );
    assert_eq!(
        subject_of(None, Some("core")),
        Some((AccessKind::Team, "core".to_owned()))
    );
    assert_eq!(subject_of(None, None), None);
}

#[test]
fn org_rm_refusal_names_the_flag_and_removes_nothing() {
    let text = org_rm_refusal("acme");
    assert!(text.contains("--yes"));
    assert!(text.contains("acme"));
    assert!(text.ends_with("nothing was removed"));
}

#[test]
fn org_lines_show_the_caller_role_and_the_name() {
    assert_eq!(
        org_line(&org_info(Some("owner"), Some("Acme Labs"))),
        "acme  owner  Acme Labs"
    );
    assert_eq!(org_line(&org_info(None, None)), "acme  -  acme");
}

#[test]
fn org_details_puts_one_field_per_line() {
    let text = org_details(&org_info(Some("maintainer"), None));
    assert_eq!(
        text,
        "handle: acme\nname: -\ndescription: -\nwebsite: https://acme.example.internal\nyour role: maintainer"
    );
}

#[test]
fn member_lines_show_a_dash_for_a_team_member() {
    let member = |role: Option<&str>| MemberInfo {
        handle: "bob".to_owned(),
        display_name: "bob".to_owned(),
        role: role.map(str::to_owned),
    };
    assert_eq!(member_line(&member(Some("member"))), "bob  member");
    assert_eq!(member_line(&member(None)), "bob  -");
}

#[test]
fn invitation_text_names_the_organization_role_and_sender() {
    let invitation = InvitationInfo {
        org: "acme".to_owned(),
        handle: "bob".to_owned(),
        role: "maintainer".to_owned(),
        invited_by: "alice".to_owned(),
        created_at: "2026-01-01T00:00:00Z".to_owned(),
    };
    assert_eq!(
        invitation_line(&invitation),
        "acme  bob as maintainer, invited by alice at 2026-01-01T00:00:00Z"
    );
    assert_eq!(
        invitation_sent(&invitation),
        "invited bob to acme as maintainer"
    );
}

#[test]
fn team_lines_pluralize_the_member_count() {
    let team = |members: u64| TeamInfo {
        name: "core".to_owned(),
        members,
    };
    assert_eq!(team_line(&team(0)), "core  0 members");
    assert_eq!(team_line(&team(1)), "core  1 member");
    assert_eq!(team_line(&team(3)), "core  3 members");
}

#[test]
fn access_lines_and_grant_texts_name_the_kind_and_the_repository() {
    let access = AccessInfo {
        kind: "team".to_owned(),
        name: "core".to_owned(),
        role: "write".to_owned(),
    };
    assert_eq!(access_line(&access), "team core  write");
    assert_eq!(
        granted(AccessKind::Account, "bob", "read", &repo()),
        "granted read to account bob on ada/bert"
    );
    assert_eq!(
        revoked(AccessKind::Team, "core", &repo()),
        "revoked team core on ada/bert"
    );
}
