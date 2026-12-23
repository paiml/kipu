// SPDX-License-Identifier: Apache-2.0
//! Tests for the lifecycle commands: the argument grammar and the output text.

use clap::Parser;
use kipu_client::{Digest, PurgeTarget};
use kipu_core::wire::{LifecycleResponse, PurgeResponse, RefInfo};

use crate::cli::{Cli, Command, ModelCommand, RemoteCommand, VisibilityArg};
use crate::cli_lifecycle::{parse_blake3, parse_reason, ModelLifecycle, PurgeArgs, TagCommand};
use crate::commands_lifecycle::{
    deleted_line, deleted_message, find_revision, purge_text, tag_created, tag_lines,
    visibility_line,
};

const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
}

fn remote(args: &[&str]) -> RemoteCommand {
    match parse(args).unwrap().command {
        Command::Remote(command) => command,
        other => panic!("expected a remote command, got {other:?}"),
    }
}

fn lifecycle(args: &[&str]) -> ModelLifecycle {
    match remote(args) {
        RemoteCommand::Model(ModelCommand::Lifecycle(command)) => command,
        other => panic!("expected a model lifecycle command, got {other:?}"),
    }
}

fn purge_args(args: &[&str]) -> PurgeArgs {
    match remote(args) {
        RemoteCommand::Purge(args) => args,
        other => panic!("expected purge, got {other:?}"),
    }
}

fn digest(byte: u8) -> Digest {
    Digest::blake3_of(&[byte])
}

fn info(name: &str, byte: u8) -> RefInfo {
    RefInfo {
        name: name.to_owned(),
        revision: digest(byte),
        updated_at: "2026-01-01T00:00:00Z".to_owned(),
    }
}

fn lifecycle_response(deleted: bool) -> LifecycleResponse {
    LifecycleResponse {
        namespace: "ada".to_owned(),
        name: "bert".to_owned(),
        state: "soft_deleted".to_owned(),
        deleted_at: deleted.then(|| "2026-01-01T00:00:00Z".to_owned()),
        restorable_until: deleted.then(|| "2026-01-31T00:00:00Z".to_owned()),
    }
}

#[test]
fn tag_create_takes_a_repository_a_tag_and_an_optional_revision() {
    let RemoteCommand::Tag(TagCommand::Create {
        repo,
        tag,
        revision,
    }) = remote(&["tag", "create", "ada/bert", "v1"])
    else {
        panic!("expected tag create");
    };
    assert_eq!(
        (repo.to_string(), tag.as_str(), revision),
        ("ada/bert".to_owned(), "v1", None)
    );
    let RemoteCommand::Tag(TagCommand::Create { revision, .. }) =
        remote(&["tag", "create", "ada/bert", "v1", "--revision", "dev"])
    else {
        panic!("expected tag create");
    };
    assert_eq!(revision.as_deref(), Some("dev"));
}

#[test]
fn tag_commands_reject_missing_or_malformed_arguments() {
    assert!(parse(&["tag", "create", "ada/bert"]).is_err());
    assert!(parse(&["tag", "create", "bert", "v1"]).is_err());
    assert!(parse(&["tag", "create", "ada/bert@main", "v1"]).is_err());
    assert!(parse(&["tag", "ls"]).is_err());
    assert!(parse(&["tag", "rm", "ada/bert"]).is_err());
    assert!(parse(&["tag"]).is_err());
    assert!(matches!(
        remote(&["tag", "ls", "ada/bert"]),
        RemoteCommand::Tag(TagCommand::Ls { .. })
    ));
    assert!(matches!(
        remote(&["tag", "rm", "ada/bert", "v1"]),
        RemoteCommand::Tag(TagCommand::Rm { .. })
    ));
}

#[test]
fn model_visibility_takes_the_four_keywords() {
    for (word, keyword) in [
        ("public", "public"),
        ("view-only", "view_only"),
        ("internal", "internal"),
        ("private", "private"),
    ] {
        let ModelLifecycle::Visibility { visibility, .. } =
            lifecycle(&["model", "visibility", "ada/bert", word])
        else {
            panic!("expected model visibility");
        };
        assert_eq!(visibility.as_str(), keyword);
    }
    assert!(parse(&["model", "visibility", "ada/bert", "gated"]).is_err());
    assert!(parse(&["model", "visibility", "ada/bert", "view_only"]).is_err());
    assert!(parse(&["model", "visibility", "ada/bert"]).is_err());
}

#[test]
fn model_create_accepts_view_only_too() {
    let RemoteCommand::Model(ModelCommand::Create { visibility, .. }) =
        remote(&["model", "create", "ada/bert", "--visibility", "view-only"])
    else {
        panic!("expected model create");
    };
    assert!(matches!(visibility, Some(VisibilityArg::ViewOnly)));
}

#[test]
fn model_create_takes_an_optional_storage_name() {
    let RemoteCommand::Model(ModelCommand::Create { storage, .. }) =
        remote(&["model", "create", "ada/bert", "--storage", "archive"])
    else {
        panic!("expected model create");
    };
    assert_eq!(storage.as_deref(), Some("archive"));
    let RemoteCommand::Model(ModelCommand::Create { storage, .. }) =
        remote(&["model", "create", "ada/bert"])
    else {
        panic!("expected model create");
    };
    assert_eq!(storage, None);
}

#[test]
fn model_lifecycle_commands_parse_and_need_a_repository() {
    assert!(matches!(
        lifecycle(&["model", "rm", "ada/bert"]),
        ModelLifecycle::Rm { .. }
    ));
    assert!(matches!(
        lifecycle(&["model", "restore", "ada/bert"]),
        ModelLifecycle::Restore { .. }
    ));
    assert!(matches!(
        lifecycle(&["model", "deleted"]),
        ModelLifecycle::Deleted
    ));
    assert!(matches!(
        lifecycle(&["model", "purge", "ada/bert"]),
        ModelLifecycle::Purge { .. }
    ));
    assert!(parse(&["model", "rm"]).is_err());
    assert!(parse(&["model", "restore", "ada"]).is_err());
    assert!(parse(&["model", "deleted", "ada/bert"]).is_err());
    assert!(parse(&["model", "purge"]).is_err());
}

#[test]
fn purge_by_path_defaults_to_a_preview() {
    let args = purge_args(&["purge", "ada/bert", "--path", "w.bin", "--reason", "leak"]);
    assert!(!args.yes);
    assert_eq!(args.reason, "leak");
    assert_eq!(
        args.target(),
        PurgeTarget::Path {
            path: "w.bin".to_owned(),
            revision: None
        }
    );
}

#[test]
fn purge_by_path_can_name_a_revision_and_confirm() {
    let args = purge_args(&[
        "purge",
        "ada/bert",
        "--path",
        "w.bin",
        "--revision",
        "dev",
        "--reason",
        "leak",
        "--yes",
    ]);
    assert!(args.yes);
    assert_eq!(
        args.target(),
        PurgeTarget::Path {
            path: "w.bin".to_owned(),
            revision: Some("dev".to_owned())
        }
    );
}

#[test]
fn purge_by_digest_takes_bare_or_prefixed_hex_in_lowercase() {
    let upper = HEX.to_ascii_uppercase();
    for text in [HEX.to_owned(), format!("blake3:{HEX}"), upper] {
        let args = purge_args(&["purge", "ada/bert", "--blake3", &text, "--reason", "r"]);
        assert_eq!(args.target(), PurgeTarget::Blake3(HEX.to_owned()));
    }
}

#[test]
fn purge_needs_exactly_one_selector_and_a_reason() {
    assert!(parse(&["purge", "ada/bert", "--reason", "r"]).is_err());
    assert!(parse(&["purge", "ada/bert", "--path", "a"]).is_err());
    let both = [
        "purge", "ada/bert", "--path", "a", "--blake3", HEX, "--reason", "r",
    ];
    assert!(parse(&both).is_err());
    let lone_revision = [
        "purge",
        "ada/bert",
        "--blake3",
        HEX,
        "--revision",
        "dev",
        "--reason",
        "r",
    ];
    assert!(parse(&lone_revision).is_err());
    assert!(parse(&["purge", "ada/bert", "--path", "a", "--reason", " "]).is_err());
}

#[test]
fn digests_and_reasons_are_validated() {
    assert!(parse_blake3("abc").is_err());
    assert!(parse_blake3(&"g".repeat(64)).is_err());
    assert!(parse_blake3(&format!("sha256:{HEX}")).is_err());
    assert_eq!(parse_blake3(HEX).unwrap(), HEX);
    assert_eq!(parse_reason("  because  ").unwrap(), "because");
    assert!(parse_reason("").is_err());
    assert!(parse_reason(&"x".repeat(501)).is_err());
    assert!(parse_reason(&"x".repeat(500)).is_ok());
}

#[test]
fn a_tag_creation_line_shows_the_short_revision() {
    let line = tag_created("v1", &digest(1));
    let short: String = digest(1).hex().chars().take(12).collect();
    assert_eq!(line, format!("tag v1 -> blake3:{short}"));
}

#[test]
fn tag_listing_shows_only_tags_with_short_revisions() {
    let refs = [
        info("refs/heads/main", 1),
        info("refs/tags/v1", 2),
        info("refs/tags/rel/2", 3),
    ];
    let lines = tag_lines(&refs);
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("v1  blake3:"), "{lines:?}");
    assert!(lines[1].starts_with("rel/2  blake3:"), "{lines:?}");
    assert_eq!(tag_lines(&[info("refs/heads/main", 1)]).len(), 0);
}

#[test]
fn a_revision_is_an_id_a_full_name_a_branch_or_a_tag() {
    let refs = [
        info("refs/heads/dev", 1),
        info("refs/tags/v1", 2),
        info("refs/heads/v1", 4),
    ];
    let id = digest(9);
    assert_eq!(find_revision(&refs, &id.to_string()).unwrap(), id);
    assert_eq!(find_revision(&refs, "dev").unwrap(), digest(1));
    assert_eq!(find_revision(&refs, "refs/tags/v1").unwrap(), digest(2));
    assert_eq!(
        find_revision(&refs, "v1").unwrap(),
        digest(4),
        "a branch wins"
    );
    let err = find_revision(&refs, "nope").unwrap_err();
    assert!(err.to_string().contains("nope"), "{err}");
}

#[test]
fn delete_texts_name_the_model_and_its_deadline() {
    let deleted = lifecycle_response(true);
    assert!(deleted_message(&deleted).contains("ada/bert"));
    assert!(deleted_message(&deleted).contains("2026-01-31T00:00:00Z"));
    assert_eq!(
        deleted_line(&deleted),
        "ada/bert  deleted 2026-01-01T00:00:00Z  restorable until 2026-01-31T00:00:00Z"
    );
    let unknown = lifecycle_response(false);
    assert!(deleted_line(&unknown).contains("an unknown time"));
    assert_eq!(
        visibility_line("ada", "bert", "private"),
        "ada/bert is now private"
    );
}

fn purge_response(repositories: &[&str], hidden: u32) -> PurgeResponse {
    PurgeResponse {
        blake3: Digest::blake3_of(b"x"),
        size: 2048,
        repositories: repositories.iter().map(|r| (*r).to_owned()).collect(),
        hidden_repositories: hidden,
        purged: false,
    }
}

#[test]
fn a_purge_preview_says_it_changed_nothing() {
    let text = purge_text(&purge_response(&["ada/bert", "ada/ernie"], 3), false);
    assert!(text.starts_with("would remove blake3:"), "{text}");
    assert!(text.contains("(2.0 KiB)"), "{text}");
    assert!(text.contains("repositories: ada/bert, ada/ernie"), "{text}");
    assert!(text.contains("hidden repositories: 3"), "{text}");
    assert!(
        text.ends_with("preview only, pass --yes to remove the bytes"),
        "{text}"
    );
}

#[test]
fn a_confirmed_purge_reports_the_same_facts_without_the_hint() {
    let text = purge_text(&purge_response(&[], 0), true);
    assert!(text.starts_with("removed blake3:"), "{text}");
    assert!(text.contains("repositories: none visible to you"), "{text}");
    assert!(!text.contains("preview only"), "{text}");
}
