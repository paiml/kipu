// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar of the lifecycle commands: tags, visibility, soft delete, restore, hard
//! delete and the purge of file bytes. Their bodies live in `commands_lifecycle`.

use clap::{Args, Subcommand};
use kipu_client::PurgeTarget;

use crate::remote::{self, RepoRef};

/// Longest purge reason the server accepts, in characters.
const MAX_REASON_CHARS: usize = 500;
/// Hex digits of a BLAKE3 digest.
const BLAKE3_HEX_LEN: usize = 64;
/// Prefix that a digest may carry on the command line; the server wants bare hex.
const BLAKE3_PREFIX: &str = "blake3:";

/// `kipu tag`: manage the tags of a repository.
#[derive(Debug, Subcommand)]
pub(crate) enum TagCommand {
    /// Create a tag at a revision. It never moves afterwards.
    Create {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
        /// Name of the new tag.
        #[arg(value_name = "TAG")]
        tag: String,
        /// Branch, tag or revision id to tag. Defaults to the head of the default branch.
        #[arg(long, value_name = "REV")]
        revision: Option<String>,
    },
    /// List the tags of a repository with their revisions.
    Ls {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
    },
    /// Delete a tag.
    Rm {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
        /// Name of the tag.
        #[arg(value_name = "TAG")]
        tag: String,
    },
}

/// The lifecycle commands of `kipu model`, next to `create`.
#[derive(Debug, Subcommand)]
pub(crate) enum ModelLifecycle {
    /// Change who may see a repository.
    Visibility {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
        /// The new visibility.
        #[arg(value_enum, value_name = "VISIBILITY")]
        visibility: crate::cli::VisibilityArg,
    },
    /// Soft-delete a repository. It can be restored until the printed deadline.
    Rm {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
    },
    /// Bring a soft-deleted repository back.
    Restore {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
    },
    /// List the soft-deleted repositories with their restore deadline.
    Deleted,
    /// Remove a soft-deleted repository for good. Needs the token of an instance administrator.
    Purge {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
    },
}

/// Arguments of `purge`: remove the bytes of one file from every repository.
#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("target")
        .required(true)
        .args(["path", "blake3"])
))]
pub(crate) struct PurgeArgs {
    /// Repository as namespace/name.
    #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
    pub(crate) repo: RepoRef,
    /// Repository path of the file to remove.
    #[arg(long, value_name = "PATH")]
    pub(crate) path: Option<String>,
    /// Revision to look the path up in. Defaults to the default branch.
    #[arg(long, value_name = "REV", conflicts_with = "blake3")]
    pub(crate) revision: Option<String>,
    /// BLAKE3 digest of the blob to remove, in hex.
    #[arg(long, value_name = "HEX", value_parser = parse_blake3)]
    pub(crate) blake3: Option<String>,
    /// Why the bytes are removed. It is recorded in the audit log.
    #[arg(long, value_name = "TEXT", value_parser = parse_reason)]
    pub(crate) reason: String,
    /// Remove the bytes. Without it, only show what would be removed.
    #[arg(long)]
    pub(crate) yes: bool,
}

impl PurgeArgs {
    /// The file the client call names, from whichever selector was given.
    pub(crate) fn target(&self) -> PurgeTarget {
        match (&self.path, &self.blake3) {
            (Some(path), _) => PurgeTarget::Path {
                path: path.clone(),
                revision: self.revision.clone(),
            },
            (None, hex) => PurgeTarget::Blake3(hex.clone().unwrap_or_default()),
        }
    }
}

/// A BLAKE3 digest as 64 lowercase hex digits. A `blake3:` prefix is accepted and dropped.
pub(crate) fn parse_blake3(text: &str) -> Result<String, String> {
    let hex = text.strip_prefix(BLAKE3_PREFIX).unwrap_or(text);
    let valid = hex.len() == BLAKE3_HEX_LEN && hex.chars().all(|c| c.is_ascii_hexdigit());
    if !valid {
        return Err(format!("expected {BLAKE3_HEX_LEN} hexadecimal digits"));
    }
    Ok(hex.to_ascii_lowercase())
}

/// A purge reason of 1 to 500 characters once trimmed.
pub(crate) fn parse_reason(text: &str) -> Result<String, String> {
    let reason = text.trim();
    if reason.is_empty() {
        return Err("the reason must not be empty".to_owned());
    }
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(format!(
            "the reason is longer than {MAX_REASON_CHARS} characters"
        ));
    }
    Ok(reason.to_owned())
}
