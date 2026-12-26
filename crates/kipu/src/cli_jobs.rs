// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar of `kipu gc` and `kipu fsck`. Their bodies live in `commands_jobs`.

use clap::Args;
use kipu_core::wire_jobs::JobRequest;

use crate::remote::{self, RepoRef};

/// Job kind of garbage collection.
const GC_KIND: &str = "gc";
/// Job kind of the integrity check.
const FSCK_KIND: &str = "fsck";
/// Job kind of moving a model to another storage backend.
const MOVE_KIND: &str = "move";

/// Arguments of `gc`.
#[derive(Debug, Args)]
pub(crate) struct GcArgs {
    /// Remove what is due: unused files and revisions past their grace period. Without it,
    /// nothing is removed.
    #[arg(long)]
    pub(crate) confirm: bool,
}

/// Arguments of `fsck`.
#[derive(Debug, Args)]
pub(crate) struct FsckArgs {
    /// Check only this storage backend. Without it, every backend is checked.
    #[arg(long, value_name = "NAME")]
    pub(crate) storage: Option<String>,
    /// Compare names and sizes only, without reading and hashing the files.
    #[arg(long)]
    pub(crate) quick: bool,
}

impl GcArgs {
    /// The request that starts this garbage collection.
    pub(crate) fn request(&self) -> JobRequest {
        JobRequest {
            kind: GC_KIND.to_owned(),
            confirm: self.confirm,
            ..JobRequest::default()
        }
    }
}

impl FsckArgs {
    /// The request that starts this integrity check.
    pub(crate) fn request(&self) -> JobRequest {
        JobRequest {
            kind: FSCK_KIND.to_owned(),
            storage: self.storage.clone(),
            quick: self.quick,
            ..JobRequest::default()
        }
    }
}

/// Arguments of `model move`.
#[derive(Debug, Args)]
pub(crate) struct MoveArgs {
    /// Model to move, as namespace/name.
    #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
    pub(crate) repo: RepoRef,
    /// Storage backend that is to hold its files.
    #[arg(long, value_name = "NAME")]
    pub(crate) to: String,
}

impl MoveArgs {
    /// The request that starts this move.
    pub(crate) fn request(&self) -> JobRequest {
        JobRequest {
            kind: MOVE_KIND.to_owned(),
            model: Some(self.repo.to_string()),
            to: Some(self.to.clone()),
            ..JobRequest::default()
        }
    }
}
