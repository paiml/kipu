// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar of `kipu gc` and `kipu fsck`. Their bodies live in `commands_jobs`.

use clap::Args;
use kipu_core::wire_jobs::JobRequest;

/// Job kind of garbage collection.
const GC_KIND: &str = "gc";
/// Job kind of the integrity check.
const FSCK_KIND: &str = "fsck";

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
