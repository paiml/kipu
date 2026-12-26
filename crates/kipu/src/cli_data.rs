// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar of the offline data commands: `kipu backup`, `kipu restore` and
//! `kipu migrate-db`. Their bodies live in `commands_data`.

use std::path::PathBuf;

use clap::Args;

/// Arguments of `backup`.
#[derive(Debug, Args)]
pub(crate) struct BackupArgs {
    /// File to write. `-` writes the backup to standard output.
    #[arg(long, value_name = "FILE")]
    pub(crate) output: PathBuf,
    /// Replace FILE when it already exists.
    #[arg(long)]
    pub(crate) force: bool,
    /// Configuration file, as for `serve`.
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}

/// Arguments of `restore`.
#[derive(Debug, Args)]
pub(crate) struct RestoreArgs {
    /// Backup file to read.
    #[arg(value_name = "FILE")]
    pub(crate) file: PathBuf,
    /// Configuration file, as for `serve`.
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}

/// Arguments of `migrate-db`.
#[derive(Debug, Args)]
pub(crate) struct MigrateDbArgs {
    /// List the pending migrations and change nothing. Exits 1 when some are pending.
    #[arg(long)]
    pub(crate) check: bool,
    /// Configuration file, as for `serve`.
    #[arg(long, value_name = "PATH")]
    pub(crate) config: Option<PathBuf>,
}
