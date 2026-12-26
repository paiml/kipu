// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar of signing keys and of `sign`. Their bodies live in `commands_keys`.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::remote::{self, Target};

/// `kipu key`: create, register, list and revoke signing keys.
#[derive(Debug, Subcommand)]
pub(crate) enum KeyCommand {
    /// Create a signing key in a new private key file that only its owner may read. The public
    /// half is printed; the private key is never printed.
    Generate {
        /// Private key file to create. An existing file is never overwritten.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
    /// Register the public key of a file for your account, or for an organization with --org.
    /// A private key file is accepted too; only its public half is sent.
    Add {
        /// Key file: a private key from `kipu key generate`, or a public key.
        #[arg(value_name = "FILE")]
        file: PathBuf,
        /// Label of the key, shown next to its fingerprint.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Organization whose key this is. The caller must be an owner of it.
        #[arg(long, value_name = "ORG")]
        org: Option<String>,
    },
    /// List the signing keys of your account, or of an organization with --org.
    List {
        /// Organization whose keys to list.
        #[arg(long, value_name = "ORG")]
        org: Option<String>,
    },
    /// Revoke a key by its id. Signatures made with it stop counting as valid.
    Revoke {
        /// Id of the key, as `kipu key list` shows it.
        #[arg(value_name = "ID")]
        id: String,
        /// Organization whose key this is.
        #[arg(long, value_name = "ORG")]
        org: Option<String>,
    },
}

/// Arguments of `sign`.
#[derive(Debug, Args)]
pub(crate) struct SignArgs {
    /// Repository and optional revision, as namespace/name@revision. Defaults to main.
    #[arg(value_name = "NS/NAME[@REV]", value_parser = remote::parse_target)]
    pub(crate) target: Target,
    /// Private key file that signs the revision. The key must be registered for the model.
    #[arg(long, value_name = "FILE")]
    pub(crate) key: PathBuf,
}
