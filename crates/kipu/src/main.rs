// SPDX-License-Identifier: Apache-2.0
//! Kipu binary: server and command-line client.

#[cfg(test)]
mod admin_attack_tests;
#[cfg(test)]
mod admin_tests;
mod cli;
mod cli_data;
mod cli_jobs;
mod cli_keys;
mod cli_lifecycle;
mod cli_orgs;
mod commands;
mod commands_admin;
mod commands_data;
mod commands_jobs;
mod commands_keys;
mod commands_lifecycle;
mod commands_orgs;
#[cfg(test)]
mod data_tests;
#[cfg(test)]
mod jobs_tests;
#[cfg(test)]
mod keys_tests;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod ls_tests;
#[cfg(test)]
mod orgs_tests;
mod output;
mod remote;
#[cfg(test)]
mod remote_tests;
mod smoke;
mod smoke_lifecycle;
#[cfg(test)]
mod smoke_lifecycle_tests;
mod smoke_steps;
mod smoke_support;
#[cfg(test)]
mod smoke_tests;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cli::run().await
}
