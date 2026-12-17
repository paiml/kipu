// SPDX-License-Identifier: Apache-2.0
//! Kipu binary: server and command-line client.

mod cli;
mod cli_lifecycle;
mod commands;
mod commands_lifecycle;
#[cfg(test)]
mod lifecycle_tests;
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
