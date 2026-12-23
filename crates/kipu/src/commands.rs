// SPDX-License-Identifier: Apache-2.0
//! Command bodies. Each one loads the configuration and calls into `kipu-api`. The remote
//! commands build a `kipu-client` connection, make one call and print the result.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use kipu_api::config::Config;
use kipu_api::operator::issue_token;
use kipu_api::setup::bootstrap_admin;
use kipu_api::state::open_sqlite;
use kipu_client::{default_cache_dir, Client, ClientConfig, ClientError, PullOptions, PushOptions};

use crate::cli::{
    GlobalArgs, LogArgs, LsArgs, ModelCommand, PullArgs, PushArgs, RemoteCommand, SmokeArgs,
    VisibilityArg,
};
use crate::commands_lifecycle as lifecycle;
use crate::commands_orgs as orgs;
use crate::output;
use crate::remote::{self, RepoRef, Target, DEFAULT_BRANCH};

/// Models or commits requested per page from the server.
const PAGE_SIZE: u32 = 100;

/// `kipu serve`: run the server until Ctrl-C.
pub(crate) async fn serve(config_path: Option<&Path>) -> Result<()> {
    let config = Config::load(config_path).context("loading configuration")?;
    kipu_api::serve(config).await?;
    Ok(())
}

/// `kipu admin bootstrap`: create the first administrator and mark setup complete.
pub(crate) async fn bootstrap(
    config_path: Option<&Path>,
    handle: &str,
    password_file: &Path,
) -> Result<()> {
    let config = Config::load(config_path).context("loading configuration")?;
    let store = open_sqlite(&config).await?;
    bootstrap_admin(&store, &config, handle, password_file).await?;
    println!("Created administrator {handle}. Setup is complete.");
    Ok(())
}

/// `kipu admin token`: create a token for an existing account and print its secret on one line.
pub(crate) async fn admin_token(
    config_path: Option<&Path>,
    handle: &str,
    name: &str,
    scopes: &[String],
    days: u32,
) -> Result<()> {
    let config = Config::load(config_path).context("loading configuration")?;
    let store = open_sqlite(&config).await?;
    let secret = issue_token(&store, handle, name, scopes, days)
        .await
        .map_err(|err| anyhow!("cannot issue the token: {err}"))?;
    println!("{secret}");
    Ok(())
}

/// `kipu version`: print the version.
pub(crate) fn version() {
    println!("kipu {}", env!("CARGO_PKG_VERSION"));
}

/// `kipu smoke`: run the smoke test against the server named by the flags, environment or file.
pub(crate) async fn smoke(global: &GlobalArgs, args: SmokeArgs) -> Result<()> {
    let remote = resolve_connection(global)?;
    let Some(token) = remote.token else {
        bail!("smoke needs a token: pass --token, set KIPU_TOKEN, or add token = \"...\" to the configuration file");
    };
    crate::smoke::run(&remote.endpoint, &token, args.large_mib).await
}

/// Run one remote command against the server named by the flags, environment or configuration.
pub(crate) async fn remote(global: &GlobalArgs, command: RemoteCommand) -> Result<()> {
    let client = connect(global)?;
    match command {
        RemoteCommand::Whoami => whoami(&client).await,
        RemoteCommand::Model(ModelCommand::Create {
            repo,
            visibility,
            storage,
        }) => model_create(&client, &repo, visibility, storage.as_deref()).await,
        RemoteCommand::Model(ModelCommand::Lifecycle(command)) => {
            lifecycle::model(&client, command).await
        }
        RemoteCommand::Model(ModelCommand::Access(command)) => orgs::access(&client, command).await,
        RemoteCommand::Org(command) => orgs::org(&client, command).await,
        RemoteCommand::Team(command) => orgs::team(&client, command).await,
        RemoteCommand::Tag(command) => lifecycle::tag(&client, command).await,
        RemoteCommand::Purge(args) => lifecycle::purge(&client, args).await,
        RemoteCommand::Push(args) => push(&client, args).await,
        RemoteCommand::Pull(args) => pull(&client, args).await,
        RemoteCommand::Ls(args) => ls(&client, args).await,
        RemoteCommand::Log(args) => log(&client, args).await,
    }
}

/// The endpoint and token: the merged flag and environment values, then the configuration file.
fn resolve_connection(global: &GlobalArgs) -> Result<remote::Remote> {
    let path = remote::config_path();
    let file = remote::load_config(path.as_deref()).map_err(|reason| anyhow!(reason))?;
    remote::resolve_remote(
        global.endpoint.clone(),
        global.token.clone(),
        &file,
        path.as_deref(),
    )
    .map_err(|reason| anyhow!(reason))
}

/// Build the client from the merged flag and environment values, then the configuration file.
pub(crate) fn connect(global: &GlobalArgs) -> Result<Client> {
    let remote = resolve_connection(global)?;
    let config = ClientConfig {
        endpoint: remote.endpoint,
        token: remote.token,
        cache_dir: default_cache_dir(),
    };
    Client::new(config).map_err(remote_error)
}

/// The anyhow error that `main` prints, carrying the readable form of a client error.
pub(crate) fn remote_error(err: ClientError) -> anyhow::Error {
    anyhow!(output::explain(err))
}

async fn whoami(client: &Client) -> Result<()> {
    let me = client.whoami().await.map_err(remote_error)?;
    println!("{}", output::whoami(&me.handle, &me.id, me.instance_admin));
    Ok(())
}

async fn model_create(
    client: &Client,
    repo: &RepoRef,
    visibility: Option<VisibilityArg>,
    storage: Option<&str>,
) -> Result<()> {
    let keyword = visibility.map(VisibilityArg::as_str);
    let model = client
        .create_model_with_storage(&repo.namespace, &repo.name, keyword, storage)
        .await
        .map_err(remote_error)?;
    let line = output::model_line(&model.namespace, &model.name, &model.visibility);
    println!("created {line}");
    Ok(())
}

async fn push(client: &Client, args: PushArgs) -> Result<()> {
    let options = PushOptions {
        branch: args.branch.clone(),
        message: args.message,
        ..PushOptions::default()
    };
    let repo = &args.to;
    let report = client
        .push(&repo.namespace, &repo.name, &args.path, &options)
        .await
        .map_err(remote_error)?;
    println!(
        "{}",
        output::push_summary(&report, &repo.to_string(), &args.branch)
    );
    Ok(())
}

async fn pull(client: &Client, args: PullArgs) -> Result<()> {
    let repo = &args.target.repo;
    let revision = args.target.revision.as_deref().unwrap_or(DEFAULT_BRANCH);
    let dest = args.dest.unwrap_or_else(|| PathBuf::from(&repo.name));
    let options = PullOptions {
        force: args.force,
        ..PullOptions::default()
    };
    let report = client
        .pull(&repo.namespace, &repo.name, revision, &dest, &options)
        .await
        .map_err(remote_error)?;
    println!(
        "{}",
        output::pull_summary(&report, &dest.display().to_string())
    );
    Ok(())
}

async fn ls(client: &Client, args: LsArgs) -> Result<()> {
    match args.target {
        None => list_models(client).await,
        Some(target) => list_files(client, &target).await,
    }
}

/// Print every model, following the cursor until the last page.
async fn list_models(client: &Client) -> Result<()> {
    let mut cursor: Option<String> = None;
    loop {
        let page = client
            .list_models(cursor.as_deref(), PAGE_SIZE)
            .await
            .map_err(remote_error)?;
        for model in &page.models {
            println!(
                "{}",
                output::model_line(&model.namespace, &model.name, &model.visibility)
            );
        }
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(()),
        }
    }
}

async fn list_files(client: &Client, target: &Target) -> Result<()> {
    let revision = target.revision.as_deref().unwrap_or(DEFAULT_BRANCH);
    let repo = &target.repo;
    let tree = client
        .tree(&repo.namespace, &repo.name, revision)
        .await
        .map_err(remote_error)?;
    for entry in &tree.entries {
        println!("{}", output::file_line(entry.size, &entry.path));
    }
    Ok(())
}

/// Print the newest `count` revisions of a reference, following pages as needed.
async fn log(client: &Client, args: LogArgs) -> Result<()> {
    let repo = &args.repo;
    let mut cursor: Option<String> = None;
    let mut remaining = args.count;
    loop {
        let limit = remaining.min(PAGE_SIZE);
        let page = client
            .commits(
                &repo.namespace,
                &repo.name,
                &args.reference,
                cursor.as_deref(),
                limit,
            )
            .await
            .map_err(remote_error)?;
        for commit in page.commits.iter().take(remaining as usize) {
            let line = output::commit_line(
                &commit.revision,
                &commit.at,
                &commit.author,
                &commit.message,
            );
            println!("{line}");
            remaining -= 1;
        }
        match (remaining, page.next_cursor) {
            (0, _) | (_, None) => return Ok(()),
            (_, next) => cursor = next,
        }
    }
}
