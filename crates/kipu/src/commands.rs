// SPDX-License-Identifier: Apache-2.0
//! Command bodies. Each one loads the configuration and calls into `kipu-api`. The remote
//! commands build a `kipu-client` connection, make one call and print the result.

use std::fs::File;
use std::future::Future;
use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use kipu_api::config::Config;
use kipu_api::operator::issue_token;
use kipu_api::setup::bootstrap_admin;
use kipu_api::state::open_store;
use kipu_client::{
    default_cache_dir, Client, ClientConfig, ClientError, ModelSearch, PullOptions, PushOptions,
};
use kipu_core::wire::{ModelList, ModelSummary};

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
    let store = open_store(&config).await?;
    bootstrap_admin(store.as_ref(), &config, handle, password_file).await?;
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
    let store = open_store(&config).await?;
    let secret = issue_token(store.as_ref(), handle, name, scopes, days)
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
        RemoteCommand::Model(ModelCommand::Move(args)) => {
            crate::commands_jobs::move_model(&client, args).await
        }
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

/// The JSON of a provenance file. The server takes less than this, so nothing longer is read.
pub(crate) fn read_provenance(path: &Path) -> Result<serde_json::Value> {
    const LIMIT: u64 = 1024 * 1024;
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(LIMIT).read_to_string(&mut text))
        .with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not JSON", path.display()))
}

async fn push(client: &Client, args: PushArgs) -> Result<()> {
    let options = PushOptions {
        branch: args.branch.clone(),
        message: args.message,
        signing_key: crate::commands_keys::load_signing_key(args.sign_key.as_deref())?,
        provenance: args
            .provenance
            .as_deref()
            .map(read_provenance)
            .transpose()?,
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
    match &args.target {
        None => list_models(client, &Listing::from_args(&args)).await,
        Some(target) => list_files(client, target).await,
    }
}

/// What `kipu ls` asks the server for, how many models to show, and whether the table gains the
/// date and size columns.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Listing {
    /// Filters and order sent with each page.
    pub(crate) search: ModelSearch,
    /// Most models to show over all pages. `None` shows every model.
    pub(crate) limit: Option<u32>,
    /// Whether rows carry the update time and size the server sent.
    pub(crate) detailed: bool,
}

impl Listing {
    /// The listing that the options of `ls` describe. A filter or a sort makes the table detailed.
    pub(crate) fn from_args(args: &LsArgs) -> Self {
        let filtered = args.search.is_some()
            || args.task.is_some()
            || args.library.is_some()
            || args.license.is_some()
            || args.owner.is_some();
        Self {
            search: ModelSearch {
                text: args.search.clone(),
                category: args.task.clone(),
                library: args.library.clone(),
                license: args.license.clone(),
                namespace: args.owner.clone(),
                sort: args.sort.map(|sort| sort.keyword().to_owned()),
            },
            limit: args.limit,
            detailed: filtered || args.sort.is_some(),
        }
    }
}

/// Print the models of a listing, one page at a time.
async fn list_models(client: &Client, listing: &Listing) -> Result<()> {
    let fetch = |cursor: Option<String>, count: u32| async move {
        client
            .search_models(&listing.search, cursor.as_deref(), count)
            .await
    };
    let show = |model: &ModelSummary| println!("{}", model_row(model, listing.detailed));
    walk_models(listing.limit, PAGE_SIZE, fetch, show).await
}

/// Walk the pages of a model listing and hand each shown model to `show`. The walk ends at the
/// last page, or once `limit` models were shown: the last page asks for only the rows still
/// wanted.
pub(crate) async fn walk_models<F, Fut, S>(
    limit: Option<u32>,
    page_size: u32,
    mut fetch: F,
    mut show: S,
) -> Result<()>
where
    F: FnMut(Option<String>, u32) -> Fut,
    Fut: Future<Output = std::result::Result<ModelList, ClientError>>,
    S: FnMut(&ModelSummary),
{
    let mut cursor: Option<String> = None;
    let mut remaining = limit;
    loop {
        let wanted = remaining.map_or(page_size, |left| left.min(page_size));
        let page = fetch(cursor.take(), wanted).await.map_err(remote_error)?;
        let room = remaining.map_or(usize::MAX, |left| left as usize);
        page.models.iter().take(room).for_each(&mut show);
        let shown = u32::try_from(page.models.len()).unwrap_or(u32::MAX);
        remaining = remaining.map(|left| left.saturating_sub(shown));
        match page.next_cursor {
            Some(next) if remaining != Some(0) => cursor = Some(next),
            _ => return Ok(()),
        }
    }
}

/// One row of the model table. A detailed row adds the update time and the size when the server
/// sent them.
pub(crate) fn model_row(model: &ModelSummary, detailed: bool) -> String {
    let mut parts = vec![output::model_line(
        &model.namespace,
        &model.name,
        &model.visibility,
    )];
    if detailed {
        parts.extend(model.updated_at.clone());
        parts.extend(model.bytes.map(output::human_bytes));
    }
    parts.join("  ")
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
