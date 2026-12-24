// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar and tracing setup. Each command body lives in `commands`.

use std::fmt;
use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};
use kipu_api::operator::MAX_TOKEN_DAYS;
use tracing_subscriber::EnvFilter;

use crate::cli_data::{BackupArgs, MigrateDbArgs, RestoreArgs};
use crate::cli_jobs::{FsckArgs, GcArgs, MoveArgs};
use crate::cli_keys::{KeyCommand, SignArgs};
use crate::cli_lifecycle::{ModelLifecycle, PurgeArgs, TagCommand};
use crate::cli_orgs::{AccessCommand, OrgCommand, TeamCommand};
use crate::remote::{self, RepoRef, Target, DEFAULT_BRANCH};

/// Top-level command line.
#[derive(Debug, Parser)]
#[command(
    name = "kipu",
    version,
    about = "Kipu model registry: server and command-line client"
)]
pub(crate) struct Cli {
    /// Options for the remote commands.
    #[command(flatten)]
    pub(crate) global: GlobalArgs,
    /// The command to run.
    #[command(subcommand)]
    pub(crate) command: Command,
}

/// Server address and token. Each one comes from its flag, then its environment variable, then
/// the configuration file.
#[derive(Args)]
pub(crate) struct GlobalArgs {
    /// Server address as an http or https URL.
    #[arg(long, global = true, value_name = "URL", env = "KIPU_ENDPOINT")]
    pub(crate) endpoint: Option<String>,
    /// Bearer token. Prefer `KIPU_TOKEN` or the configuration file to keep it out of shell history.
    #[arg(
        long,
        global = true,
        value_name = "TOKEN",
        env = "KIPU_TOKEN",
        hide_env_values = true
    )]
    pub(crate) token: Option<String>,
}

impl fmt::Debug for GlobalArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token = self.token.as_ref().map(|_| "<redacted>");
        f.debug_struct("GlobalArgs")
            .field("endpoint", &self.endpoint)
            .field("token", &token)
            .finish()
    }
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run the HTTP server.
    Serve {
        /// Configuration file. Without it, /etc/kipu/kipu.toml, then ./kipu.toml, then the defaults.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Instance administration.
    #[command(subcommand)]
    Admin(AdminCommand),
    /// Print the version.
    Version,
    /// Commands that talk to a Kipu server.
    #[command(flatten)]
    Remote(RemoteCommand),
    /// Exercise a running server end to end and stop at the first failing step.
    Smoke(SmokeArgs),
    /// Find files and revisions that nothing uses. With --confirm, remove those that are due.
    Gc(GcArgs),
    /// Check the stored files against the database.
    Fsck(FsckArgs),
    /// Write a backup of the database. Runs on the server's host and may run while it serves.
    Backup(BackupArgs),
    /// Restore a backup into an empty database.
    Restore(RestoreArgs),
    /// Apply pending database migrations, or with --check only list them.
    MigrateDb(MigrateDbArgs),
    /// Create, register, list and revoke signing keys.
    #[command(subcommand)]
    Key(KeyCommand),
    /// Sign a stored revision with the key in a file.
    Sign(SignArgs),
    /// Check that a running server answers on /healthz. Exits 0 on 200, otherwise 1 with one line.
    Healthcheck {
        /// Base address of the server, as http or https. Without it, the listen address of the
        /// configuration is asked.
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Configuration file, as for `serve`.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

/// Administration commands.
#[derive(Debug, Subcommand)]
pub(crate) enum AdminCommand {
    /// Create the first administrator and mark setup complete, without the browser wizard.
    Bootstrap {
        /// Handle of the administrator account.
        #[arg(long, value_name = "HANDLE")]
        handle: String,
        /// File whose first line is the password. The password is never given on the command line.
        #[arg(long, value_name = "PATH")]
        password_file: PathBuf,
        /// Configuration file, as for `serve`.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Create an API token for an existing account. The secret is printed once, on its own line.
    Token {
        /// Handle of the account that owns the token.
        #[arg(long, value_name = "HANDLE")]
        handle: String,
        /// Name of the token, unique for the account.
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Scope that the token grants. Repeat the flag for more than one.
        #[arg(long = "scope", value_name = "SCOPE", default_value = "models:write")]
        scopes: Vec<String>,
        /// Days until the token expires.
        #[arg(
            long,
            value_name = "DAYS",
            default_value_t = 30,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_TOKEN_DAYS))
        )]
        days: u32,
        /// Configuration file, as for `serve`.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
    /// Set the password of an account from a file, end its sessions and say what happened to its
    /// API tokens. Works on the database directly and may run while the server runs.
    ResetPassword {
        /// Handle of the account.
        #[arg(long, value_name = "HANDLE")]
        handle: String,
        /// File whose first line is the new password, readable only by its owner. `-` reads
        /// standard input. The password is never given on the command line.
        #[arg(long, value_name = "PATH")]
        password_file: PathBuf,
        /// Also delete the API tokens of the account. Without it they are kept.
        #[arg(long)]
        revoke_tokens: bool,
        /// Configuration file, as for `serve`.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

/// Arguments of `smoke`.
#[derive(Debug, Args)]
pub(crate) struct SmokeArgs {
    /// Size of the large file that the smoke test pushes and pulls, in MiB.
    #[arg(
        long,
        value_name = "MIB",
        default_value_t = 64,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub(crate) large_mib: u32,
}

/// Commands that talk to a Kipu server through `kipu-client`.
#[derive(Debug, Subcommand)]
pub(crate) enum RemoteCommand {
    /// Show the account behind the token.
    Whoami,
    /// Manage model repositories.
    #[command(subcommand)]
    Model(ModelCommand),
    /// Commit a directory as the next revision of a branch.
    Push(PushArgs),
    /// Download a revision into a directory. The revision defaults to main.
    Pull(PullArgs),
    /// List models, or the files of one revision.
    Ls(LsArgs),
    /// Show the history of a branch.
    Log(LogArgs),
    /// Manage the tags of a model.
    #[command(subcommand)]
    Tag(TagCommand),
    /// Permanently remove the bytes of one file.
    Purge(PurgeArgs),
    /// Manage organizations, their members and invitations.
    #[command(subcommand)]
    Org(OrgCommand),
    /// Manage the teams of an organization.
    #[command(subcommand)]
    Team(TeamCommand),
}

/// Model repository commands.
#[derive(Debug, Subcommand)]
pub(crate) enum ModelCommand {
    /// Create a model repository.
    Create {
        /// Repository as namespace/name.
        #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
        repo: RepoRef,
        /// Who may see the repository. The server default applies when omitted.
        #[arg(long, value_enum, value_name = "VISIBILITY")]
        visibility: Option<VisibilityArg>,
        /// Storage backend that holds the files. The server default applies when omitted.
        #[arg(long, value_name = "NAME")]
        storage: Option<String>,
    },
    /// Visibility, deletion and restore.
    #[command(flatten)]
    Lifecycle(ModelLifecycle),
    /// Who may act on a repository: accounts and teams with a role.
    #[command(subcommand)]
    Access(AccessCommand),
    /// Move the files of a model to another storage backend.
    Move(MoveArgs),
}

/// Visibility keywords accepted by `model create` and `model visibility`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum VisibilityArg {
    /// Anyone may read.
    Public,
    /// Anyone may browse and read text and cards, but not download the files.
    ViewOnly,
    /// Signed-in accounts may read.
    Internal,
    /// Only members may read.
    Private,
}

impl VisibilityArg {
    /// The keyword the server expects.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::ViewOnly => "view_only",
            Self::Internal => "internal",
            Self::Private => "private",
        }
    }
}

/// Arguments of `push`.
#[derive(Debug, Args)]
pub(crate) struct PushArgs {
    /// Directory whose files are committed.
    #[arg(value_name = "PATH", default_value = ".")]
    pub(crate) path: PathBuf,
    /// Repository to push to, as namespace/name.
    #[arg(long, value_name = "NS/NAME", value_parser = remote::parse_repo)]
    pub(crate) to: RepoRef,
    /// Branch to move.
    #[arg(long, value_name = "BRANCH", default_value = DEFAULT_BRANCH)]
    pub(crate) branch: String,
    /// Commit message.
    #[arg(
        short = 'm',
        long,
        value_name = "MESSAGE",
        default_value = "Update from kipu push"
    )]
    pub(crate) message: String,
    /// Private key file that signs the new revision. The key must be registered for the model.
    #[arg(long, value_name = "FILE", env = "KIPU_SIGN_KEY")]
    pub(crate) sign_key: Option<PathBuf>,
    /// JSON file that says how the model was made. It is stored in the revision and shown on the
    /// model page.
    #[arg(long, value_name = "FILE")]
    pub(crate) provenance: Option<PathBuf>,
}

/// Arguments of `pull`.
#[derive(Debug, Args)]
pub(crate) struct PullArgs {
    /// Repository and optional revision, as namespace/name@revision.
    #[arg(value_name = "NS/NAME[@REV]", value_parser = remote::parse_target)]
    pub(crate) target: Target,
    /// Directory to write into. Defaults to the model name.
    #[arg(value_name = "DEST")]
    pub(crate) dest: Option<PathBuf>,
    /// Replace files at the destination whose content differs.
    #[arg(long)]
    pub(crate) force: bool,
}

/// Arguments of `ls`. Without a model name the models are listed, and the filters, the sort and
/// the limit apply to that listing. With a name the files of a revision are listed, and none of
/// those options may be given.
#[derive(Debug, Args)]
pub(crate) struct LsArgs {
    /// Repository and optional revision. Without it, the models are listed.
    #[arg(
        value_name = "NS/NAME[@REV]",
        value_parser = remote::parse_target,
        conflicts_with_all = ["search", "task", "library", "license", "owner", "sort", "limit"],
    )]
    pub(crate) target: Option<Target>,
    /// Find models whose name, tags or card contain this text.
    #[arg(long, value_name = "TEXT")]
    pub(crate) search: Option<String>,
    /// List models that carry this task or tag.
    #[arg(long, value_name = "TASK")]
    pub(crate) task: Option<String>,
    /// List models written for this library.
    #[arg(long, value_name = "LIBRARY")]
    pub(crate) library: Option<String>,
    /// List models with this license.
    #[arg(long, value_name = "LICENSE")]
    pub(crate) license: Option<String>,
    /// List models of this namespace.
    #[arg(long, value_name = "NS")]
    pub(crate) owner: Option<String>,
    /// Order of the models.
    #[arg(long, value_name = "ORDER", value_enum)]
    pub(crate) sort: Option<SortArg>,
    /// Most models to show, counted over all pages.
    #[arg(
        long,
        value_name = "COUNT",
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub(crate) limit: Option<u32>,
}

/// Orders accepted by `ls --sort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum SortArg {
    /// By namespace and name.
    Name,
    /// Most recently updated first.
    Updated,
    /// Largest first.
    Size,
}

impl SortArg {
    /// The keyword the server takes for this order.
    pub(crate) fn keyword(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Updated => "updated",
            Self::Size => "size",
        }
    }
}

/// Arguments of `log`.
#[derive(Debug, Args)]
pub(crate) struct LogArgs {
    /// Repository, as namespace/name.
    #[arg(value_name = "NS/NAME", value_parser = remote::parse_repo)]
    pub(crate) repo: RepoRef,
    /// Branch or tag whose history to show.
    #[arg(long = "ref", value_name = "REF", default_value = DEFAULT_BRANCH)]
    pub(crate) reference: String,
    /// Number of revisions to show.
    #[arg(
        short = 'n',
        long,
        value_name = "COUNT",
        default_value_t = 20,
        value_parser = clap::value_parser!(u32).range(1..)
    )]
    pub(crate) count: u32,
}

/// Parse the arguments, set up logging and run the chosen command.
pub(crate) async fn run() -> Result<()> {
    init_tracing();
    let Cli { global, command } = Cli::parse();
    match command {
        Command::Serve { config } => crate::commands::serve(config.as_deref()).await,
        Command::Admin(admin) => run_admin(admin).await,
        Command::Healthcheck { url, config } => {
            crate::commands_admin::healthcheck(config.as_deref(), url.as_deref()).await
        }
        Command::Version => {
            crate::commands::version();
            Ok(())
        }
        Command::Remote(remote_command) => crate::commands::remote(&global, remote_command).await,
        Command::Smoke(args) => crate::commands::smoke(&global, args).await,
        Command::Gc(args) => crate::commands_jobs::gc(&global, args).await,
        Command::Fsck(args) => crate::commands_jobs::fsck(&global, args).await,
        Command::Backup(args) => crate::commands_data::backup(args).await,
        Command::Restore(args) => crate::commands_data::restore(args).await,
        Command::MigrateDb(args) => crate::commands_data::migrate_db(args).await,
        Command::Key(command) => crate::commands_keys::key(&global, command).await,
        Command::Sign(args) => crate::commands_keys::sign(&global, args).await,
    }
}

/// Run one administration command.
async fn run_admin(command: AdminCommand) -> Result<()> {
    match command {
        AdminCommand::Bootstrap {
            handle,
            password_file,
            config,
        } => crate::commands::bootstrap(config.as_deref(), &handle, &password_file).await,
        AdminCommand::Token {
            handle,
            name,
            scopes,
            days,
            config,
        } => crate::commands::admin_token(config.as_deref(), &handle, &name, &scopes, days).await,
        AdminCommand::ResetPassword {
            handle,
            password_file,
            revoke_tokens,
            config,
        } => {
            crate::commands_admin::reset_password_command(
                config.as_deref(),
                &handle,
                &password_file,
                revoke_tokens,
            )
            .await
        }
    }
}

/// Log to stderr, filtered by `RUST_LOG` and defaulting to `info`.
fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
    }

    #[test]
    fn serve_takes_an_optional_config_path() {
        let cli = parse(&["serve"]).unwrap();
        assert!(matches!(cli.command, Command::Serve { config: None }));
        let cli = parse(&["serve", "--config", "/etc/kipu/kipu.toml"]).unwrap();
        assert!(matches!(cli.command, Command::Serve { config: Some(_) }));
    }

    #[test]
    fn bootstrap_needs_a_handle_and_a_password_file() {
        let cli = parse(&[
            "admin",
            "bootstrap",
            "--handle",
            "ada",
            "--password-file",
            "/pw",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Admin(AdminCommand::Bootstrap { ref handle, .. }) if handle == "ada"
        ));
        assert!(parse(&["admin", "bootstrap", "--handle", "ada"]).is_err());
        assert!(parse(&["admin", "bootstrap", "--password-file", "/pw"]).is_err());
    }

    #[test]
    fn version_is_a_plain_command() {
        assert!(matches!(
            parse(&["version"]).unwrap().command,
            Command::Version
        ));
    }

    #[test]
    fn unknown_commands_are_rejected() {
        assert!(parse(&["push"]).is_err());
        assert!(parse(&["admin", "reset-password", "ada"]).is_err());
    }

    #[test]
    fn reset_password_needs_a_handle_and_a_password_file() {
        let Command::Admin(AdminCommand::ResetPassword {
            handle,
            password_file,
            revoke_tokens,
            config,
        }) = parse(&[
            "admin",
            "reset-password",
            "--handle",
            "ada",
            "--password-file",
            "-",
        ])
        .unwrap()
        .command
        else {
            panic!("expected admin reset-password");
        };
        assert_eq!(handle, "ada");
        assert_eq!(password_file, PathBuf::from("-"));
        assert!(!revoke_tokens && config.is_none());
        assert!(parse(&["admin", "reset-password", "--handle", "ada"]).is_err());
        assert!(parse(&["admin", "reset-password", "--password-file", "/pw"]).is_err());
    }

    #[test]
    fn reset_password_takes_the_revoke_flag_and_no_password_argument() {
        let Command::Admin(AdminCommand::ResetPassword { revoke_tokens, .. }) = parse(&[
            "admin",
            "reset-password",
            "--handle",
            "ada",
            "--password-file",
            "/pw",
            "--revoke-tokens",
        ])
        .unwrap()
        .command
        else {
            panic!("expected admin reset-password");
        };
        assert!(revoke_tokens);
        assert!(parse(&[
            "admin",
            "reset-password",
            "--handle",
            "ada",
            "--password-file",
            "/pw",
            "--password",
            "x",
        ])
        .is_err());
    }

    #[test]
    fn healthcheck_takes_an_optional_url_and_config() {
        let Command::Healthcheck { url, config } = parse(&["healthcheck"]).unwrap().command else {
            panic!("expected healthcheck");
        };
        assert!(url.is_none() && config.is_none());
        let Command::Healthcheck { url, .. } =
            parse(&["healthcheck", "--url", "http://127.0.0.1:8080"])
                .unwrap()
                .command
        else {
            panic!("expected healthcheck");
        };
        assert_eq!(url.as_deref(), Some("http://127.0.0.1:8080"));
    }

    #[test]
    fn smoke_takes_a_large_file_size_in_mebibytes() {
        let cli = parse(&["smoke"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Smoke(SmokeArgs { large_mib: 64 })
        ));
        let cli = parse(&["smoke", "--large-mib", "33"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Smoke(SmokeArgs { large_mib: 33 })
        ));
        assert!(parse(&["smoke", "--large-mib", "0"]).is_err());
        assert!(parse(&["smoke", "--large-mib", "many"]).is_err());
    }

    #[test]
    fn smoke_reads_the_global_endpoint_and_token() {
        let cli = parse(&[
            "smoke",
            "--endpoint",
            "http://127.0.0.1:8080",
            "--token",
            "kipu_t",
        ])
        .unwrap();
        assert_eq!(
            cli.global.endpoint.as_deref(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(cli.global.token.as_deref(), Some("kipu_t"));
    }

    #[test]
    fn admin_token_takes_a_handle_and_a_name_and_nothing_else_is_required() {
        let Command::Admin(AdminCommand::Token {
            handle,
            name,
            scopes,
            days,
            config,
        }) = parse(&["admin", "token", "--handle", "ada", "--name", "ci"])
            .unwrap()
            .command
        else {
            panic!("expected admin token");
        };
        assert_eq!((handle.as_str(), name.as_str()), ("ada", "ci"));
        assert_eq!(
            (scopes, days, config),
            (vec!["models:write".to_owned()], 30, None)
        );
        assert!(parse(&["admin", "token", "--handle", "ada"]).is_err());
        assert!(parse(&["admin", "token", "--name", "ci"]).is_err());
    }

    #[test]
    fn admin_token_scope_flag_replaces_the_default_and_can_repeat() {
        let Command::Admin(AdminCommand::Token { scopes, .. }) = parse(&[
            "admin",
            "token",
            "--handle",
            "ada",
            "--name",
            "ci",
            "--scope",
            "models:read",
            "--scope",
            "models:write",
        ])
        .unwrap()
        .command
        else {
            panic!("expected admin token");
        };
        assert_eq!(scopes, ["models:read", "models:write"]);
    }

    #[test]
    fn admin_token_lifetime_is_one_to_the_operator_maximum_of_days() {
        let days = |value: &str| {
            parse(&[
                "admin", "token", "--handle", "ada", "--name", "ci", "--days", value,
            ])
            .map(|cli| match cli.command {
                Command::Admin(AdminCommand::Token { days, .. }) => days,
                _ => 0,
            })
        };
        assert_eq!(days("1").unwrap(), 1);
        assert_eq!(days("365").unwrap(), 365);
        assert!(days("0").is_err());
        assert!(days("366").is_err());
        assert!(days("soon").is_err());
    }
}
