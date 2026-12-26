// SPDX-License-Identifier: Apache-2.0
//! Bodies of the offline data commands: `kipu backup`, `kipu restore` and `kipu migrate-db`.
//! They run on the server's host, read the configuration and open the database directly, so no
//! server has to answer. The functions that take a `Config` do the work; the command functions
//! only read the arguments and print.

use std::future::Future;
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use kipu_api::config::Config;
use kipu_api::database_settings::DatabaseConfig;
use kipu_api::state::{connect_store, open_store};
use kipu_meta::{BackupEnd, BackupError, MetadataStore, PgStore, SqliteStore};
use tokio::fs::File;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt, BufReader};

use crate::cli_data::{BackupArgs, MigrateDbArgs, RestoreArgs};

/// Mode of a backup file: readable and writable by its owner only.
const BACKUP_MODE: u32 = 0o600;
/// Sentence shown when a restore finds data in the database.
const NOT_EMPTY: &str = "The database already holds data, so nothing was restored.";
/// Sentence shown after a restore, because the backup holds the database only.
const FILES_NOT_INCLUDED: &str =
    "The files of the storage backends are not part of the backup. Copy them separately.";
/// Sentence shown when a running server holds the PostgreSQL database.
const IN_USE: &str = "Another Kipu server is using this database.";
/// Sentence shown when the backup could not be read or written because of the database or the
/// file system. The cause goes to the log.
const STORE_FAILED: &str = "The backup could not be read or written. See the log for the cause.";
/// Sentence shown when no migration is pending.
const UP_TO_DATE: &str = "The database is up to date.";

/// `kipu backup`: write the database to the file, or to standard output for `-`.
pub(crate) async fn backup(args: BackupArgs) -> Result<()> {
    let config = load_config(args.config.as_deref())?;
    let end = if args.output == Path::new("-") {
        let mut out = stdout_file()?;
        let end = backup_stream(&config, &mut out).await?;
        out.flush().await?;
        end
    } else {
        backup_file(&config, &args.output, args.force).await?
    };
    eprintln!("Backup written: {} rows.", end.rows);
    Ok(())
}

/// `kipu restore`: read a backup into the empty database named in the configuration.
pub(crate) async fn restore(args: RestoreArgs) -> Result<()> {
    let config = load_config(args.config.as_deref())?;
    let end = restore_file(&config, &args.file).await?;
    println!("Restored {} rows.", end.rows);
    println!("{FILES_NOT_INCLUDED}");
    Ok(())
}

/// `kipu migrate-db`: apply the pending migrations, or with `--check` only list them.
pub(crate) async fn migrate_db(args: MigrateDbArgs) -> Result<()> {
    let config = load_config(args.config.as_deref())?;
    let pending = pending_migrations(&config).await?;
    if args.check {
        for line in pending_lines(&pending) {
            println!("{line}");
        }
        return check_verdict(&pending);
    }
    open_store(&config).await?;
    for line in applied_lines(&pending) {
        println!("{line}");
    }
    Ok(())
}

/// Standard output as an asynchronous file: a duplicate of its descriptor, so dropping it leaves
/// the process's standard output open.
fn stdout_file() -> Result<File> {
    let fd = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .context("cannot use standard output")?;
    Ok(File::from_std(std::fs::File::from(fd)))
}

/// Read the configuration file, or the default one when `path` is `None`.
fn load_config(path: Option<&Path>) -> Result<Config> {
    Config::load(path).context("loading configuration")
}

/// Write a backup of the database into `out`. Refuses a SQLite database that does not exist.
pub(crate) async fn backup_stream(
    config: &Config,
    out: &mut (dyn AsyncWrite + Send + Unpin),
) -> Result<BackupEnd> {
    require_database(config)?;
    let store = open_read_only(config).await?;
    store.write_backup(out).await.map_err(|err| {
        tracing::error!(error = %err, "backup failed");
        anyhow!(STORE_FAILED)
    })
}

/// Write a backup into `output`, replacing it only when `force` is set. See [`save_file`].
pub(crate) async fn backup_file(config: &Config, output: &Path, force: bool) -> Result<BackupEnd> {
    save_file(output, force, |mut file| async move {
        let written = backup_stream(config, &mut file).await;
        (file, written)
    })
    .await
}

/// Read the backup in `file` into the database named in `config`. The database is migrated first,
/// as on startup, and must be empty and not in use by a running server.
pub(crate) async fn restore_file(config: &Config, file: &Path) -> Result<BackupEnd> {
    let store = connect_store(config).await?;
    if !store.claim_server().await? {
        bail!(IN_USE);
    }
    store.migrate().await?;
    let input = File::open(file)
        .await
        .with_context(|| format!("cannot open {}", file.display()))?;
    let mut reader = BufReader::new(input);
    read_stream(store.as_ref(), &mut reader).await
}

/// Fill the database from a backup stream. A refusal or a damaged stream is reported as a fixed
/// sentence, and the reason goes to the log.
async fn read_stream(
    store: &dyn MetadataStore,
    input: &mut (dyn AsyncBufRead + Send + Unpin),
) -> Result<BackupEnd> {
    store.read_backup(input).await.map_err(restore_error)
}

/// Turn a backup error into a message for the person who ran the command.
fn restore_error(err: BackupError) -> anyhow::Error {
    match err {
        BackupError::NotEmpty => anyhow!(NOT_EMPTY),
        BackupError::Malformed(_) | BackupError::Schema { .. } => anyhow!(err),
        BackupError::Store(_) | BackupError::Io(_) => {
            tracing::error!(error = %err, "restore failed");
            anyhow!(STORE_FAILED)
        }
    }
}

/// Refuse a backup of a SQLite file that does not exist. Opening it would create an empty file.
fn require_database(config: &Config) -> Result<()> {
    match &config.database {
        DatabaseConfig::Sqlite(path) if !path.exists() => {
            bail!("There is no database at {}.", path.display())
        }
        _ => Ok(()),
    }
}

/// Migrations that the database named in `config` has not applied, oldest first. Nothing is
/// changed, and a SQLite file that does not exist is not created.
pub(crate) async fn pending_migrations(config: &Config) -> Result<Vec<(i64, String)>> {
    let store = open_read_only(config).await?;
    Ok(store.pending_migrations().await?)
}

/// Open the database without migrating it. A SQLite file that does not exist is not created: the
/// answer then comes from an empty in-memory database, in which every migration is pending.
async fn open_read_only(config: &Config) -> Result<Arc<dyn MetadataStore>> {
    match &config.database {
        DatabaseConfig::Sqlite(path) if path.exists() => {
            Ok(Arc::new(SqliteStore::open(path).await?))
        }
        DatabaseConfig::Sqlite(_) => Ok(Arc::new(SqliteStore::open_memory().await?)),
        DatabaseConfig::Postgres(settings) => {
            let password = settings.load_password()?;
            Ok(Arc::new(
                PgStore::open(&settings.url, password.as_deref()).await?,
            ))
        }
    }
}

/// Lines printed by `migrate-db --check`: one per pending migration, or the up-to-date sentence.
pub(crate) fn pending_lines(pending: &[(i64, String)]) -> Vec<String> {
    if pending.is_empty() {
        return vec![UP_TO_DATE.to_owned()];
    }
    pending
        .iter()
        .map(|(version, name)| format!("Pending: {version:04} {name}"))
        .collect()
}

/// Lines printed after `migrate-db` applied the migrations.
pub(crate) fn applied_lines(pending: &[(i64, String)]) -> Vec<String> {
    if pending.is_empty() {
        return vec![UP_TO_DATE.to_owned()];
    }
    vec![format!("Applied {} migrations.", pending.len())]
}

/// Exit decision of `migrate-db --check`: pending migrations make the command fail.
pub(crate) fn check_verdict(pending: &[(i64, String)]) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    bail!(
        "{} migrations are pending. Run kipu migrate-db to apply them.",
        pending.len()
    )
}

/// Write a file that appears only when it is complete. `write` gets a new private file and gives
/// it back with the result. The data goes to a temporary file beside `path`, which is flushed,
/// synced and renamed over `path`. When the write fails, the temporary file is removed and `path`
/// is left as it was.
pub(crate) async fn save_file<F, Fut>(path: &Path, force: bool, write: F) -> Result<BackupEnd>
where
    F: FnOnce(File) -> Fut,
    Fut: Future<Output = (File, Result<BackupEnd>)>,
{
    if path.exists() && !force {
        bail!(
            "{} already exists. Pass --force to replace it.",
            path.display()
        );
    }
    let temp = temp_beside(path)?;
    let file = create_private(&temp)?;
    let (file, written) = write(file).await;
    let outcome = match written {
        Ok(end) => commit(file, &temp, path).await.map(|()| end),
        Err(err) => {
            drop(file);
            Err(err)
        }
    };
    if outcome.is_err() {
        // A leftover temporary file is harmless, so a failed removal is not reported.
        let _ = tokio::fs::remove_file(&temp).await;
    }
    outcome
}

/// The temporary name of a file that is about to be written beside `path`.
fn temp_beside(path: &Path) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} does not name a file", path.display()))?;
    let temp = format!(".{}.{}.partial", name.to_string_lossy(), std::process::id());
    Ok(path.with_file_name(temp))
}

/// Create the temporary file. It must not exist yet, and only its owner may read or write it.
fn create_private(temp: &Path) -> Result<File> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(BACKUP_MODE)
        .open(temp)
        .with_context(|| format!("cannot create {}", temp.display()))?;
    Ok(File::from_std(file))
}

/// Flush and sync the written file, rename it over `path`, then sync the folder that holds it.
async fn commit(mut file: File, temp: &Path, path: &Path) -> Result<()> {
    file.flush().await?;
    file.sync_all().await?;
    drop(file);
    tokio::fs::rename(temp, path)
        .await
        .with_context(|| format!("cannot write {}", path.display()))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent).await?.sync_all().await?;
    Ok(())
}
