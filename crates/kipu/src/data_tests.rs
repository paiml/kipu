// SPDX-License-Identifier: Apache-2.0
//! Tests for `kipu backup`, `kipu restore` and `kipu migrate-db`. Each test works in its own
//! temporary directory and runs the command bodies against a configuration that points there.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use clap::Parser;
use kipu_api::config::Config;
use kipu_api::state::open_store;
use kipu_core::Visibility;
use kipu_meta::{NewAccount, NewRepo};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;

use crate::cli::{Cli, Command, ModelCommand, RemoteCommand};
use crate::cli_data::{BackupArgs, MigrateDbArgs, RestoreArgs};
use crate::commands_data::{
    backup_file, backup_stream, check_verdict, pending_lines, pending_migrations, restore_file,
    save_file,
};

/// Sentence that a restore into a database with data must print.
const NOT_EMPTY: &str = "The database already holds data, so nothing was restored.";
/// Name of the backend that a fixture repository is stored on.
const STORAGE: &str = "default";

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
}

/// A configuration whose SQLite database sits in `dir`, migrated and holding one administrator
/// and one model.
async fn filled(dir: &Path) -> Result<Config> {
    let config = Config::defaults(dir.to_path_buf());
    let store = open_store(&config).await?;
    store
        .create_account(NewAccount {
            handle: "ada".to_owned(),
            display_name: "Ada".to_owned(),
            email: "ada@example.invalid".to_owned(),
            password_hash: "not-a-real-hash".to_owned(),
            instance_admin: true,
        })
        .await?;
    store
        .create_repo(NewRepo {
            namespace: "ada".to_owned(),
            name: "bert".to_owned(),
            visibility: Visibility::Public,
            storage_backend: STORAGE.to_owned(),
        })
        .await?;
    Ok(config)
}

/// The whole backup of the database named in `config`, as bytes.
async fn backup_bytes(config: &Config) -> Result<Vec<u8>> {
    let mut out = Vec::<u8>::new();
    backup_stream(config, &mut out).await?;
    Ok(out)
}

/// The lines of a backup after its first line, which holds the time the backup began.
fn lines_after_header(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect()
}

/// Write `bytes` to `dir/name` and return the path.
fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    let path = dir.join(name);
    std::fs::write(&path, bytes)?;
    Ok(path)
}

#[tokio::test]
async fn a_backup_restores_into_a_new_database_with_the_same_rows() -> Result<()> {
    let source_dir = TempDir::new()?;
    let source = filled(source_dir.path()).await?;
    let file = source_dir.path().join("backup.kipu");
    let written = backup_file(&source, &file, false).await?;
    assert!(written.rows >= 2, "the fixture has rows");

    let target_dir = TempDir::new()?;
    let target = Config::defaults(target_dir.path().to_path_buf());
    let restored = restore_file(&target, &file).await?;

    assert_eq!(restored, written);
    assert_eq!(
        lines_after_header(&backup_bytes(&target).await?),
        lines_after_header(&backup_bytes(&source).await?),
    );
    Ok(())
}

#[tokio::test]
async fn a_backup_file_is_readable_by_its_owner_only() -> Result<()> {
    let dir = TempDir::new()?;
    let config = filled(dir.path()).await?;
    let file = dir.path().join("backup.kipu");
    backup_file(&config, &file, false).await?;
    let mode = std::fs::metadata(&file)?.permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    Ok(())
}

#[tokio::test]
async fn an_existing_backup_file_is_kept_unless_forced() -> Result<()> {
    let dir = TempDir::new()?;
    let config = filled(dir.path()).await?;
    let file = write_file(dir.path(), "backup.kipu", b"keep me")?;

    assert!(backup_file(&config, &file, false).await.is_err());
    assert_eq!(std::fs::read(&file)?, b"keep me");

    backup_file(&config, &file, true).await?;
    assert_ne!(std::fs::read(&file)?, b"keep me");
    Ok(())
}

#[tokio::test]
async fn a_failed_backup_leaves_no_file_behind() -> Result<()> {
    let dir = TempDir::new()?;
    let file = dir.path().join("backup.kipu");
    let outcome = save_file(&file, false, |mut partial| async move {
        let _ = partial.write_all(b"half of the lines").await;
        (partial, Err(anyhow!("the stream stopped")))
    })
    .await;

    assert!(outcome.is_err());
    assert!(!file.exists());
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
    Ok(())
}

#[tokio::test]
async fn a_restore_into_a_used_database_changes_nothing() -> Result<()> {
    let source_dir = TempDir::new()?;
    let source = filled(source_dir.path()).await?;
    let file = source_dir.path().join("backup.kipu");
    backup_file(&source, &file, false).await?;

    let target_dir = TempDir::new()?;
    let target = filled(target_dir.path()).await?;
    let before = lines_after_header(&backup_bytes(&target).await?);

    let refused = restore_file(&target, &file).await;
    let message = refused.err().map(|err| err.to_string());
    assert_eq!(message.as_deref(), Some(NOT_EMPTY));
    assert_eq!(lines_after_header(&backup_bytes(&target).await?), before);
    Ok(())
}

#[tokio::test]
async fn a_truncated_backup_is_refused_and_leaves_the_database_empty() -> Result<()> {
    let source_dir = TempDir::new()?;
    let source = filled(source_dir.path()).await?;
    let bytes = backup_bytes(&source).await?;
    let text = String::from_utf8(bytes)?;
    let (head, _) = text
        .trim_end()
        .rsplit_once('\n')
        .ok_or_else(|| anyhow!("the backup has one line"))?;
    let file = write_file(
        source_dir.path(),
        "cut.kipu",
        format!("{head}\n").as_bytes(),
    )?;

    let target_dir = TempDir::new()?;
    let target = Config::defaults(target_dir.path().to_path_buf());
    assert!(restore_file(&target, &file).await.is_err());
    assert!(!String::from_utf8(backup_bytes(&target).await?)?.contains("\"row\":"));
    Ok(())
}

#[tokio::test]
async fn a_backup_holds_one_header_one_line_per_row_and_one_end_line() -> Result<()> {
    let dir = TempDir::new()?;
    let config = filled(dir.path()).await?;
    let mut out = Vec::<u8>::new();
    let end = backup_stream(&config, &mut out).await?;
    let text = String::from_utf8(out)?;

    assert!(text.ends_with('\n'));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(u64::try_from(lines.len()).ok(), Some(end.rows + 2));
    assert!(lines.iter().all(|line| line.starts_with('{')));
    assert!(lines[0].contains("\"kipu-backup\""));
    assert!(lines[1..lines.len() - 1]
        .iter()
        .all(|line| line.starts_with("{\"row\":")));
    assert!(lines[lines.len() - 1].starts_with("{\"rows\":"));
    Ok(())
}

#[tokio::test]
async fn a_backup_of_a_missing_database_is_refused_and_creates_nothing() -> Result<()> {
    let dir = TempDir::new()?;
    let config = Config::defaults(dir.path().join("absent"));
    assert!(backup_stream(&config, &mut Vec::<u8>::new()).await.is_err());
    assert!(!dir.path().join("absent").join("kipu.db").exists());
    Ok(())
}

#[tokio::test]
async fn migrate_check_on_a_missing_database_lists_everything_and_creates_nothing() -> Result<()> {
    let dir = TempDir::new()?;
    let config = Config::defaults(dir.path().to_path_buf());
    let pending = pending_migrations(&config).await?;

    assert_ne!(pending.len(), 0);
    assert!(check_verdict(&pending).is_err());
    assert!(!dir.path().join("kipu.db").exists());
    Ok(())
}

#[tokio::test]
async fn migrate_check_on_a_current_database_passes() -> Result<()> {
    let dir = TempDir::new()?;
    let config = filled(dir.path()).await?;
    let pending = pending_migrations(&config).await?;

    assert_eq!(pending.len(), 0);
    assert!(check_verdict(&pending).is_ok());
    assert_eq!(pending_lines(&pending), ["The database is up to date."]);
    Ok(())
}

#[test]
fn migrate_check_names_each_pending_migration_and_fails_on_any() {
    let older = [(8, "move_jobs".to_owned())];
    assert_eq!(pending_lines(&older), ["Pending: 0008 move_jobs"]);
    assert!(check_verdict(&older).is_err());
    assert!(check_verdict(&[]).is_ok());
}

#[test]
fn the_data_commands_parse_their_arguments() {
    let Command::Backup(BackupArgs {
        output,
        force,
        config,
    }) = parse(&["backup", "--output", "-", "--force"])
        .expect("parse backup")
        .command
    else {
        panic!("expected backup");
    };
    assert_eq!((output, force, config), (PathBuf::from("-"), true, None));
    assert!(parse(&["backup"]).is_err());

    let Command::Restore(RestoreArgs { file, .. }) = parse(&["restore", "kipu.backup"])
        .expect("parse restore")
        .command
    else {
        panic!("expected restore");
    };
    assert_eq!(file, PathBuf::from("kipu.backup"));
    assert!(parse(&["restore"]).is_err());

    let Command::MigrateDb(MigrateDbArgs { check, .. }) = parse(&["migrate-db", "--check"])
        .expect("parse migrate-db")
        .command
    else {
        panic!("expected migrate-db");
    };
    assert!(check);
}

#[test]
fn model_move_takes_a_model_and_a_target_backend() {
    let Command::Remote(RemoteCommand::Model(ModelCommand::Move(args))) =
        parse(&["model", "move", "ada/bert", "--to", "archive"])
            .expect("parse model move")
            .command
    else {
        panic!("expected model move");
    };
    assert_eq!(args.repo.to_string(), "ada/bert");
    assert_eq!(args.to, "archive");
    assert!(parse(&["model", "move", "ada/bert"]).is_err());
}
