// SPDX-License-Identifier: Apache-2.0
//! First-run setup: the one-time token file, the final setup step and the administrator bootstrap.
//!
//! The wizard and `kipu admin bootstrap` both end in [`complete_setup`], so every path creates
//! the administrator, stores the settings, writes the audit event and deletes the token the same
//! way.

use std::fmt;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use kipu_core::Visibility;
use kipu_meta::{Account, AuditEvent, MetaError, MetadataStore, NewAccount, SETUP_COMPLETE_KEY};
use serde_json::json;

use crate::config::Config;
use crate::csrf::random_token;
use crate::password::hash_password;
use crate::validate::{self, FieldError, OrgCreation};

/// Random bytes in the setup token; the file holds 64 hex characters.
const TOKEN_BYTES: usize = 32;
/// Directory under the data directory that holds secrets.
const SECRETS_DIR: &str = "secrets";
/// File name of the one-time token.
const TOKEN_FILE: &str = "initial-admin-token";
/// Mode of the secrets directory: owner only.
const DIR_MODE: u32 = 0o700;
/// Mode of the token file: owner read and write only.
const FILE_MODE: u32 = 0o600;
/// Audit action recorded when setup finishes.
pub const SETUP_COMPLETED_ACTION: &str = "setup.completed";

/// Path of the one-time token file under `data_dir`.
#[must_use]
pub fn token_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SECRETS_DIR).join(TOKEN_FILE)
}

/// The setup token, and whether this start wrote it or read it back from an earlier start.
#[derive(PartialEq, Eq)]
pub enum PreparedToken {
    /// Written during this start; it is shown once in the startup log.
    Created(String),
    /// Read back from the file an earlier start wrote.
    Existing(String),
}

impl PreparedToken {
    /// The token text.
    #[must_use]
    pub fn into_value(self) -> String {
        match self {
            Self::Created(value) | Self::Existing(value) => value,
        }
    }
}

impl fmt::Debug for PreparedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self {
            Self::Created(_) => "created",
            Self::Existing(_) => "existing",
        };
        f.debug_struct("PreparedToken")
            .field("state", &state)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Failures of the setup steps.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// Setup has already finished, so the operation is refused.
    #[error("setup is already complete")]
    AlreadyComplete,
    /// An input failed validation; the message names the field.
    #[error("invalid input: {0}")]
    Invalid(String),
    /// The password file could not be read.
    #[error("cannot read password file {}: {source}", path.display())]
    PasswordFile {
        /// File that was read.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: io::Error,
    },
    /// The token file or its directory could not be read or written.
    #[error("setup token file: {0}")]
    Io(#[from] io::Error),
    /// The metadata store failed, including a handle that is already taken.
    #[error("metadata store: {0}")]
    Meta(#[from] MetaError),
    /// Password hashing failed.
    #[error("password hashing failed: {0}")]
    Hash(#[from] argon2::password_hash::Error),
    /// A background task did not finish.
    #[error("background task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

/// Everything the wizard or the bootstrap collects, validated and ready to store.
pub struct SetupAnswers {
    /// Normalized administrator handle.
    pub handle: String,
    /// Administrator email.
    pub email: String,
    /// Plaintext password; hashed before it is stored and never kept.
    pub password: String,
    /// Public base URL stored as an instance setting.
    pub base_url: String,
    /// Whether anonymous browsing is allowed.
    pub anonymous_access: bool,
    /// Who may create organizations.
    pub org_creation: OrgCreation,
    /// Visibility of new repositories.
    pub default_visibility: Visibility,
    /// Where the answers came from, `wizard` or `bootstrap`, for the audit record.
    pub source: &'static str,
}

impl SetupAnswers {
    /// Answers for a bootstrap: every choice takes its documented default (see the operator guide).
    #[must_use]
    pub fn bootstrap(handle: String, password: String, base_url: String) -> Self {
        Self {
            email: format!("{handle}@localhost"),
            handle,
            password,
            base_url,
            anonymous_access: false,
            org_creation: OrgCreation::AdminsOnly,
            default_visibility: Visibility::Private,
            source: "bootstrap",
        }
    }
}

impl fmt::Debug for SetupAnswers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupAnswers")
            .field("handle", &self.handle)
            .field("base_url", &self.base_url)
            .field("anonymous_access", &self.anonymous_access)
            .field("source", &self.source)
            .field("password", &"<redacted>")
            .finish_non_exhaustive()
    }
}

/// Read the token file if it exists, otherwise create it with a fresh token.
pub fn prepare_token(data_dir: &Path) -> Result<PreparedToken, SetupError> {
    match fs::read_to_string(token_path(data_dir)) {
        Ok(text) => Ok(PreparedToken::Existing(text.trim().to_owned())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            create_token(data_dir).map(PreparedToken::Created)
        }
        Err(err) => Err(err.into()),
    }
}

/// Create the secrets directory (owner only) and the token file (owner read and write only).
fn create_token(data_dir: &Path) -> Result<String, SetupError> {
    fs::create_dir_all(data_dir)?;
    let dir = data_dir.join(SECRETS_DIR);
    if !dir.is_dir() {
        DirBuilder::new().mode(DIR_MODE).create(&dir)?;
    }
    let token = random_token(TOKEN_BYTES);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(token_path(data_dir))?;
    writeln!(file, "{token}")?;
    Ok(token)
}

/// Delete the token file. A file that is already gone is not an error.
pub fn remove_token(data_dir: &Path) -> io::Result<()> {
    match fs::remove_file(token_path(data_dir)) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// Create the first administrator from a password file, with the documented defaults.
///
/// Refused with [`SetupError::AlreadyComplete`] once setup has finished.
pub async fn bootstrap_admin(
    meta: &dyn MetadataStore,
    config: &Config,
    handle: &str,
    password_file: &Path,
) -> Result<(), SetupError> {
    if meta.is_setup_complete().await? {
        return Err(SetupError::AlreadyComplete);
    }
    let handle = validate::validate_handle(handle)?;
    let password = read_password_file(password_file)?;
    validate::validate_password_policy(&password)?;
    let answers = SetupAnswers::bootstrap(handle, password, config.server.base_url.clone());
    complete_setup(meta, &config.data_dir, answers).await
}

/// Read a password file, dropping the line ending that editors add.
fn read_password_file(path: &Path) -> Result<String, SetupError> {
    let text = fs::read_to_string(path).map_err(|source| SetupError::PasswordFile {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

impl From<FieldError> for SetupError {
    fn from(error: FieldError) -> Self {
        Self::Invalid(format!("{}: {}", error.field, error.message))
    }
}

/// Create the administrator, store the settings, write the audit event, mark setup complete and
/// delete the token file. Refused with [`SetupError::AlreadyComplete`] once setup has finished.
pub async fn complete_setup(
    meta: &dyn MetadataStore,
    data_dir: &Path,
    answers: SetupAnswers,
) -> Result<(), SetupError> {
    if meta.is_setup_complete().await? {
        return Err(SetupError::AlreadyComplete);
    }
    let password_hash = hash_password_blocking(answers.password.clone()).await?;
    let account = meta
        .create_account(NewAccount {
            handle: answers.handle.clone(),
            display_name: answers.handle.clone(),
            email: answers.email.clone(),
            password_hash,
            instance_admin: true,
        })
        .await?;
    store_settings(meta, &answers).await?;
    meta.append_audit(audit_event(&account, &answers)).await?;
    meta.set_setting(SETUP_COMPLETE_KEY, "true").await?;
    remove_token(data_dir)?;
    Ok(())
}

/// Hash on a blocking thread, because Argon2 is deliberately slow.
async fn hash_password_blocking(password: String) -> Result<String, SetupError> {
    Ok(tokio::task::spawn_blocking(move || hash_password(&password)).await??)
}

/// Store the four instance settings that the wizard collects.
async fn store_settings(meta: &dyn MetadataStore, answers: &SetupAnswers) -> Result<(), MetaError> {
    let anonymous = if answers.anonymous_access {
        "true"
    } else {
        "false"
    };
    let settings = [
        ("base_url", answers.base_url.as_str()),
        ("anonymous_access", anonymous),
        ("org_creation", answers.org_creation.as_str()),
        ("default_visibility", answers.default_visibility.as_str()),
    ];
    for (key, value) in settings {
        meta.set_setting(key, value).await?;
    }
    Ok(())
}

/// The audit record for a completed setup. The password is never part of it.
fn audit_event(account: &Account, answers: &SetupAnswers) -> AuditEvent {
    let detail = json!({
        "source": answers.source,
        "anonymous_access": answers.anonymous_access,
        "org_creation": answers.org_creation.as_str(),
        "default_visibility": answers.default_visibility.as_str(),
    });
    AuditEvent {
        at: kipu_core::timestamp::now_rfc3339(),
        actor: account.id.to_string(),
        action: SETUP_COMPLETED_ACTION.to_owned(),
        target: format!("account:{}", account.id),
        detail: detail.to_string(),
        ip: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use kipu_meta::SqliteStore;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    const PASSWORD: &str = "correct horse battery";

    async fn store() -> SqliteStore {
        let store = SqliteStore::open_memory().await.unwrap();
        store.migrate().await.unwrap();
        store
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn new_token_is_64_hex_characters_in_a_private_file() {
        let dir = TempDir::new().unwrap();
        let prepared = prepare_token(dir.path()).unwrap();
        assert!(matches!(prepared, PreparedToken::Created(_)));
        let token = prepared.into_value();
        assert_eq!(token.len(), 64);
        assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(mode(&token_path(dir.path())), 0o600);
        assert_eq!(mode(&dir.path().join(SECRETS_DIR)), 0o700);
    }

    #[test]
    fn existing_token_file_is_reused_not_replaced() {
        let dir = TempDir::new().unwrap();
        let first = prepare_token(dir.path()).unwrap().into_value();
        let second = prepare_token(dir.path()).unwrap();
        assert!(matches!(second, PreparedToken::Existing(_)));
        assert_eq!(second.into_value(), first);
    }

    #[test]
    fn prepared_token_debug_output_hides_the_value() {
        let shown = format!("{:?}", PreparedToken::Created("secret-value".to_owned()));
        assert!(!shown.contains("secret-value"));
        assert!(shown.contains("redacted"));
    }

    #[test]
    fn removing_the_token_twice_is_fine() {
        let dir = TempDir::new().unwrap();
        prepare_token(dir.path()).unwrap();
        remove_token(dir.path()).unwrap();
        assert!(!token_path(dir.path()).exists());
        remove_token(dir.path()).unwrap();
    }

    #[test]
    fn password_file_loses_only_its_line_ending() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("pw");
        fs::write(&path, "  spaced pass  \r\n").unwrap();
        assert_eq!(read_password_file(&path).unwrap(), "  spaced pass  ");
    }

    #[tokio::test]
    async fn complete_setup_stores_everything_and_removes_the_token() {
        let dir = TempDir::new().unwrap();
        prepare_token(dir.path()).unwrap();
        let meta = store().await;
        let answers =
            SetupAnswers::bootstrap("ada".to_owned(), PASSWORD.to_owned(), "http://x".to_owned());
        complete_setup(&meta, dir.path(), answers).await.unwrap();
        assert!(meta.is_setup_complete().await.unwrap());
        assert!(!token_path(dir.path()).exists());
        assert_eq!(
            meta.get_setting("anonymous_access")
                .await
                .unwrap()
                .as_deref(),
            Some("false")
        );
        assert_eq!(
            meta.get_setting("default_visibility")
                .await
                .unwrap()
                .as_deref(),
            Some("private")
        );
        assert_eq!(
            meta.get_setting("base_url").await.unwrap().as_deref(),
            Some("http://x")
        );
    }

    #[tokio::test]
    async fn complete_setup_writes_one_audit_event_without_the_password() {
        let dir = TempDir::new().unwrap();
        let meta = store().await;
        let answers =
            SetupAnswers::bootstrap("ada".to_owned(), PASSWORD.to_owned(), "http://x".to_owned());
        complete_setup(&meta, dir.path(), answers).await.unwrap();
        let events = meta.list_audit(10).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].action, SETUP_COMPLETED_ACTION);
        assert!(!events[0].detail.contains(PASSWORD));
    }

    #[tokio::test]
    async fn complete_setup_is_refused_once_setup_is_complete() {
        let dir = TempDir::new().unwrap();
        let meta = store().await;
        let first =
            SetupAnswers::bootstrap("ada".to_owned(), PASSWORD.to_owned(), "http://x".to_owned());
        complete_setup(&meta, dir.path(), first).await.unwrap();
        let again = SetupAnswers::bootstrap(
            "grace".to_owned(),
            PASSWORD.to_owned(),
            "http://x".to_owned(),
        );
        let err = complete_setup(&meta, dir.path(), again).await.unwrap_err();
        assert!(matches!(err, SetupError::AlreadyComplete));
        assert!(meta.get_account_by_handle("grace").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn bootstrap_rejects_a_short_password_and_a_reserved_handle() {
        let dir = TempDir::new().unwrap();
        let meta = store().await;
        let config = Config::defaults(dir.path().to_path_buf());
        let pw = dir.path().join("pw");
        fs::write(&pw, "short\n").unwrap();
        let short = bootstrap_admin(&meta, &config, "ada", &pw)
            .await
            .unwrap_err();
        assert!(matches!(short, SetupError::Invalid(ref m) if m.starts_with("password")));
        fs::write(&pw, PASSWORD).unwrap();
        let reserved = bootstrap_admin(&meta, &config, "admin", &pw)
            .await
            .unwrap_err();
        assert!(matches!(reserved, SetupError::Invalid(ref m) if m.starts_with("handle")));
        assert!(!meta.is_setup_complete().await.unwrap());
    }

    #[tokio::test]
    async fn bootstrap_reports_a_missing_password_file() {
        let dir = TempDir::new().unwrap();
        let meta = store().await;
        let config = Config::defaults(dir.path().to_path_buf());
        let err = bootstrap_admin(&meta, &config, "ada", &dir.path().join("nope"))
            .await
            .unwrap_err();
        assert!(matches!(err, SetupError::PasswordFile { .. }));
    }
}
