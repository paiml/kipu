// SPDX-License-Identifier: Apache-2.0
//! The `[database]` table: a SQLite file or a PostgreSQL server, and where the PostgreSQL
//! password comes from.
//!
//! An address never holds a password. The password is a reference, `env:NAME` or
//! `file:/absolute/path`, in the same syntax as S3 credentials, and it is read at startup.
//! Nothing in this module echoes an address or a password in an error.

use std::path::{Path, PathBuf};

use crate::config::ConfigError;
use crate::s3_settings::{parse_ref, CredentialError, CredentialRef};

const SQLITE_PREFIX: &str = "sqlite://";
const POSTGRES_PREFIXES: [&str; 2] = ["postgres://", "postgresql://"];
/// File name of the SQLite database under the data directory, used when none is named.
pub const DATABASE_FILE: &str = "kipu.db";

/// Where the metadata database lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatabaseConfig {
    /// A SQLite file.
    Sqlite(PathBuf),
    /// A PostgreSQL server.
    Postgres(PostgresSettings),
}

/// Settings of a PostgreSQL database. The address holds no password; the configuration keeps
/// only a reference to one, so no secret is ever stored in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresSettings {
    /// The address as written, for example `postgres://kipu@db.example.internal:5432/kipu`.
    pub url: String,
    /// Where the password is read from, or `None` when the server needs none.
    pub password: Option<CredentialRef>,
}

impl PostgresSettings {
    /// Read the password that the configuration names. `Ok(None)` when it names none. Called at
    /// startup; a trailing line break from a file is not part of the password.
    pub fn load_password(&self) -> Result<Option<String>, CredentialError> {
        self.password
            .as_ref()
            .map(|reference| {
                reference
                    .read_raw()
                    .map(|text| text.trim_end_matches(['\r', '\n']).to_owned())
            })
            .transpose()
    }
}

/// Validate the `[database]` table from its `url` and `password` keys. Without a URL the
/// SQLite file sits under `data_dir`.
pub fn resolve_database(
    url: Option<&str>,
    password: Option<&str>,
    data_dir: &Path,
) -> Result<DatabaseConfig, ConfigError> {
    let Some(url) = url else {
        return sqlite(data_dir.join(DATABASE_FILE), password);
    };
    if let Some(path) = url.strip_prefix(SQLITE_PREFIX).filter(|p| !p.is_empty()) {
        return sqlite(PathBuf::from(path), password);
    }
    if POSTGRES_PREFIXES
        .iter()
        .any(|prefix| url.starts_with(prefix))
    {
        return postgres(url, password).map(DatabaseConfig::Postgres);
    }
    Err(ConfigError::UnsupportedDatabase)
}

/// A SQLite database, which takes no password.
fn sqlite(path: PathBuf, password: Option<&str>) -> Result<DatabaseConfig, ConfigError> {
    if password.is_some() {
        return Err(ConfigError::PasswordWithSqlite);
    }
    Ok(DatabaseConfig::Sqlite(path))
}

/// A PostgreSQL database: the address must hold no password, and the password reference must parse.
fn postgres(url: &str, password: Option<&str>) -> Result<PostgresSettings, ConfigError> {
    if address_holds_password(url) {
        return Err(ConfigError::PasswordInAddress);
    }
    let password = password
        .map(parse_ref)
        .transpose()
        .map_err(|_| ConfigError::InvalidPassword)?;
    Ok(PostgresSettings {
        url: url.to_owned(),
        password,
    })
}

/// Whether a PostgreSQL address carries a password: a colon in its user information, or a
/// `password` key in its query. Percent-encoded forms count as well. The user information is
/// everything before the last `@`, so a password with an unencoded slash is caught too.
fn address_holds_password(url: &str) -> bool {
    let rest = POSTGRES_PREFIXES
        .iter()
        .find_map(|prefix| url.strip_prefix(prefix))
        .unwrap_or(url);
    let userinfo = rest.rsplit_once('@').map_or("", |(info, _)| info);
    if percent_decode(userinfo).contains(':') {
        return true;
    }
    let query = rest.split_once('?').map_or("", |(_, query)| query);
    query.split(['&', ';']).any(|pair| {
        let key = pair.split('=').next().unwrap_or_default();
        percent_decode(key).eq_ignore_ascii_case("password")
    })
}

/// Decode `%XX` escapes. The result is only compared, never shown.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if let Some(byte) = escape_at(bytes, at) {
            out.push(byte);
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The byte of the `%XX` escape that starts at `at`, when there is one.
fn escape_at(bytes: &[u8], at: usize) -> Option<u8> {
    let digits = bytes.get(at + 1..at + 3)?;
    if bytes[at] != b'%' || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let text = std::str::from_utf8(digits).ok()?;
    u8::from_str_radix(text, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    const DATA: &str = "/var/lib/kipu";
    const MISSING_VAR: &str = "KIPU_DB_PASSWORD_NOT_SET_IN_TESTS";

    fn resolve(url: Option<&str>, password: Option<&str>) -> Result<DatabaseConfig, ConfigError> {
        resolve_database(url, password, Path::new(DATA))
    }

    fn postgres(url: &str, password: Option<&str>) -> PostgresSettings {
        match resolve(Some(url), password) {
            Ok(DatabaseConfig::Postgres(settings)) => settings,
            other => panic!("expected PostgreSQL settings, got {other:?}"),
        }
    }

    #[test]
    fn absent_url_gives_the_sqlite_file_under_the_data_directory() {
        assert_eq!(
            resolve(None, None).unwrap(),
            DatabaseConfig::Sqlite(PathBuf::from("/var/lib/kipu/kipu.db"))
        );
    }

    #[test]
    fn sqlite_urls_work_as_before() {
        assert_eq!(
            resolve(Some("sqlite:///var/lib/kipu/kipu.db"), None).unwrap(),
            DatabaseConfig::Sqlite(PathBuf::from("/var/lib/kipu/kipu.db"))
        );
    }

    #[test]
    fn password_with_sqlite_is_refused_in_both_forms() {
        assert!(matches!(
            resolve(None, Some("env:KIPU_DB")),
            Err(ConfigError::PasswordWithSqlite)
        ));
        assert!(matches!(
            resolve(Some("sqlite:///var/lib/kipu/kipu.db"), Some("env:KIPU_DB")),
            Err(ConfigError::PasswordWithSqlite)
        ));
    }

    #[test]
    fn empty_or_other_urls_are_refused_without_echo() {
        assert!(matches!(
            resolve(Some("sqlite://"), None),
            Err(ConfigError::UnsupportedDatabase)
        ));
        let err = resolve(Some("mysql://kipu:s3cret-value-x@db/kipu"), None).unwrap_err();
        assert!(matches!(err, ConfigError::UnsupportedDatabase));
        assert!(!err.to_string().contains("s3cret-value-x"));
    }

    #[test]
    fn every_postgres_address_form_is_accepted() {
        let forms = [
            "postgres://kipu@db.example.internal:5432/kipu?sslmode=verify-full",
            "postgresql://kipu@db/kipu",
            "postgres://kipu@[::1]:5432/kipu",
            "postgres://db:5433/kipu?application_name=kipu&sslmode=require",
            "postgres://kipu@db/kipu?host=/var/run/postgresql",
        ];
        for form in forms {
            let settings = postgres(form, None);
            assert_eq!(settings.url, form);
            assert_eq!(settings.password, None);
        }
    }

    #[test]
    fn a_password_reference_is_kept_without_reading_it() {
        let settings = postgres(
            "postgres://kipu@db/kipu",
            Some(&format!("env:{MISSING_VAR}")),
        );
        assert_eq!(
            settings.password,
            Some(CredentialRef::Env(MISSING_VAR.to_owned()))
        );
        let file = postgres("postgres://kipu@db/kipu", Some("file:/run/secrets/db"));
        assert_eq!(
            file.password,
            Some(CredentialRef::File(PathBuf::from("/run/secrets/db")))
        );
    }

    #[test]
    fn inline_password_is_refused_without_echo() {
        let err = resolve(Some("postgres://kipu@db/kipu"), Some("hunter2")).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidPassword));
        assert!(!err.to_string().contains("hunter2"));
    }

    /// Addresses that carry a password, in plain and encoded forms. None of them may be accepted,
    /// and the refusal must not show the password.
    const ADDRESSES_WITH_PASSWORD: [&str; 8] = [
        "postgres://kipu:hunter2@db/kipu",
        "postgres://kipu:%68unter2@db/kipu",
        "postgres://kipu%3Ahunter2@db/kipu",
        "postgres://kipu:hun/ter2@db/kipu",
        "postgres://db/kipu?password=hunter2",
        "postgresql://db/kipu?Password=hunter2",
        "postgres://db/kipu?pass%77ord=hunter2",
        "postgresql://db/kipu?sslmode=require&password=hunter2",
    ];

    #[test]
    fn a_password_inside_the_address_is_refused_without_showing_it() {
        for url in ADDRESSES_WITH_PASSWORD {
            let err = resolve(Some(url), None).unwrap_err();
            assert!(matches!(err, ConfigError::PasswordInAddress), "{url}");
            let shown = err.to_string();
            assert!(!shown.contains("hunter"), "{url}: {shown}");
            assert!(!shown.contains("%68"), "{url}: {shown}");
        }
    }

    #[test]
    fn a_password_inside_the_address_is_refused_even_with_a_reference() {
        let err = resolve(
            Some("postgres://kipu:hunter2@db/kipu"),
            Some("env:KIPU_DB_PASSWORD"),
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::PasswordInAddress));
        assert!(!err.to_string().contains("hunter2"));
    }

    #[test]
    fn a_missing_password_variable_is_named_when_the_password_is_read() {
        let settings = postgres(
            "postgres://kipu@db/kipu",
            Some(&format!("env:{MISSING_VAR}")),
        );
        assert!(matches!(
            settings.load_password(),
            Err(CredentialError::Missing(name)) if name == MISSING_VAR
        ));
    }

    #[test]
    fn a_password_file_is_read_without_its_line_break() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("db-password");
        fs::write(&path, "correct horse\n").unwrap();
        let settings = postgres(
            "postgres://kipu@db/kipu",
            Some(&format!("file:{}", path.display())),
        );
        assert_eq!(
            settings.load_password().unwrap().as_deref(),
            Some("correct horse")
        );
    }

    #[test]
    fn no_password_reference_reads_no_password() {
        let settings = postgres("postgres://kipu@db/kipu", None);
        assert_eq!(settings.load_password().unwrap(), None);
    }

    #[test]
    fn debug_output_of_the_database_never_holds_the_password() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("db-password");
        fs::write(&path, "hunter2-secret\n").unwrap();
        let config = resolve(
            Some("postgres://kipu@db/kipu"),
            Some(&format!("file:{}", path.display())),
        )
        .unwrap();
        let loaded = match &config {
            DatabaseConfig::Postgres(settings) => settings.load_password().unwrap(),
            DatabaseConfig::Sqlite(_) => None,
        };
        assert_eq!(loaded.as_deref(), Some("hunter2-secret"));
        let shown = format!("{config:?}");
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[test]
    fn percent_decoding_turns_escapes_into_bytes_and_keeps_bad_ones() {
        assert_eq!(percent_decode("a%3Ab"), "a:b");
        assert_eq!(percent_decode("a%3ab"), "a:b");
        assert_eq!(percent_decode("a%zzb%3"), "a%zzb%3");
        assert_eq!(percent_decode("a%+3b"), "a%+3b");
    }
}
