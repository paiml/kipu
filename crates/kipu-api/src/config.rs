// SPDX-License-Identifier: Apache-2.0
//! Server configuration, read from the TOML file described in the operator guide.
//!
//! Parsing and validation are separate small steps so each rule can be tested on its own.
//! Credentials of `s3` storage and the PostgreSQL password are referenced here and read at startup.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use kipu_web::notices::SiteNotices;
use serde::Deserialize;

use crate::database_settings::{resolve_database, DatabaseConfig, DATABASE_FILE};
use crate::oidc_settings::{resolve_oidc, OidcConfig, RawOidc};
use crate::policy_settings::{resolve_notices, resolve_retention, RawNotices, RetentionConfig};
use crate::s3_settings::{S3Settings, SettingsError};

/// Files searched, in order, when no `--config` path is given.
pub const DEFAULT_CONFIG_PATHS: [&str; 2] = ["/etc/kipu/kipu.toml", "./kipu.toml"];
/// Data directory used when the configuration does not name one.
pub const DEFAULT_DATA_DIR: &str = "./data";
/// Name of the blob backend used when a repository does not name one.
pub const DEFAULT_STORAGE: &str = "default";
/// Listen address used when the configuration does not name one: loopback only.
pub const DEFAULT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
/// Address of the metrics listener when `[metrics]` gives none: loopback only.
pub const DEFAULT_METRICS_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);

/// Validated server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Runtime state directory: holds the setup token and, by default, the database and blobs.
    pub data_dir: PathBuf,
    /// Listener and public address.
    pub server: ServerConfig,
    /// The metadata database: a SQLite file or a PostgreSQL server.
    pub database: DatabaseConfig,
    /// Blob backends by name.
    pub storage: BTreeMap<String, StorageKind>,
    /// Administrator to create at startup, when configured.
    pub bootstrap: Option<BootstrapConfig>,
    /// Size and retention limits.
    pub limits: Limits,
    /// Garbage collection.
    pub gc: GcConfig,
    /// How long sessions and audit events are kept.
    pub retention: RetentionConfig,
    /// Links and contacts shown in the page footers.
    pub notices: SiteNotices,
    /// Sign-in through an external service, when configured.
    pub oidc: Option<OidcConfig>,
    /// Address of the Prometheus listener, when `[metrics]` is present. It is off by default.
    pub metrics: Option<SocketAddr>,
}

/// The `[gc]` table: when garbage collection may remove what is unused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GcConfig {
    /// Days something must have been unused before it is removed.
    pub grace_days: i64,
    /// Whether the daily run removes what is due. Otherwise it only looks, and an administrator
    /// starts the runs that remove.
    pub automatic: bool,
}

impl Default for GcConfig {
    fn default() -> Self {
        Self {
            grace_days: 7,
            automatic: false,
        }
    }
}

/// The `[limits]` table: View-only text size, soft-delete retention and purge behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Largest text file, in bytes, that a View-only repository still serves to readers.
    pub view_only_text_bytes: u64,
    /// Days a soft-deleted repository can be restored.
    pub soft_delete_days: i64,
    /// Whether bytes that were purged are refused when uploaded again.
    pub refuse_purged_reupload: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            view_only_text_bytes: 262_144,
            soft_delete_days: 30,
            refuse_purged_reupload: true,
        }
    }
}

/// Listener settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Address the HTTP listener binds.
    pub listen: SocketAddr,
    /// Public address clients use; it appears in problem type URLs.
    pub base_url: String,
}

/// Blob backend kinds this build supports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageKind {
    /// Blobs under a local directory.
    Local {
        /// Directory that holds `blobs/` and `tmp/`.
        root: PathBuf,
    },
    /// Blobs in an S3-compatible bucket.
    S3(S3Settings),
}

/// Administrator created from the configuration at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapConfig {
    /// Handle of the administrator account.
    pub handle: String,
    /// File holding the password; the password itself never appears in the configuration.
    pub password_file: PathBuf,
}

/// Failures while reading or validating the configuration.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read configuration {}: {source}", path.display())]
    Read {
        /// File that was read.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: io::Error,
    },
    /// The file is not valid TOML or has an unknown key.
    #[error("configuration is not valid: {0}")]
    Parse(#[from] toml::de::Error),
    /// `server.listen` is not a socket address.
    #[error("server.listen {0:?} is not a socket address such as 127.0.0.1:8080")]
    InvalidListen(String),
    /// `server.base_url` is not an http or https URL.
    #[error("server.base_url {0:?} must be an http:// or https:// address with a host")]
    InvalidBaseUrl(String),
    /// `database.url` is neither a SQLite nor a PostgreSQL address. The address is not shown,
    /// because it may hold a password.
    #[error("database.url must be sqlite:///path/to/file.db or postgres://user@host:5432/name")]
    UnsupportedDatabase,
    /// `database.url` holds a password. The address must not, so the error never shows it.
    #[error("database.url must not hold a password; write it in database.password = \"env:NAME\" or \"file:/path\" instead")]
    PasswordInAddress,
    /// `database.password` is not an `env:NAME` or `file:/absolute/path` reference.
    #[error("database.password must be env:NAME or file:/absolute/path; a password is not accepted inline")]
    InvalidPassword,
    /// `database.password` is set for SQLite, which has no password.
    #[error("database.password applies to PostgreSQL only; remove it for SQLite")]
    PasswordWithSqlite,
    /// A storage section names a kind that does not exist.
    #[error("storage.{name}: unknown kind {kind:?}")]
    UnknownStorageKind {
        /// Section name under `[storage]`.
        name: String,
        /// Kind as written.
        kind: String,
    },
    /// A local storage section has no `root`.
    #[error("storage.{0}: a local backend needs root = \"/path\"")]
    MissingRoot(String),
    /// A storage section has a key its kind does not use, or a value it cannot accept.
    #[error("storage.{name}: {source}")]
    Storage {
        /// Section name under `[storage]`.
        name: String,
        /// What is wrong with the section.
        #[source]
        source: SettingsError,
    },
    /// `[storage]` names backends but none is called `default`.
    #[error("[storage] has no default backend: add [storage.default], because new models use it unless told otherwise")]
    MissingDefaultStorage,
    /// `metrics.listen` is not a socket address.
    #[error("metrics.listen {0:?} is not a socket address such as 127.0.0.1:9090")]
    InvalidMetricsListen(String),
    /// `[bootstrap]` has an empty handle.
    #[error("bootstrap.handle must not be empty")]
    EmptyBootstrapHandle,
    /// `limits.soft_delete_days` is negative.
    #[error("limits.soft_delete_days must not be negative")]
    NegativeRetention,
    /// Two storage sections keep their files in the same place.
    #[error("storage.{first} and storage.{second} use the same location; give each its own")]
    SharedStorage {
        /// The section that comes first by name.
        first: String,
        /// The other one.
        second: String,
    },
    /// `gc.grace_days` is below zero.
    #[error("gc.grace_days must be 0 or more")]
    NegativeGrace,
    /// A `[retention]` value is outside the range it may take.
    #[error("retention.{key} must be {rule}")]
    Retention {
        /// Key within `[retention]`.
        key: &'static str,
        /// The values that are accepted.
        rule: &'static str,
    },
    /// A `[notices]` value is not an address the footer can link to.
    #[error("notices.{key} must be {rule}")]
    Notice {
        /// Key within `[notices]`.
        key: &'static str,
        /// The addresses that are accepted.
        rule: &'static str,
    },
    /// An `[oidc]` value cannot be used. The value is not shown, because it may be a secret.
    #[error("oidc.{key} must be {rule}")]
    Oidc {
        /// Key within `[oidc]`.
        key: &'static str,
        /// The values that are accepted.
        rule: &'static str,
    },
}

impl Config {
    /// Single-node defaults, with blobs and the database under `data_dir`.
    #[must_use]
    pub fn defaults(data_dir: PathBuf) -> Self {
        Self {
            server: ServerConfig {
                listen: DEFAULT_ADDR,
                base_url: format!("http://{DEFAULT_ADDR}"),
            },
            database: DatabaseConfig::Sqlite(data_dir.join(DATABASE_FILE)),
            storage: default_storage(&data_dir),
            bootstrap: None,
            limits: Limits::default(),
            gc: GcConfig::default(),
            retention: RetentionConfig::default(),
            notices: SiteNotices::default(),
            oidc: None,
            metrics: None,
            data_dir,
        }
    }

    /// Load the configuration from `explicit`, else from the first default path that exists,
    /// else use the single-node defaults. An explicit path that is missing is an error.
    pub fn load(explicit: Option<&Path>) -> Result<Self, ConfigError> {
        match explicit.map(Path::to_path_buf).or_else(find_default_file) {
            Some(path) => Self::from_file(&path),
            None => Ok(Self::defaults(PathBuf::from(DEFAULT_DATA_DIR))),
        }
    }

    /// Read and validate the configuration file at `path`.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml_str(&text)
    }

    /// Parse and validate configuration text. Empty text gives the defaults.
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(text)?;
        raw.resolve()
    }
}

/// First default configuration file that exists.
fn find_default_file() -> Option<PathBuf> {
    DEFAULT_CONFIG_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

/// The single local backend that a configuration without `[storage]` gets.
fn default_storage(data_dir: &Path) -> BTreeMap<String, StorageKind> {
    BTreeMap::from([(
        DEFAULT_STORAGE.to_owned(),
        StorageKind::Local {
            root: data_dir.to_path_buf(),
        },
    )])
}

/// Normalize a public base URL: trim whitespace and trailing slashes, and require an http or
/// https scheme with a host. Returns `None` when the URL is not acceptable.
#[must_use]
pub fn normalize_base_url(text: &str) -> Option<String> {
    let trimmed = text.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    (!rest.is_empty() && !trimmed.contains(char::is_whitespace)).then(|| trimmed.to_owned())
}

/// Raw `kipu.toml`, exactly as written. Validation happens in [`RawConfig::resolve`].
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawConfig {
    data_dir: Option<PathBuf>,
    server: RawServer,
    database: RawDatabase,
    storage: BTreeMap<String, RawStorage>,
    bootstrap: Option<RawBootstrap>,
    limits: Limits,
    gc: GcConfig,
    retention: RetentionConfig,
    notices: RawNotices,
    oidc: Option<RawOidc>,
    metrics: Option<RawMetrics>,
}

/// Raw `[metrics]` table. Its presence turns the metrics listener on.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawMetrics {
    listen: Option<String>,
}

/// Raw `[server]` table.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawServer {
    listen: Option<String>,
    base_url: Option<String>,
}

/// Raw `[database]` table.
#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
struct RawDatabase {
    url: Option<String>,
    password: Option<String>,
}

/// Raw `[storage.<name>]` table. Keys other than `kind` and `root` are kept in `rest` and
/// checked by the kind that reads them.
#[derive(Debug, Deserialize)]
struct RawStorage {
    kind: String,
    root: Option<PathBuf>,
    #[serde(flatten)]
    rest: BTreeMap<String, toml::Value>,
}

/// Raw `[bootstrap]` table.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBootstrap {
    handle: String,
    password_file: PathBuf,
}

impl RawConfig {
    /// Apply defaults and validate every section.
    fn resolve(self) -> Result<Config, ConfigError> {
        let data_dir = self
            .data_dir
            .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR));
        let listen = resolve_listen(self.server.listen.as_deref())?;
        let base_url = resolve_base_url(self.server.base_url.as_deref(), listen)?;
        let database = resolve_database(
            self.database.url.as_deref(),
            self.database.password.as_deref(),
            &data_dir,
        )?;
        let storage = resolve_storage(self.storage, &data_dir)?;
        let bootstrap = resolve_bootstrap(self.bootstrap)?;
        let limits = resolve_limits(self.limits)?;
        let gc = resolve_gc(self.gc)?;
        let retention = resolve_retention(self.retention)?;
        let notices = resolve_notices(self.notices)?;
        let oidc = self.oidc.map(resolve_oidc).transpose()?;
        let metrics = resolve_metrics(self.metrics)?;
        Ok(Config {
            data_dir,
            server: ServerConfig { listen, base_url },
            database,
            storage,
            bootstrap,
            limits,
            gc,
            retention,
            notices,
            oidc,
            metrics,
        })
    }
}

/// Check the `[limits]` values that have a sign.
fn resolve_limits(limits: Limits) -> Result<Limits, ConfigError> {
    if limits.soft_delete_days < 0 {
        return Err(ConfigError::NegativeRetention);
    }
    Ok(limits)
}

/// Check the `[gc]` values that have a sign.
fn resolve_gc(gc: GcConfig) -> Result<GcConfig, ConfigError> {
    if gc.grace_days < 0 {
        return Err(ConfigError::NegativeGrace);
    }
    Ok(gc)
}

/// Parse `server.listen`, defaulting to loopback.
fn resolve_listen(raw: Option<&str>) -> Result<SocketAddr, ConfigError> {
    match raw {
        None => Ok(DEFAULT_ADDR),
        Some(text) => text
            .parse()
            .map_err(|_| ConfigError::InvalidListen(text.to_owned())),
    }
}

/// Parse `[metrics] listen`. Without the table the listener is off; with the table and no
/// `listen` it binds the loopback address on port 9090.
fn resolve_metrics(raw: Option<RawMetrics>) -> Result<Option<SocketAddr>, ConfigError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let text = raw
        .listen
        .unwrap_or_else(|| DEFAULT_METRICS_ADDR.to_string());
    match text.parse() {
        Ok(addr) => Ok(Some(addr)),
        Err(_) => Err(ConfigError::InvalidMetricsListen(text)),
    }
}

/// Validate `server.base_url`, defaulting to the listen address over http.
fn resolve_base_url(raw: Option<&str>, listen: SocketAddr) -> Result<String, ConfigError> {
    let text = raw.map_or_else(|| format!("http://{listen}"), str::to_owned);
    normalize_base_url(&text).ok_or_else(|| ConfigError::InvalidBaseUrl(text.clone()))
}

/// Validate every `[storage.<name>]` table. With none, the default local backend is used.
/// Otherwise a backend named `default` must exist, because new models use it.
fn resolve_storage(
    raw: BTreeMap<String, RawStorage>,
    data_dir: &Path,
) -> Result<BTreeMap<String, StorageKind>, ConfigError> {
    if raw.is_empty() {
        return Ok(default_storage(data_dir));
    }
    let storage: BTreeMap<String, StorageKind> = raw
        .into_iter()
        .map(|(name, entry)| resolve_storage_entry(&name, entry).map(|kind| (name, kind)))
        .collect::<Result<_, _>>()?;
    if storage.contains_key(DEFAULT_STORAGE) {
        Ok(storage)
    } else {
        Err(ConfigError::MissingDefaultStorage)
    }
}

/// Validate one storage table. An unknown kind is rejected here, at startup.
fn resolve_storage_entry(name: &str, raw: RawStorage) -> Result<StorageKind, ConfigError> {
    match raw.kind.as_str() {
        "local" => resolve_local(name, raw),
        "s3" => resolve_s3(name, &raw),
        other => Err(ConfigError::UnknownStorageKind {
            name: name.to_owned(),
            kind: other.to_owned(),
        }),
    }
}

/// Build a `local` backend. It takes only `root`.
fn resolve_local(name: &str, raw: RawStorage) -> Result<StorageKind, ConfigError> {
    if let Some(key) = raw.rest.keys().next() {
        return Err(storage_error(name, SettingsError::UnknownKey(key.clone())));
    }
    raw.root
        .map(|root| StorageKind::Local { root })
        .ok_or_else(|| ConfigError::MissingRoot(name.to_owned()))
}

/// Build an `s3` backend. It takes no `root`; its other keys are read by [`S3Settings`].
fn resolve_s3(name: &str, raw: &RawStorage) -> Result<StorageKind, ConfigError> {
    if raw.root.is_some() {
        return Err(storage_error(
            name,
            SettingsError::UnknownKey("root".to_owned()),
        ));
    }
    S3Settings::from_table(&raw.rest)
        .map(StorageKind::S3)
        .map_err(|source| storage_error(name, source))
}

/// Attach the section name to a settings failure.
fn storage_error(name: &str, source: SettingsError) -> ConfigError {
    ConfigError::Storage {
        name: name.to_owned(),
        source,
    }
}

/// Validate the optional `[bootstrap]` table.
fn resolve_bootstrap(raw: Option<RawBootstrap>) -> Result<Option<BootstrapConfig>, ConfigError> {
    raw.map(|bootstrap| {
        if bootstrap.handle.trim().is_empty() {
            Err(ConfigError::EmptyBootstrapHandle)
        } else {
            Ok(BootstrapConfig {
                handle: bootstrap.handle,
                password_file: bootstrap.password_file,
            })
        }
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::s3_settings::CredentialRef;

    const EXAMPLE: &str = include_str!("../../../deploy/kipu.example.toml");

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::from_toml_str(text)
    }

    #[test]
    fn empty_text_gives_single_node_defaults() {
        let config = parse("").unwrap();
        assert_eq!(config.server.listen, DEFAULT_ADDR);
        assert_eq!(config.server.base_url, "http://127.0.0.1:8080");
        assert_eq!(config.data_dir, PathBuf::from(DEFAULT_DATA_DIR));
        assert_eq!(
            config.database,
            DatabaseConfig::Sqlite(PathBuf::from("./data/kipu.db"))
        );
        assert_eq!(
            config.storage[DEFAULT_STORAGE],
            StorageKind::Local {
                root: PathBuf::from("./data")
            }
        );
        assert!(config.bootstrap.is_none());
    }

    #[test]
    fn example_file_from_deploy_parses() {
        let config = parse(EXAMPLE).unwrap();
        assert_eq!(config.data_dir, PathBuf::from("/var/lib/kipu"));
        assert_eq!(config.server.listen, DEFAULT_ADDR);
        assert_eq!(config.server.base_url, "https://kipu.example.internal");
        assert_eq!(
            config.database,
            DatabaseConfig::Sqlite(PathBuf::from("/var/lib/kipu/kipu.db"))
        );
        assert_eq!(
            config.storage[DEFAULT_STORAGE],
            StorageKind::Local {
                root: PathBuf::from("/var/lib/kipu")
            }
        );
        assert_eq!(config.storage.len(), 1, "the S3 section is commented out");
    }

    /// The example with the settings of its commented S3 section switched on.
    fn example_with_s3() -> String {
        let (before, section) = EXAMPLE.split_once("# [storage.archive]").unwrap();
        let (section, after) = section.split_once("\n\n").unwrap();
        let settings: Vec<&str> = section
            .lines()
            .filter_map(|line| line.strip_prefix("# "))
            .filter(|line| line.contains(" = "))
            .collect();
        format!(
            "{before}[storage.archive]\n{}\n\n{after}",
            settings.join("\n")
        )
    }

    #[test]
    fn the_s3_section_of_the_example_works_once_uncommented() {
        let config = parse(&example_with_s3()).unwrap();
        let StorageKind::S3(archive) = &config.storage["archive"] else {
            panic!("archive should be an S3 backend");
        };
        assert_eq!(archive.endpoint, "https://s3.example.internal");
        assert_eq!(archive.bucket, "models");
        assert_eq!(archive.region, "us-east-1");
        assert_eq!(archive.prefix, "");
        assert!(archive.path_style);
        assert_eq!(archive.part_size_mib, 32);
        assert_eq!(
            archive.credentials,
            CredentialRef::Env("KIPU_ARCHIVE_S3".to_owned())
        );
    }

    #[test]
    fn explicit_missing_file_is_a_read_error() {
        let err = Config::from_file(Path::new("/nonexistent/kipu-test.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }));
    }

    /// Configuration text with a default local backend and one extra storage section.
    fn with_storage(section: &str) -> String {
        format!("[storage.default]\nkind = \"local\"\nroot = \"/var/lib/kipu\"\n\n{section}")
    }

    #[test]
    fn s3_storage_parses_with_defaults() {
        let text = with_storage(
            "[storage.archive]\nkind = \"s3\"\nendpoint = \"https://s3.example\"\n\
             bucket = \"models\"\ncredentials = \"env:KEY\"\n",
        );
        let config = parse(&text).unwrap();
        let StorageKind::S3(settings) = &config.storage["archive"] else {
            panic!("archive should be an S3 backend");
        };
        assert_eq!(settings.endpoint, "https://s3.example");
        assert_eq!(settings.region, "us-east-1");
        assert_eq!(settings.prefix, "");
        assert!(settings.path_style);
        assert_eq!(settings.part_size_mib, 32);
        assert_eq!(
            config.storage[DEFAULT_STORAGE],
            StorageKind::Local {
                root: PathBuf::from("/var/lib/kipu")
            }
        );
    }

    #[test]
    fn s3_section_names_its_section_in_every_error() {
        let missing = with_storage(
            "[storage.archive]\nkind = \"s3\"\nbucket = \"models\"\n\
                                    credentials = \"env:KEY\"\n",
        );
        let err = parse(&missing).unwrap_err();
        assert!(err
            .to_string()
            .starts_with("storage.archive: endpoint is required"));
        let unknown = with_storage("[storage.archive]\nkind = \"s3\"\nbogus = 1\n");
        let err = parse(&unknown).unwrap_err();
        assert!(err.to_string().starts_with("storage.archive: unknown key"));
    }

    #[test]
    fn s3_section_refuses_a_root_and_local_refuses_s3_keys() {
        let s3_root = with_storage(
            "[storage.archive]\nkind = \"s3\"\nroot = \"/x\"\nendpoint = \"https://s3.example\"\n\
             bucket = \"b\"\ncredentials = \"env:K\"\n",
        );
        assert!(matches!(
            parse(&s3_root),
            Err(ConfigError::Storage { ref name, source: SettingsError::UnknownKey(ref key) })
                if name == "archive" && key == "root"
        ));
        let local_endpoint = "[storage.default]\nkind = \"local\"\nroot = \"/x\"\n\
                              endpoint = \"https://s3.example\"\n";
        assert!(matches!(
            parse(local_endpoint),
            Err(ConfigError::Storage { ref name, source: SettingsError::UnknownKey(ref key) })
                if name == "default" && key == "endpoint"
        ));
    }

    #[test]
    fn inline_s3_secret_is_refused_without_echo() {
        let text = with_storage(
            "[storage.archive]\nkind = \"s3\"\nendpoint = \"https://s3.example\"\n\
             bucket = \"b\"\ncredentials = \"AKID:hunter2\"\n",
        );
        let shown = parse(&text).unwrap_err().to_string();
        assert!(shown.starts_with("storage.archive:"));
        assert!(!shown.contains("hunter2"));
        assert!(!shown.contains("AKID"));
    }

    #[test]
    fn storage_sections_without_default_are_refused() {
        let text = "[storage.archive]\nkind = \"local\"\nroot = \"/x\"\n";
        assert!(matches!(
            parse(text),
            Err(ConfigError::MissingDefaultStorage)
        ));
    }

    #[test]
    fn unknown_storage_kind_is_rejected() {
        let text = "[storage.x]\nkind = \"ftp\"\nroot = \"/x\"\n";
        assert!(matches!(
            parse(text),
            Err(ConfigError::UnknownStorageKind { .. })
        ));
    }

    #[test]
    fn local_storage_without_root_is_rejected() {
        let text = "[storage.default]\nkind = \"local\"\n";
        assert!(matches!(parse(text), Err(ConfigError::MissingRoot(name)) if name == "default"));
    }

    #[test]
    fn unknown_top_level_key_is_rejected() {
        assert!(matches!(
            parse("datadir = \"/x\"\n"),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn metrics_is_off_unless_its_table_is_present() {
        assert_eq!(parse("").unwrap().metrics, None);
        assert_eq!(
            parse("[metrics]\n").unwrap().metrics,
            Some(DEFAULT_METRICS_ADDR)
        );
    }

    #[test]
    fn metrics_listen_must_be_a_socket_address() {
        let config = parse("[metrics]\nlisten = \"127.0.0.1:9100\"\n").unwrap();
        assert_eq!(config.metrics.map(|addr| addr.port()), Some(9100));
        assert!(matches!(
            parse("[metrics]\nlisten = \"localhost:9090\"\n"),
            Err(ConfigError::InvalidMetricsListen(_))
        ));
        assert!(matches!(
            parse("[metrics]\nport = 9090\n"),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn listen_must_be_a_socket_address() {
        assert!(matches!(
            parse("[server]\nlisten = \"localhost\"\n"),
            Err(ConfigError::InvalidListen(_))
        ));
        let config = parse("[server]\nlisten = \"0.0.0.0:9000\"\n").unwrap();
        assert_eq!(config.server.listen.port(), 9000);
    }

    #[test]
    fn base_url_defaults_to_the_listen_address() {
        let config = parse("[server]\nlisten = \"127.0.0.1:9001\"\n").unwrap();
        assert_eq!(config.server.base_url, "http://127.0.0.1:9001");
    }

    #[test]
    fn database_table_selects_postgres_with_a_password_reference() {
        let text = "[database]\nurl = \"postgres://kipu@db/kipu\"\npassword = \"env:KIPU_DB\"\n";
        let config = parse(text).unwrap();
        let DatabaseConfig::Postgres(settings) = &config.database else {
            panic!("database should be PostgreSQL");
        };
        assert_eq!(settings.url, "postgres://kipu@db/kipu");
        assert_eq!(
            settings.password,
            Some(CredentialRef::Env("KIPU_DB".to_owned()))
        );
    }

    #[test]
    fn database_table_refuses_an_address_with_a_password() {
        let text = "[database]\nurl = \"postgres://kipu:hunter2@db/kipu\"\n";
        let shown = parse(text).unwrap_err().to_string();
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    #[test]
    fn bootstrap_section_is_read() {
        let text = "[bootstrap]\nhandle = \"ada\"\npassword_file = \"/run/pw\"\n";
        let config = parse(text).unwrap();
        assert_eq!(
            config.bootstrap,
            Some(BootstrapConfig {
                handle: "ada".to_owned(),
                password_file: PathBuf::from("/run/pw"),
            })
        );
    }

    #[test]
    fn blank_bootstrap_handle_is_rejected() {
        let text = "[bootstrap]\nhandle = \"  \"\npassword_file = \"/run/pw\"\n";
        assert!(matches!(
            parse(text),
            Err(ConfigError::EmptyBootstrapHandle)
        ));
    }

    #[test]
    fn limits_default_when_the_table_is_absent() {
        let config = parse("").unwrap();
        assert_eq!(config.limits, Limits::default());
        assert_eq!(config.limits.view_only_text_bytes, 262_144);
        assert_eq!(config.limits.soft_delete_days, 30);
        assert!(config.limits.refuse_purged_reupload);
    }

    #[test]
    fn limits_table_overrides_each_value_independently() {
        let config = parse("[limits]\nsoft_delete_days = 7\n").unwrap();
        assert_eq!(config.limits.soft_delete_days, 7);
        assert_eq!(config.limits.view_only_text_bytes, 262_144);
        let text = "[limits]\nview_only_text_bytes = 10\nrefuse_purged_reupload = false\n";
        let config = parse(text).unwrap();
        assert_eq!(config.limits.view_only_text_bytes, 10);
        assert!(!config.limits.refuse_purged_reupload);
    }

    #[test]
    fn limits_reject_unknown_keys_wrong_types_and_negative_retention() {
        assert!(matches!(
            parse("[limits]\nbogus = 1\n"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            parse("[limits]\nview_only_text_bytes = \"big\"\n"),
            Err(ConfigError::Parse(_))
        ));
        assert!(matches!(
            parse("[limits]\nsoft_delete_days = -1\n"),
            Err(ConfigError::NegativeRetention)
        ));
    }

    #[test]
    fn normalize_base_url_trims_slashes_and_requires_http() {
        assert_eq!(
            normalize_base_url("https://kipu.example.org/"),
            Some("https://kipu.example.org".to_owned())
        );
        assert_eq!(
            normalize_base_url("  http://127.0.0.1:8080//  "),
            Some("http://127.0.0.1:8080".to_owned())
        );
    }

    #[test]
    fn normalize_base_url_rejects_other_schemes_and_empty_hosts() {
        assert_eq!(normalize_base_url("ftp://example.org"), None);
        assert_eq!(normalize_base_url("example.org"), None);
        assert_eq!(normalize_base_url("http://"), None);
        assert_eq!(normalize_base_url("https://exa mple.org"), None);
    }

    #[test]
    fn garbage_collection_defaults_are_safe_and_negative_grace_is_refused() {
        let config = parse("").unwrap();
        assert_eq!((config.gc.grace_days, config.gc.automatic), (7, false));
        let text = "[gc]\ngrace_days = 0\nautomatic = true\n";
        let config = parse(text).unwrap();
        assert_eq!((config.gc.grace_days, config.gc.automatic), (0, true));
        assert!(parse("[gc]\ngrace_days = -1\n").is_err());
        assert!(parse("[gc]\ngrace = 1\n").is_err());
    }
}
