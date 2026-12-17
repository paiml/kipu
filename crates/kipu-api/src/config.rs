// SPDX-License-Identifier: Apache-2.0
//! Server configuration, read from the TOML file described in the operator guide.
//!
//! Parsing and validation are separate small steps so each rule can be tested on its own.
//! Storage kinds that the server does not implement yet (`s3`, `smb`) still parse, and are
//! then rejected with a "not yet supported" error at startup.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Files searched, in order, when no `--config` path is given.
pub const DEFAULT_CONFIG_PATHS: [&str; 2] = ["/etc/kipu/kipu.toml", "./kipu.toml"];
/// Data directory used when the configuration does not name one.
pub const DEFAULT_DATA_DIR: &str = "./data";
/// Name of the blob backend used when a repository does not name one.
pub const DEFAULT_STORAGE: &str = "default";
/// Listen address used when the configuration does not name one: loopback only.
pub const DEFAULT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);

const SQLITE_PREFIX: &str = "sqlite://";
const POSTGRES_PREFIXES: [&str; 2] = ["postgres://", "postgresql://"];
const DATABASE_FILE: &str = "kipu.db";

/// Validated server configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Runtime state directory: holds the setup token and, by default, the database and blobs.
    pub data_dir: PathBuf,
    /// Listener and public address.
    pub server: ServerConfig,
    /// Path of the SQLite database file.
    pub database_path: PathBuf,
    /// Blob backends by name.
    pub storage: BTreeMap<String, StorageKind>,
    /// Administrator to create at startup, when configured.
    pub bootstrap: Option<BootstrapConfig>,
    /// Size and retention limits.
    pub limits: Limits,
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
    /// `database.url` is neither a SQLite nor a supported database URL.
    #[error("database.url {0:?} must be sqlite:///path/to/file.db")]
    UnsupportedDatabase(String),
    /// A feature named in the configuration is planned but not built.
    #[error("{0} is not yet supported")]
    NotYetSupported(String),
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
    /// `[bootstrap]` has an empty handle.
    #[error("bootstrap.handle must not be empty")]
    EmptyBootstrapHandle,
    /// `limits.soft_delete_days` is negative.
    #[error("limits.soft_delete_days must not be negative")]
    NegativeRetention,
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
            database_path: data_dir.join(DATABASE_FILE),
            storage: default_storage(&data_dir),
            bootstrap: None,
            limits: Limits::default(),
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

/// Turn a `database.url` into a file path. Only `sqlite:///path` is built today.
pub fn database_path_from_url(url: &str) -> Result<PathBuf, ConfigError> {
    if let Some(path) = url.strip_prefix(SQLITE_PREFIX).filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(path));
    }
    if POSTGRES_PREFIXES
        .iter()
        .any(|prefix| url.starts_with(prefix))
    {
        return Err(ConfigError::NotYetSupported(
            "PostgreSQL database URLs".to_owned(),
        ));
    }
    Err(ConfigError::UnsupportedDatabase(url.to_owned()))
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
}

/// Raw `[storage.<name>]` table. Other keys, such as an S3 endpoint, are accepted and ignored
/// until that backend exists.
#[derive(Debug, Deserialize)]
struct RawStorage {
    kind: String,
    root: Option<PathBuf>,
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
        let database_path = resolve_database(self.database.url.as_deref(), &data_dir)?;
        let storage = resolve_storage(self.storage, &data_dir)?;
        let bootstrap = resolve_bootstrap(self.bootstrap)?;
        let limits = resolve_limits(self.limits)?;
        Ok(Config {
            data_dir,
            server: ServerConfig { listen, base_url },
            database_path,
            storage,
            bootstrap,
            limits,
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

/// Parse `server.listen`, defaulting to loopback.
fn resolve_listen(raw: Option<&str>) -> Result<SocketAddr, ConfigError> {
    match raw {
        None => Ok(DEFAULT_ADDR),
        Some(text) => text
            .parse()
            .map_err(|_| ConfigError::InvalidListen(text.to_owned())),
    }
}

/// Validate `server.base_url`, defaulting to the listen address over http.
fn resolve_base_url(raw: Option<&str>, listen: SocketAddr) -> Result<String, ConfigError> {
    let text = raw.map_or_else(|| format!("http://{listen}"), str::to_owned);
    normalize_base_url(&text).ok_or_else(|| ConfigError::InvalidBaseUrl(text.clone()))
}

/// Resolve `database.url` into a path, defaulting to `kipu.db` under the data directory.
fn resolve_database(raw: Option<&str>, data_dir: &Path) -> Result<PathBuf, ConfigError> {
    raw.map_or_else(|| Ok(data_dir.join(DATABASE_FILE)), database_path_from_url)
}

/// Validate every `[storage.<name>]` table. With none, the default local backend is used.
fn resolve_storage(
    raw: BTreeMap<String, RawStorage>,
    data_dir: &Path,
) -> Result<BTreeMap<String, StorageKind>, ConfigError> {
    if raw.is_empty() {
        return Ok(default_storage(data_dir));
    }
    raw.into_iter()
        .map(|(name, entry)| resolve_storage_entry(&name, entry).map(|kind| (name, kind)))
        .collect()
}

/// Validate one storage table. Unbuilt kinds are rejected here, at startup.
fn resolve_storage_entry(name: &str, raw: RawStorage) -> Result<StorageKind, ConfigError> {
    match raw.kind.as_str() {
        "local" => raw
            .root
            .map(|root| StorageKind::Local { root })
            .ok_or_else(|| ConfigError::MissingRoot(name.to_owned())),
        kind @ ("s3" | "smb") => Err(ConfigError::NotYetSupported(format!(
            "storage backend kind {kind:?} (storage.{name})"
        ))),
        other => Err(ConfigError::UnknownStorageKind {
            name: name.to_owned(),
            kind: other.to_owned(),
        }),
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
        assert_eq!(config.database_path, PathBuf::from("./data/kipu.db"));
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
        assert_eq!(config.database_path, PathBuf::from("/var/lib/kipu/kipu.db"));
        assert_eq!(
            config.storage[DEFAULT_STORAGE],
            StorageKind::Local {
                root: PathBuf::from("/var/lib/kipu")
            }
        );
    }

    #[test]
    fn explicit_missing_file_is_a_read_error() {
        let err = Config::from_file(Path::new("/nonexistent/kipu-test.toml")).unwrap_err();
        assert!(matches!(err, ConfigError::Read { .. }));
    }

    #[test]
    fn s3_storage_parses_then_is_rejected_as_not_yet_supported() {
        let text = "[storage.archive]\nkind = \"s3\"\nendpoint = \"https://s3.example\"\n\
                    bucket = \"models\"\ncredentials = \"env:KEY\"\n";
        let err = parse(text).unwrap_err();
        assert!(matches!(err, ConfigError::NotYetSupported(_)));
        assert!(err.to_string().contains("not yet supported"));
        assert!(err.to_string().contains("\"s3\""));
    }

    #[test]
    fn smb_storage_is_rejected_as_not_yet_supported() {
        let text = "[storage.nas]\nkind = \"smb\"\nshare = \"//nas/models\"\n";
        assert!(matches!(parse(text), Err(ConfigError::NotYetSupported(_))));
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
    fn database_url_accepts_absolute_sqlite_paths() {
        assert_eq!(
            database_path_from_url("sqlite:///var/lib/kipu/kipu.db").unwrap(),
            PathBuf::from("/var/lib/kipu/kipu.db")
        );
    }

    #[test]
    fn postgres_database_is_not_yet_supported() {
        assert!(matches!(
            database_path_from_url("postgres://db/kipu"),
            Err(ConfigError::NotYetSupported(_))
        ));
    }

    #[test]
    fn other_or_empty_database_urls_are_rejected() {
        assert!(matches!(
            database_path_from_url("mysql://db/kipu"),
            Err(ConfigError::UnsupportedDatabase(_))
        ));
        assert!(matches!(
            database_path_from_url("sqlite://"),
            Err(ConfigError::UnsupportedDatabase(_))
        ));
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
}
