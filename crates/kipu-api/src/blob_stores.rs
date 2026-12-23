// SPDX-License-Identifier: Apache-2.0
//! The configured blob backends by name.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use kipu_storage::{BlobStore, LocalStore, S3Config, S3Store};

use crate::config::{Config, ConfigError, StorageKind};
use crate::error::ServeError;
use crate::s3_settings::{CredentialRef, S3Settings, SettingsError};

/// Bytes in one mebibyte, the unit of `part_size_mib`.
const MIB: u64 = 1024 * 1024;

/// Every configured blob backend, keyed by the name of its `[storage.NAME]` section.
#[derive(Clone)]
pub struct BlobStores {
    stores: BTreeMap<String, Arc<dyn BlobStore>>,
}

impl fmt::Debug for BlobStores {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobStores")
            .field("names", &self.names().collect::<Vec<_>>())
            .finish()
    }
}

impl BlobStores {
    /// Open every backend that the configuration names. Nothing is contacted here, so a backend
    /// that is down is reported when a request uses it. Credentials are read here, at startup.
    pub fn open(config: &Config) -> Result<Self, ServeError> {
        let mut stores = BTreeMap::new();
        let mut places: BTreeMap<String, &str> = BTreeMap::new();
        for (name, kind) in &config.storage {
            stores.insert(name.clone(), open_one(name, kind)?);
            if let Some(first) = places.insert(place_of(kind), name) {
                return Err(ConfigError::SharedStorage {
                    first: first.to_owned(),
                    second: name.clone(),
                }
                .into());
            }
        }
        Ok(Self { stores })
    }

    /// The backend called `name`, if the configuration names it.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<dyn BlobStore>> {
        self.stores.get(name)
    }

    /// The names of the configured backends, in sorted order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.stores.keys().map(String::as_str)
    }

    /// Every configured backend with its name, in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Arc<dyn BlobStore>)> {
        self.stores
            .iter()
            .map(|(name, store)| (name.as_str(), store))
    }

    /// The same registry with the backend `name` replaced by `store`, for tests that need to
    /// watch or fail one backend.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_store(mut self, name: &str, store: Arc<dyn BlobStore>) -> Self {
        self.stores.insert(name.to_owned(), store);
        self
    }
}

/// Where a backend keeps its files. Two sections with the same place would each take the files of
/// the other for garbage. A local directory exists by now, so links to it are followed.
fn place_of(kind: &StorageKind) -> String {
    match kind {
        StorageKind::Local { root } => {
            let real = root.canonicalize().unwrap_or_else(|_| root.clone());
            format!("local {}", real.display())
        }
        StorageKind::S3(s3) => format!(
            "s3 {} {} {}",
            s3.endpoint.trim_end_matches('/').to_ascii_lowercase(),
            s3.bucket,
            s3.prefix.trim_matches('/')
        ),
    }
}

/// Build the backend of one storage section.
fn open_one(name: &str, kind: &StorageKind) -> Result<Arc<dyn BlobStore>, ServeError> {
    match kind {
        StorageKind::Local { root } => Ok(Arc::new(LocalStore::new(root.clone())?)),
        StorageKind::S3(settings) => Ok(Arc::new(open_s3(name, settings)?)),
    }
}

/// Build an S3 backend from its section, reading the credentials it references.
fn open_s3(name: &str, settings: &S3Settings) -> Result<S3Store, ServeError> {
    let (access_key, secret_key) = settings
        .credentials
        .load()
        .map_err(|err| credentials_error(name, &settings.credentials, &err))?;
    let config = S3Config {
        endpoint: settings.endpoint.clone(),
        region: settings.region.clone(),
        bucket: settings.bucket.clone(),
        prefix: settings.prefix.clone(),
        path_style: settings.path_style,
        part_size: u64::from(settings.part_size_mib) * MIB,
        access_key,
        secret_key,
    };
    S3Store::new(config).map_err(|err| {
        tracing::error!(storage = name, error = %err, "S3 storage settings were rejected");
        ConfigError::Storage {
            name: name.to_owned(),
            source: SettingsError::Invalid {
                key: "endpoint or bucket",
                reason: "is not usable by the S3 client".to_owned(),
            },
        }
        .into()
    })
}

/// The startup error for credentials that cannot be read. It names the section and the
/// reference, never the value.
fn credentials_error(
    name: &str,
    reference: &CredentialRef,
    err: &crate::s3_settings::CredentialError,
) -> ServeError {
    let text = match reference {
        CredentialRef::Env(var) => format!("env:{var}"),
        CredentialRef::File(path) => format!("file:{}", path.display()),
    };
    ConfigError::Storage {
        name: name.to_owned(),
        source: SettingsError::Invalid {
            key: "credentials",
            reason: format!("{text}: {err}"),
        },
    }
    .into()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;
    use crate::config::Config;

    fn s3_section(credentials: CredentialRef) -> StorageKind {
        StorageKind::S3(S3Settings {
            endpoint: "http://127.0.0.1:9".to_owned(),
            region: "us-east-1".to_owned(),
            bucket: "models".to_owned(),
            prefix: String::new(),
            path_style: true,
            part_size_mib: 32,
            credentials,
        })
    }

    fn config_with(dir: &TempDir, kind: StorageKind) -> Config {
        let mut config = Config::defaults(dir.path().join("data"));
        config.storage.insert("archive".to_owned(), kind);
        config
    }

    #[test]
    fn an_s3_backend_opens_from_its_credential_file_without_contacting_it() {
        let dir = TempDir::new().unwrap();
        let creds = dir.path().join("creds");
        fs::write(&creds, "KEY:SECRET\n").unwrap();
        let config = config_with(&dir, s3_section(CredentialRef::File(creds)));
        let stores = BlobStores::open(&config).unwrap();
        assert_eq!(stores.names().collect::<Vec<_>>(), ["archive", "default"]);
        assert!(stores.get("archive").is_some());
        assert!(stores.get("missing").is_none());
    }

    #[test]
    fn a_malformed_credential_file_stops_startup_naming_section_and_reference() {
        let dir = TempDir::new().unwrap();
        let creds = dir.path().join("creds");
        fs::write(&creds, "nocolonhere").unwrap();
        let config = config_with(&dir, s3_section(CredentialRef::File(creds.clone())));
        let err = BlobStores::open(&config).unwrap_err().to_string();
        assert!(err.starts_with("storage.archive: "), "{err}");
        assert!(err.contains(&format!("file:{}", creds.display())), "{err}");
        assert!(!err.contains("nocolonhere"), "{err}");
    }

    #[test]
    fn a_missing_environment_variable_stops_startup_naming_the_reference() {
        let dir = TempDir::new().unwrap();
        let name = "KIPU_TEST_BLOB_STORES_UNSET_VARIABLE";
        let config = config_with(&dir, s3_section(CredentialRef::Env(name.to_owned())));
        let err = BlobStores::open(&config).unwrap_err().to_string();
        assert!(err.starts_with("storage.archive: "), "{err}");
        assert!(err.contains(&format!("env:{name}")), "{err}");
    }

    #[test]
    fn two_sections_in_one_place_are_refused_also_through_a_link() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = dir.path().join("blobs");
        fs::create_dir(&root).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let mut config = Config::defaults(dir.path().join("data"));
        let local = |root: &std::path::Path| StorageKind::Local {
            root: root.to_path_buf(),
        };
        config.storage.insert("default".to_owned(), local(&root));
        config.storage.insert("archive".to_owned(), local(&link));
        let err = BlobStores::open(&config).unwrap_err().to_string();
        assert!(err.contains("storage.archive and storage.default"), "{err}");
        config
            .storage
            .insert("archive".to_owned(), local(&dir.path().join("other")));
        assert!(BlobStores::open(&config).is_ok());
    }
}
