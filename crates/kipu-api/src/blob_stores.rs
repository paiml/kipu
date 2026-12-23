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
        for (name, kind) in &config.storage {
            stores.insert(name.clone(), open_one(name, kind)?);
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
}
