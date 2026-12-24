// SPDX-License-Identifier: Apache-2.0
//! Settings of a `[storage.<name>]` table with `kind = "s3"`, and where its credentials live.
//!
//! The configuration keeps only a reference to the credentials: an environment variable
//! (`env:NAME`) or a file with an absolute path (`file:/path`). [`CredentialRef::load`] reads
//! the secret at startup. A secret is never stored in the configuration, and no error contains one.

use std::collections::BTreeMap;
use std::env::{self, VarError};
use std::fs;
use std::io;
use std::path::PathBuf;

/// Region used when the section names none.
pub const DEFAULT_REGION: &str = "us-east-1";
/// Part size, in MiB, used when the section names none.
pub const DEFAULT_PART_SIZE_MIB: u32 = 32;
/// Smallest part size a section may name, in MiB.
pub const MIN_PART_SIZE_MIB: u32 = 5;
/// Largest part size a section may name, in MiB.
pub const MAX_PART_SIZE_MIB: u32 = 1024;

/// Keys an S3 storage table may hold, besides `kind`.
const KNOWN_KEYS: [&str; 7] = [
    "endpoint",
    "region",
    "bucket",
    "prefix",
    "path_style",
    "part_size_mib",
    "credentials",
];
const ENDPOINT_RULE: &str =
    "must be an http:// or https:// address with a host and no path, query or user information";

/// Validated settings of one S3 storage section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Settings {
    /// Base address of the S3 server, without a path, query or user information.
    pub endpoint: String,
    /// Signing region.
    pub region: String,
    /// Bucket that holds the blobs.
    pub bucket: String,
    /// Key prefix under the bucket; empty for none.
    pub prefix: String,
    /// Whether requests address the bucket in the path (true) or in the host name (false).
    pub path_style: bool,
    /// Size of one upload part, in MiB.
    pub part_size_mib: u32,
    /// Where the access key and the secret key are read from.
    pub credentials: CredentialRef,
}

/// Where the `ACCESS_KEY:SECRET_KEY` pair of a storage section is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialRef {
    /// Environment variable with the name given.
    Env(String),
    /// File with an absolute path.
    File(PathBuf),
}

/// Failures while reading a credential reference or the pair it points to.
#[derive(Debug, thiserror::Error)]
pub enum CredentialError {
    /// The reference is neither `env:NAME` nor `file:/absolute/path`. An inline secret lands here.
    #[error(
        "credentials must be env:NAME or file:/absolute/path; a secret is not accepted inline"
    )]
    InvalidReference,
    /// The environment variable named by the reference is not set.
    #[error("environment variable {0} is not set")]
    Missing(String),
    /// The environment variable named by the reference is not valid Unicode.
    #[error("environment variable {0} is not valid Unicode")]
    NotUnicode(String),
    /// The credentials file could not be read.
    #[error("cannot read credentials file {}: {source}", path.display())]
    Read {
        /// File that was read.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: io::Error,
    },
    /// The value is not an access key and a secret key separated by a colon.
    #[error("credentials must hold ACCESS_KEY:SECRET_KEY with both parts non-empty")]
    Malformed,
}

/// Failures while reading one S3 storage table. The caller adds the section name.
#[derive(Debug, thiserror::Error)]
pub enum SettingsError {
    /// A required key is absent or empty.
    #[error("{0} is required")]
    Missing(&'static str),
    /// A key has the wrong type or an out-of-range value.
    #[error("{key} {reason}")]
    Invalid {
        /// Key that was rejected.
        key: &'static str,
        /// What the key must be.
        reason: String,
    },
    /// The table holds a key that S3 storage does not use.
    #[error("unknown key {0:?}")]
    UnknownKey(String),
    /// The credential reference is not usable.
    #[error(transparent)]
    Credentials(#[from] CredentialError),
}

impl S3Settings {
    /// Read and validate the keys of an S3 storage table, other than `kind`.
    pub fn from_table(table: &BTreeMap<String, toml::Value>) -> Result<Self, SettingsError> {
        if let Some(key) = table.keys().find(|key| !KNOWN_KEYS.contains(&key.as_str())) {
            return Err(SettingsError::UnknownKey(key.clone()));
        }
        let endpoint = required_text(table, "endpoint")?;
        Ok(Self {
            endpoint: normalize_endpoint(endpoint)
                .ok_or_else(|| invalid("endpoint", ENDPOINT_RULE))?,
            region: region(table)?,
            bucket: bucket(table)?,
            prefix: text(table, "prefix")?.unwrap_or_default().to_owned(),
            path_style: path_style(table)?,
            part_size_mib: part_size_mib(table)?,
            credentials: parse_ref(required_text(table, "credentials")?)?,
        })
    }
}

impl CredentialRef {
    /// Read the `ACCESS_KEY:SECRET_KEY` pair from the variable or file. Called at startup.
    pub fn load(&self) -> Result<(String, String), CredentialError> {
        parse_pair(&self.read_raw()?)
    }

    /// Read the secret text exactly as the variable or file holds it. Called at startup, by
    /// every section that takes a secret (S3 credentials and the database password).
    pub fn read_raw(&self) -> Result<String, CredentialError> {
        match self {
            Self::Env(name) => read_env(name),
            Self::File(path) => fs::read_to_string(path).map_err(|source| CredentialError::Read {
                path: path.clone(),
                source,
            }),
        }
    }
}

/// Read an environment variable, naming it but never its value on failure.
fn read_env(name: &str) -> Result<String, CredentialError> {
    env::var(name).map_err(|err| match err {
        VarError::NotPresent => CredentialError::Missing(name.to_owned()),
        VarError::NotUnicode(_) => CredentialError::NotUnicode(name.to_owned()),
    })
}

/// Parse a credential reference. Anything that is not `env:NAME` or `file:/path` is refused,
/// and the error never echoes the text, so an inline secret does not leak.
pub fn parse_ref(text: &str) -> Result<CredentialRef, CredentialError> {
    if let Some(name) = text.strip_prefix("env:") {
        return if is_env_name(name) {
            Ok(CredentialRef::Env(name.to_owned()))
        } else {
            Err(CredentialError::InvalidReference)
        };
    }
    match text.strip_prefix("file:") {
        Some(path) if path.starts_with('/') && !path.contains('\0') => {
            Ok(CredentialRef::File(PathBuf::from(path)))
        }
        _ => Err(CredentialError::InvalidReference),
    }
}

/// Split an `ACCESS_KEY:SECRET_KEY` value at its first colon. Surrounding whitespace is trimmed
/// from both parts, and both parts must be non-empty.
pub fn parse_pair(value: &str) -> Result<(String, String), CredentialError> {
    let (access, secret) = value
        .trim()
        .split_once(':')
        .ok_or(CredentialError::Malformed)?;
    let (access, secret) = (access.trim(), secret.trim());
    if access.is_empty() || secret.is_empty() {
        return Err(CredentialError::Malformed);
    }
    Ok((access.to_owned(), secret.to_owned()))
}

/// Normalize an S3 endpoint: an http or https scheme, one host with an optional port, and at
/// most one trailing slash. Returns `None` for a path, query, fragment or user information.
#[must_use]
pub fn normalize_endpoint(text: &str) -> Option<String> {
    let trimmed = text.trim();
    let (scheme, rest) = match trimmed.strip_prefix("https://") {
        Some(rest) => ("https", rest),
        None => ("http", trimmed.strip_prefix("http://")?),
    };
    let host = rest.strip_suffix('/').unwrap_or(rest);
    let bad = host.is_empty()
        || host.contains(['/', '?', '#', '@'])
        || host.contains(char::is_whitespace);
    (!bad).then(|| format!("{scheme}://{host}"))
}

/// Environment variable names: letters, digits and underscores, not starting with a digit.
fn is_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Names with no whitespace and no slash: region and bucket names.
fn is_name(text: &str) -> bool {
    !text.is_empty() && !text.contains(['/', '\\']) && !text.contains(char::is_whitespace)
}

/// Build an [`SettingsError::Invalid`] for `key`.
fn invalid(key: &'static str, reason: &str) -> SettingsError {
    SettingsError::Invalid {
        key,
        reason: reason.to_owned(),
    }
}

/// A string value, trimmed. The value is never echoed in an error.
fn text<'a>(
    table: &'a BTreeMap<String, toml::Value>,
    key: &'static str,
) -> Result<Option<&'a str>, SettingsError> {
    match table.get(key) {
        None => Ok(None),
        Some(toml::Value::String(value)) => Ok(Some(value.trim())),
        Some(_) => Err(invalid(key, "must be a string")),
    }
}

/// A required string value that is not empty.
fn required_text<'a>(
    table: &'a BTreeMap<String, toml::Value>,
    key: &'static str,
) -> Result<&'a str, SettingsError> {
    match text(table, key)? {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(SettingsError::Missing(key)),
    }
}

/// The `region` key, defaulting to [`DEFAULT_REGION`].
fn region(table: &BTreeMap<String, toml::Value>) -> Result<String, SettingsError> {
    match text(table, "region")? {
        None => Ok(DEFAULT_REGION.to_owned()),
        Some(value) if is_name(value) => Ok(value.to_owned()),
        Some(_) => Err(invalid("region", "must be a region name such as us-east-1")),
    }
}

/// The required `bucket` key.
fn bucket(table: &BTreeMap<String, toml::Value>) -> Result<String, SettingsError> {
    let value = required_text(table, "bucket")?;
    if is_name(value) {
        Ok(value.to_owned())
    } else {
        Err(invalid(
            "bucket",
            "must be a bucket name without slashes or spaces",
        ))
    }
}

/// The `path_style` key, defaulting to true.
fn path_style(table: &BTreeMap<String, toml::Value>) -> Result<bool, SettingsError> {
    match table.get("path_style") {
        None => Ok(true),
        Some(toml::Value::Boolean(value)) => Ok(*value),
        Some(_) => Err(invalid("path_style", "must be true or false")),
    }
}

/// The `part_size_mib` key, defaulting to [`DEFAULT_PART_SIZE_MIB`].
fn part_size_mib(table: &BTreeMap<String, toml::Value>) -> Result<u32, SettingsError> {
    const RULE: &str = "must be a whole number of MiB from 5 to 1024";
    let size = match table.get("part_size_mib") {
        None => return Ok(DEFAULT_PART_SIZE_MIB),
        Some(toml::Value::Integer(value)) => u32::try_from(*value).ok(),
        Some(_) => None,
    };
    size.filter(|mib| (MIN_PART_SIZE_MIB..=MAX_PART_SIZE_MIB).contains(mib))
        .ok_or_else(|| invalid("part_size_mib", RULE))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "endpoint = \"https://s3.example.internal\"\n\
                         bucket = \"models\"\n\
                         credentials = \"env:KIPU_ARCHIVE_S3\"\n";

    /// Parse TOML text into the table shape that `from_table` receives.
    fn table(text: &str) -> BTreeMap<String, toml::Value> {
        toml::from_str(text).unwrap()
    }

    /// Settings from `VALID` with one extra line appended.
    fn with(extra: &str) -> Result<S3Settings, SettingsError> {
        S3Settings::from_table(&table(&format!("{VALID}{extra}\n")))
    }

    /// Settings from the table text, with the given key removed from `VALID`.
    fn without(key: &str) -> Result<S3Settings, SettingsError> {
        let kept: String = VALID
            .lines()
            .filter(|line| !line.starts_with(key))
            .flat_map(|line| [line, "\n"])
            .collect();
        S3Settings::from_table(&table(&kept))
    }

    fn invalid_key(result: &Result<S3Settings, SettingsError>, expected: &str) -> bool {
        matches!(result, Err(SettingsError::Invalid { key, .. }) if *key == expected)
    }

    #[test]
    fn every_optional_key_has_its_default() {
        let settings = S3Settings::from_table(&table(VALID)).unwrap();
        assert_eq!(settings.endpoint, "https://s3.example.internal");
        assert_eq!(settings.region, "us-east-1");
        assert_eq!(settings.bucket, "models");
        assert_eq!(settings.prefix, "");
        assert!(settings.path_style);
        assert_eq!(settings.part_size_mib, 32);
        assert_eq!(
            settings.credentials,
            CredentialRef::Env("KIPU_ARCHIVE_S3".to_owned())
        );
    }

    #[test]
    fn explicit_values_replace_every_default() {
        let text =
            "endpoint = \"http://minio.local:9000/\"\nbucket = \"b\"\nregion = \"eu-west-2\"\n\
                    prefix = \" team/a \"\npath_style = false\npart_size_mib = 1024\n\
                    credentials = \"file:/run/secrets/s3\"\n";
        let settings = S3Settings::from_table(&table(text)).unwrap();
        assert_eq!(settings.endpoint, "http://minio.local:9000");
        assert_eq!(settings.region, "eu-west-2");
        assert_eq!(settings.prefix, "team/a");
        assert!(!settings.path_style);
        assert_eq!(settings.part_size_mib, 1024);
        assert_eq!(
            settings.credentials,
            CredentialRef::File(PathBuf::from("/run/secrets/s3"))
        );
    }

    #[test]
    fn missing_required_keys_are_named() {
        assert!(matches!(
            without("endpoint"),
            Err(SettingsError::Missing("endpoint"))
        ));
        assert!(matches!(
            without("bucket"),
            Err(SettingsError::Missing("bucket"))
        ));
        assert!(matches!(
            without("credentials"),
            Err(SettingsError::Missing("credentials"))
        ));
    }

    #[test]
    fn empty_required_values_count_as_missing() {
        let text = "endpoint = \"https://s3.example\"\nbucket = \"  \"\ncredentials = \"env:K\"\n";
        assert!(matches!(
            S3Settings::from_table(&table(text)),
            Err(SettingsError::Missing("bucket"))
        ));
    }

    #[test]
    fn endpoint_rules_refuse_paths_queries_and_credentials_without_echo() {
        let bad = [
            "ftp://s3.example",
            "s3.example",
            "https://",
            "https://s3.example/models",
            "https://s3.example/?x=1",
            "https://s3.example#frag",
            "https://user:hunter2@s3.example",
            "https://s3 .example",
        ];
        for endpoint in bad {
            let text =
                format!("endpoint = \"{endpoint}\"\nbucket = \"b\"\ncredentials = \"env:K\"\n");
            let result = S3Settings::from_table(&table(&text));
            assert!(
                matches!(&result, Err(SettingsError::Invalid { key, .. }) if *key == "endpoint"),
                "{endpoint}"
            );
            let shown = result.unwrap_err().to_string();
            assert!(!shown.contains("hunter2"), "{endpoint}");
        }
    }

    #[test]
    fn endpoint_accepts_ports_and_one_trailing_slash() {
        assert_eq!(
            normalize_endpoint("https://s3.example.org:8443/"),
            Some("https://s3.example.org:8443".to_owned())
        );
        assert_eq!(
            normalize_endpoint(" http://127.0.0.1:9000 "),
            Some("http://127.0.0.1:9000".to_owned())
        );
        assert_eq!(normalize_endpoint("https://s3.example//"), None);
        assert_eq!(normalize_endpoint("https:///"), None);
    }

    #[test]
    fn region_and_bucket_must_be_plain_names() {
        assert!(invalid_key(&with("region = \"\""), "region"));
        assert!(invalid_key(&with("region = \"us east\""), "region"));
        assert!(invalid_key(&with("region = 3"), "region"));
        assert!(invalid_key(
            &S3Settings::from_table(&table(&VALID.replace("models", "a/b"))),
            "bucket"
        ));
    }

    #[test]
    fn path_style_must_be_a_boolean() {
        assert!(invalid_key(&with("path_style = \"yes\""), "path_style"));
        assert!(with("path_style = true").unwrap().path_style);
    }

    #[test]
    fn part_size_must_be_a_whole_number_from_five_to_1024() {
        assert!(invalid_key(&with("part_size_mib = 4"), "part_size_mib"));
        assert!(invalid_key(&with("part_size_mib = 1025"), "part_size_mib"));
        assert!(invalid_key(&with("part_size_mib = -5"), "part_size_mib"));
        assert!(invalid_key(
            &with("part_size_mib = \"32\""),
            "part_size_mib"
        ));
        assert!(invalid_key(&with("part_size_mib = 32.5"), "part_size_mib"));
        assert_eq!(with("part_size_mib = 5").unwrap().part_size_mib, 5);
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(matches!(
            with("bogus = 1"),
            Err(SettingsError::UnknownKey(key)) if key == "bogus"
        ));
    }

    #[test]
    fn inline_credentials_are_refused_and_never_echoed() {
        let text = "endpoint = \"https://s3.example\"\nbucket = \"b\"\n\
                    credentials = \"AKIAEXAMPLE:supersecret\"\n";
        let err = S3Settings::from_table(&table(text)).unwrap_err();
        assert!(matches!(
            err,
            SettingsError::Credentials(CredentialError::InvalidReference)
        ));
        let shown = err.to_string();
        assert!(!shown.contains("supersecret"));
        assert!(!shown.contains("AKIAEXAMPLE"));
    }

    #[test]
    fn credential_references_accept_env_names_and_absolute_files_only() {
        assert_eq!(
            parse_ref("env:KEY_1").unwrap(),
            CredentialRef::Env("KEY_1".into())
        );
        assert_eq!(
            parse_ref("file:/run/x").unwrap(),
            CredentialRef::File(PathBuf::from("/run/x"))
        );
        for bad in [
            "", "env:", "env:1KEY", "env:A B", "env:A:B", "env:A=B", "file:", "file:rel",
            "FILE:/x", "KEY",
        ] {
            assert!(
                matches!(parse_ref(bad), Err(CredentialError::InvalidReference)),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn pair_splits_at_the_first_colon_and_trims() {
        assert_eq!(
            parse_pair(" AK : SK:with:colons\n").unwrap(),
            ("AK".to_owned(), "SK:with:colons".to_owned())
        );
    }

    #[test]
    fn malformed_pairs_are_refused() {
        for bad in ["", "AK", ":SK", "AK:", " : ", "AK:  "] {
            assert!(
                matches!(parse_pair(bad), Err(CredentialError::Malformed)),
                "{bad:?}"
            );
        }
        assert_eq!(
            CredentialError::Malformed.to_string(),
            "credentials must hold ACCESS_KEY:SECRET_KEY with both parts non-empty"
        );
    }

    #[test]
    fn unset_environment_variable_is_named_without_a_value() {
        let name = "KIPU_TEST_UNSET_CREDENTIAL_7F3A";
        let err = CredentialRef::Env(name.to_owned()).load().unwrap_err();
        assert!(matches!(err, CredentialError::Missing(ref var) if var == name));
        assert!(err.to_string().contains(name));
    }

    #[test]
    fn credentials_file_is_read_and_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s3");
        fs::write(&path, "AKID:SECRET\n").unwrap();
        let pair = CredentialRef::File(path.clone()).load().unwrap();
        assert_eq!(pair, ("AKID".to_owned(), "SECRET".to_owned()));

        fs::write(&path, "AKID\n").unwrap();
        assert!(matches!(
            CredentialRef::File(path.clone()).load(),
            Err(CredentialError::Malformed)
        ));

        let missing = dir.path().join("absent");
        let err = CredentialRef::File(missing.clone()).load().unwrap_err();
        assert!(matches!(err, CredentialError::Read { ref path, .. } if *path == missing));
        assert!(err.to_string().contains("absent"));
    }
}
