// SPDX-License-Identifier: Apache-2.0
//! Argument parsing and configuration for the remote commands: `ns/name` and `ns/name@rev` specs,
//! the `config.toml` file, and the endpoint and token resolution order.
//!
//! Everything here is a pure function except [`load_config`], which reads one file. Clap has
//! already merged each flag with its environment variable, so the resolver only chooses between
//! that merged value and the configuration file.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

/// Branch used when a command does not name one.
pub(crate) const DEFAULT_BRANCH: &str = "main";
/// Text shown in place of a token wherever a value is printed.
const REDACTED: &str = "<redacted>";

/// A repository written `namespace/name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepoRef {
    /// Owning namespace.
    pub(crate) namespace: String,
    /// Repository name.
    pub(crate) name: String,
}

impl fmt::Display for RepoRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.namespace, self.name)
    }
}

/// A repository with an optional revision, written `namespace/name@revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    /// The repository.
    pub(crate) repo: RepoRef,
    /// The revision, when the argument named one.
    pub(crate) revision: Option<String>,
}

/// Why a repository or revision argument was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpecError {
    /// No `/` separates the namespace from the name.
    MissingSlash,
    /// The namespace or the name is empty.
    EmptyPart,
    /// The name contains another `/`.
    TooManySlashes,
    /// An `@` with nothing after it.
    EmptyRevision,
    /// A character a revision may not contain.
    BadRevisionChar(char),
    /// A revision where the argument takes none.
    UnexpectedRevision,
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingSlash => write!(f, "expected NAMESPACE/NAME"),
            Self::EmptyPart => write!(f, "the namespace and the name must both be non-empty"),
            Self::TooManySlashes => {
                write!(f, "expected exactly one '/' between namespace and name")
            }
            Self::EmptyRevision => write!(f, "the revision after '@' is empty"),
            Self::BadRevisionChar(c) => write!(f, "a revision cannot contain '{c}'"),
            Self::UnexpectedRevision => write!(f, "this argument takes no '@revision'"),
        }
    }
}

impl std::error::Error for SpecError {}

/// Parse `namespace/name`. Used where no revision is allowed.
pub(crate) fn parse_repo(text: &str) -> Result<RepoRef, SpecError> {
    if text.contains('@') {
        return Err(SpecError::UnexpectedRevision);
    }
    split_repo(text)
}

/// Parse `namespace/name` with an optional `@revision`. The split happens at the first `@`, so
/// the revision is everything after it and must not contain `@` or `/`.
pub(crate) fn parse_target(text: &str) -> Result<Target, SpecError> {
    let (repo_part, revision) = match text.split_once('@') {
        Some((repo, revision)) => (repo, Some(parse_revision(revision)?)),
        None => (text, None),
    };
    Ok(Target {
        repo: split_repo(repo_part)?,
        revision,
    })
}

fn split_repo(text: &str) -> Result<RepoRef, SpecError> {
    let (namespace, name) = text.split_once('/').ok_or(SpecError::MissingSlash)?;
    if name.contains('/') {
        return Err(SpecError::TooManySlashes);
    }
    if namespace.is_empty() || name.is_empty() {
        return Err(SpecError::EmptyPart);
    }
    Ok(RepoRef {
        namespace: namespace.to_owned(),
        name: name.to_owned(),
    })
}

fn parse_revision(text: &str) -> Result<String, SpecError> {
    if text.is_empty() {
        return Err(SpecError::EmptyRevision);
    }
    match text.chars().find(|c| matches!(c, '@' | '/')) {
        Some(bad) => Err(SpecError::BadRevisionChar(bad)),
        None => Ok(text.to_owned()),
    }
}

/// Values from the configuration file. Debug output never shows the token.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    /// Server address, the `endpoint` key.
    pub(crate) endpoint: Option<String>,
    /// Bearer token, the `token` key.
    pub(crate) token: Option<String>,
}

impl fmt::Debug for FileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileConfig")
            .field("endpoint", &self.endpoint)
            .field("token", &redacted(self.token.as_ref()))
            .finish()
    }
}

/// Stand-in for a secret: `Some` when a value is present, without showing it.
fn redacted(secret: Option<&String>) -> Option<&'static str> {
    secret.map(|_| REDACTED)
}

/// Parse the text of a configuration file. Errors give the line and never echo the text, so a
/// token on a broken line stays out of the message.
pub(crate) fn parse_config(text: &str) -> Result<FileConfig, String> {
    toml::from_str(text).map_err(|err| describe_toml_error(text, &err))
}

fn describe_toml_error(text: &str, err: &toml::de::Error) -> String {
    match err.span() {
        Some(span) => format!("line {}: {}", line_at(text, span.start), err.message()),
        None => err.message().to_owned(),
    }
}

/// The 1-based line that holds the byte `offset`.
fn line_at(text: &str, offset: usize) -> usize {
    text.get(..offset).unwrap_or(text).matches('\n').count() + 1
}

/// `$XDG_CONFIG_HOME/kipu/config.toml`, else `~/.config/kipu/config.toml`.
pub(crate) fn config_path() -> Option<PathBuf> {
    config_path_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// The rule behind [`config_path`], with the environment passed in. As the XDG specification
/// requires, a relative `XDG_CONFIG_HOME` is ignored.
pub(crate) fn config_path_from(xdg: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    absolute(xdg)
        .or_else(|| absolute(home).map(|base| base.join(".config")))
        .map(|base| base.join("kipu").join("config.toml"))
}

fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value
        .filter(|text| !text.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Read the configuration file when there is a path. A missing file counts as an empty one.
pub(crate) fn load_config(path: Option<&Path>) -> Result<FileConfig, String> {
    let Some(path) = path else {
        return Ok(FileConfig::default());
    };
    match std::fs::read_to_string(path) {
        Ok(text) => parse_config(&text).map_err(|reason| format!("{}: {reason}", path.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(FileConfig::default()),
        Err(err) => Err(format!("cannot read {}: {err}", path.display())),
    }
}

/// Where the remote commands connect and how they authenticate. Debug output redacts the token.
#[derive(Clone)]
pub(crate) struct Remote {
    /// Server address.
    pub(crate) endpoint: String,
    /// Bearer token, when one is configured.
    pub(crate) token: Option<String>,
}

impl fmt::Debug for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Remote")
            .field("endpoint", &self.endpoint)
            .field("token", &redacted(self.token.as_ref()))
            .finish()
    }
}

/// Choose the endpoint and token. `endpoint` and `token` hold the flag value, or the environment
/// value when the flag is absent, as clap merged them. The file fills what they leave out, and an
/// empty value counts as unset.
pub(crate) fn resolve_remote(
    endpoint: Option<String>,
    token: Option<String>,
    file: &FileConfig,
    file_path: Option<&Path>,
) -> Result<Remote, String> {
    let endpoint = non_empty(endpoint)
        .or_else(|| non_empty(file.endpoint.clone()))
        .ok_or_else(|| missing_endpoint(file_path))?;
    let token = non_empty(token).or_else(|| non_empty(file.token.clone()));
    Ok(Remote { endpoint, token })
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|text| !text.is_empty())
}

fn missing_endpoint(file_path: Option<&Path>) -> String {
    let location = file_path.map_or_else(
        || "the config file (HOME is not set)".to_owned(),
        |path| path.display().to_string(),
    );
    format!(
        "no server address: pass --endpoint, set KIPU_ENDPOINT, or add endpoint = \"https://...\" to {location}"
    )
}
