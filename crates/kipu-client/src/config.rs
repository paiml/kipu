// SPDX-License-Identifier: Apache-2.0
//! Client configuration, endpoint normalization and the default local cache location.

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::error::ClientError;

/// Text shown in place of the token wherever a configuration is printed.
pub(crate) const REDACTED: &str = "<redacted>";

/// Where the client talks to, how it authenticates and where it keeps downloaded blobs.
#[derive(Clone)]
pub struct ClientConfig {
    /// Base address of the server, for example `https://kipu.example.internal`.
    pub endpoint: String,
    /// Bearer token, sent on every request when set. It is never printed.
    pub token: Option<String>,
    /// Root of the local content-addressed blob cache.
    pub cache_dir: PathBuf,
}

impl fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token = self.token.as_ref().map(|_| REDACTED);
        f.debug_struct("ClientConfig")
            .field("endpoint", &self.endpoint)
            .field("token", &token)
            .field("cache_dir", &self.cache_dir)
            .finish()
    }
}

/// The cache directory: `$KIPU_CACHE_DIR`, else `$XDG_CACHE_HOME/kipu`, else `$HOME/.cache/kipu`.
///
/// The XDG and home values must be absolute, as the XDG base directory specification requires.
/// Without any of them the relative path `.cache/kipu` is used.
#[must_use]
pub fn default_cache_dir() -> PathBuf {
    cache_dir_from(
        std::env::var_os("KIPU_CACHE_DIR"),
        std::env::var_os("XDG_CACHE_HOME"),
        std::env::var_os("HOME"),
    )
}

/// The rule behind [`default_cache_dir`], with the environment passed in.
pub(crate) fn cache_dir_from(
    kipu: Option<OsString>,
    xdg: Option<OsString>,
    home: Option<OsString>,
) -> PathBuf {
    non_empty(kipu)
        .map(PathBuf::from)
        .or_else(|| absolute(xdg).map(|base| base.join("kipu")))
        .or_else(|| absolute(home).map(|base| base.join(".cache").join("kipu")))
        .unwrap_or_else(|| Path::new(".cache").join("kipu"))
}

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|text| !text.is_empty())
}

fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    non_empty(value)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Remove trailing slashes and require an http or https address with a host part.
pub(crate) fn normalize_endpoint(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim_end_matches('/');
    let host = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match host {
        Some(rest) if !rest.is_empty() => Ok(trimmed.to_owned()),
        _ => Err(ClientError::Config(format!(
            "endpoint {raw:?} must be an http:// or https:// address"
        ))),
    }
}
