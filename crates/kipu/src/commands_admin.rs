// SPDX-License-Identifier: Apache-2.0
//! `kipu admin reset-password` and `kipu healthcheck`. The password is read from a file or
//! standard input, checked before it is read, and handed to `kipu-api`. The health check asks a
//! running server for `/healthz` and reports the answer in one line.

use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use kipu_api::config::Config;
use kipu_api::operator::{reset_password, ResetSummary};
use kipu_api::state::open_store;

/// Most bytes read from a password file. The longest password is 1024 bytes; anything past this
/// bound is refused as too large, so an oversized file is never read whole.
const PASSWORD_READ_LIMIT: u64 = 4096;
/// Owner-only check: any permission bit for group or others makes the file refused.
const OTHERS_MODE_BITS: u32 = 0o077;
/// Longest a health check may take, from connecting to the status line.
const HEALTH_LIMIT: Duration = Duration::from_secs(3);

/// `kipu admin reset-password`: set the password, end the sessions, and report what happened to
/// the API tokens. The password is never printed.
pub(crate) async fn reset_password_command(
    config_path: Option<&Path>,
    handle: &str,
    password_file: &Path,
    revoke_tokens: bool,
) -> Result<()> {
    let password = read_password(password_file)?;
    let config = Config::load(config_path).context("loading configuration")?;
    let store = open_store(&config).await?;
    let summary = reset_password(store.as_ref(), handle, &password, revoke_tokens)
        .await
        .map_err(|err| anyhow!("cannot reset the password: {err}"))?;
    report(handle, &summary);
    Ok(())
}

/// Print what the reset did, one sentence per fact.
fn report(handle: &str, summary: &ResetSummary) {
    println!(
        "Reset the password of {handle}. {} sessions ended.",
        summary.sessions_ended
    );
    if summary.tokens_revoked > 0 {
        println!("{} API tokens were deleted.", summary.tokens_revoked);
    }
    if summary.tokens_kept > 0 {
        println!(
            "{} API tokens were kept. Run the command again with --revoke-tokens to delete them.",
            summary.tokens_kept
        );
    }
    if summary.suspended {
        println!("The account is suspended and stays suspended.");
    }
}

/// Read the password from `source`: a file that only its owner can read, or standard input when
/// the source is `-`. The line ending is dropped, and the file must hold one line.
pub(crate) fn read_password(source: &Path) -> Result<String> {
    let text = if source == Path::new("-") {
        read_bounded(std::io::stdin().lock())?
    } else {
        read_bounded(open_owner_only(source)?)?
    };
    let line = text.trim_end_matches(['\r', '\n']);
    if line.contains(['\r', '\n']) {
        bail!("the password file must hold one line");
    }
    Ok(line.to_owned())
}

/// Read at most the limit, and refuse anything longer as too large.
fn read_bounded(reader: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    reader
        .take(PASSWORD_READ_LIMIT + 1)
        .read_to_end(&mut bytes)
        .context("cannot read the password")?;
    if bytes.len() as u64 > PASSWORD_READ_LIMIT {
        bail!("the password file is too large");
    }
    String::from_utf8(bytes).map_err(|_| anyhow!("the password is not valid UTF-8 text"))
}

/// Open a regular file that only its owner can read. A symbolic link is refused, and so is a file
/// that is swapped after the check, because the opened file must be the one that was checked.
fn open_owner_only(path: &Path) -> Result<File> {
    let link = fs::symlink_metadata(path)
        .with_context(|| format!("cannot read password file {}", path.display()))?;
    if !link.file_type().is_file() {
        bail!("the password file must be a regular file, not a link or a directory");
    }
    if link.mode() & OTHERS_MODE_BITS != 0 {
        bail!("the password file must not be readable by other users; set its mode to 600");
    }
    let file = File::open(path)
        .with_context(|| format!("cannot read password file {}", path.display()))?;
    let opened = file
        .metadata()
        .context("cannot inspect the password file")?;
    if opened.dev() != link.dev() || opened.ino() != link.ino() {
        bail!("the password file changed while it was being opened");
    }
    Ok(file)
}

/// `kipu healthcheck`: succeed when the server answers 200 on `/healthz`. Otherwise print one line
/// and exit with status 1. Without `--url`, the listen address of the configuration is asked.
pub(crate) async fn healthcheck(config_path: Option<&Path>, url: Option<&str>) -> Result<()> {
    let outcome = match url {
        Some(base) => probe(base).await,
        None => match Config::load(config_path) {
            Ok(config) => probe(&format!("http://{}", probe_address(config.server.listen))).await,
            Err(err) => {
                tracing::debug!(error = %err, "healthcheck: configuration failed");
                Err("the configuration cannot be read".to_owned())
            }
        },
    };
    match outcome {
        Ok(()) => Ok(()),
        Err(line) => {
            eprintln!("{line}");
            std::process::exit(1)
        }
    }
}

/// GET `/healthz` under `base` and succeed only on a 200. Redirects are not followed, a proxy
/// is not used, and the whole request has three seconds. The error is one sentence for people.
pub(crate) async fn probe(base: &str) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(HEALTH_LIMIT)
        .no_proxy()
        .build()
        .map_err(|err| {
            tracing::debug!(error = %err, "healthcheck: client could not be built");
            "the health check cannot start".to_owned()
        })?;
    let url = format!("{}/healthz", base.trim_end_matches('/'));
    let response = client.get(&url).send().await.map_err(|err| {
        tracing::debug!(error = %err, "healthcheck: request failed");
        if err.is_timeout() {
            format!(
                "the server did not answer within {} seconds",
                HEALTH_LIMIT.as_secs()
            )
        } else {
            "the server cannot be reached".to_owned()
        }
    })?;
    let status = response.status();
    if status == reqwest::StatusCode::OK {
        Ok(())
    } else {
        Err(format!(
            "the server answered with status {}",
            status.as_u16()
        ))
    }
}

/// The address a health check connects to for a listen address. An unspecified address (0.0.0.0
/// or ::) is replaced by the loopback address of the same family.
pub(crate) fn probe_address(listen: SocketAddr) -> SocketAddr {
    if !listen.ip().is_unspecified() {
        return listen;
    }
    let ip = if listen.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    SocketAddr::new(ip, listen.port())
}
