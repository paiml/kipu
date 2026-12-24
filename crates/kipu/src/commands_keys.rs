// SPDX-License-Identifier: Apache-2.0
//! Bodies of the signing key commands and of `sign`. A private key is read from its file and
//! never printed: only the public half, its fingerprint and the ids of keys reach the output.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use kipu_client::Client;
use kipu_core::signing::{PublicKey, SecretKey};
use kipu_core::wire_keys::{KeyInfo, KeyList, SignatureList};

use crate::cli::GlobalArgs;
use crate::cli_keys::{KeyCommand, SignArgs};
use crate::commands::{connect, remote_error};
use crate::output;
use crate::remote::{Target, DEFAULT_BRANCH};

/// Most bytes read from a key file.
const KEY_FILE_LIMIT: u64 = 8192;
/// Permission bits of a new private key file: the owner reads and writes.
const PRIVATE_MODE: u32 = 0o600;
/// Permission bits that let other accounts reach a file: group and others.
const SHARED_BITS: u32 = 0o077;

/// `kipu key`: create, register, list and revoke signing keys. Only `generate` works without a
/// server; the others connect with the global options.
pub(crate) async fn key(global: &GlobalArgs, command: KeyCommand) -> Result<()> {
    match command {
        KeyCommand::Generate { file } => generate_command(&file),
        KeyCommand::Add { file, name, org } => {
            let client = connect(global)?;
            add_command(&client, &file, &name, org.as_deref()).await
        }
        KeyCommand::List { org } => {
            let client = connect(global)?;
            list_command(&client, org.as_deref()).await
        }
        KeyCommand::Revoke { id, org } => {
            let client = connect(global)?;
            revoke_command(&client, &id, org.as_deref()).await
        }
    }
}

/// `kipu key generate`: write a new private key file and print the public half.
fn generate_command(path: &Path) -> Result<()> {
    let key = generate(path)?;
    println!("{}", generated_text(path, &key.public()));
    Ok(())
}

/// Create the private key file with a new random seed. An existing file is an error, never
/// overwritten, and a file that cannot be finished is removed again.
pub(crate) fn generate(path: &Path) -> Result<SecretKey> {
    let key = SecretKey::from_seed(&kipu_api::csrf::random_bytes());
    let mut file = create_private(path)?;
    let written = file
        .write_all(key.to_pem().as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(err) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err).with_context(|| format!("cannot write {}", path.display()));
    }
    Ok(key)
}

/// Open a new file for writing that only its owner may read or write.
fn create_private(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_MODE)
        .open(path)
        .with_context(|| {
            format!(
                "cannot create {}; an existing file is never overwritten",
                path.display()
            )
        })
}

/// The text after `kipu key generate`: where the file is, the fingerprint, the public key and the
/// command that registers it. The private key is not in it.
pub(crate) fn generated_text(path: &Path, public: &PublicKey) -> String {
    format!(
        "created {} (mode 0600)\nfingerprint: {}\npublic key: {}\nregister it with: kipu key add {} --name NAME",
        path.display(),
        public.fingerprint(),
        public.to_base64(),
        path.display()
    )
}

/// Read the private key of a file. A file that holds no private key is refused with its path.
pub(crate) fn read_secret(path: &Path) -> Result<SecretKey> {
    warn_if_shared(path);
    let text = read_key_text(path)?;
    SecretKey::parse(&text)
        .map_err(|err| anyhow!("{} holds no usable private key: {err}", path.display()))
}

/// The public half of a key file. The file may hold either half; a private key is reduced to its
/// public half here and nothing else of it leaves this function. 32 bare bytes are refused, since
/// they could be either half.
pub(crate) fn read_public(path: &Path) -> Result<PublicKey> {
    let text = read_key_text(path)?;
    let unusable = match PublicKey::parse(&text) {
        Ok(public) => return Ok(public),
        Err(err) => anyhow!("{} holds no usable key: {err}", path.display()),
    };
    if !text.contains("-----BEGIN ") {
        return Err(unusable);
    }
    let secret = SecretKey::parse(&text).map_err(|_| unusable)?;
    warn_if_shared(path);
    Ok(secret.public())
}

/// The text of a key file. No key is longer than the limit, so no more than that is read.
fn read_key_text(path: &Path) -> Result<String> {
    let mut text = String::new();
    File::open(path)
        .and_then(|file| file.take(KEY_FILE_LIMIT).read_to_string(&mut text))
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(text)
}

/// Warn when other accounts can read a file that holds a private key. The key still works.
fn warn_if_shared(path: &Path) {
    let Ok(metadata) = fs::metadata(path) else {
        return;
    };
    if metadata.permissions().mode() & SHARED_BITS != 0 {
        tracing::warn!(
            "{} is readable by other accounts; set its mode to 0600",
            path.display()
        );
    }
}

/// `kipu key add`: register the public half of a key file for the caller or an organization.
async fn add_command(client: &Client, file: &Path, name: &str, org: Option<&str>) -> Result<()> {
    let info = add(client, file, name, org).await?;
    println!("{}", added_text(&info));
    Ok(())
}

/// Send the public half of the key file to the server. Only that half is sent, whichever half the
/// file holds.
pub(crate) async fn add(
    client: &Client,
    file: &Path,
    name: &str,
    org: Option<&str>,
) -> Result<KeyInfo> {
    let public = read_public(file)?.to_base64();
    let added = match org {
        Some(org) => client.add_org_key(org, name, &public).await,
        None => client.add_key(name, &public).await,
    };
    added.map_err(remote_error)
}

/// The text after a key is registered: its label, id and fingerprint.
fn added_text(info: &KeyInfo) -> String {
    format!(
        "added key {} as {} ({})",
        info.name, info.id, info.fingerprint
    )
}

/// `kipu key list`: the keys of the caller or of an organization, revoked ones included.
async fn list_command(client: &Client, org: Option<&str>) -> Result<()> {
    let list = match org {
        Some(org) => client.list_org_keys(org).await,
        None => client.list_keys().await,
    }
    .map_err(remote_error)?;
    println!("{}", key_table(&list));
    Ok(())
}

/// One line per key: id, label, fingerprint, creation time and state. Without keys the table says
/// so in one line.
pub(crate) fn key_table(list: &KeyList) -> String {
    if list.keys.is_empty() {
        return "no signing keys".to_owned();
    }
    list.keys
        .iter()
        .map(key_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// The row of one key in `kipu key list`.
pub(crate) fn key_line(info: &KeyInfo) -> String {
    let state = match &info.revoked_at {
        Some(at) => format!("revoked {at}"),
        None => "active".to_owned(),
    };
    format!(
        "{}  {}  {}  created {}  {}",
        info.id, info.name, info.fingerprint, info.created_at, state
    )
}

/// `kipu key revoke`: stop the key from counting as valid.
async fn revoke_command(client: &Client, id: &str, org: Option<&str>) -> Result<()> {
    match org {
        Some(org) => client.revoke_org_key(org, id).await,
        None => client.revoke_key(id).await,
    }
    .map_err(remote_error)?;
    println!("revoked key {id}");
    Ok(())
}

/// `kipu sign`: sign a stored revision with the key of a file.
pub(crate) async fn sign(global: &GlobalArgs, args: SignArgs) -> Result<()> {
    let client = connect(global)?;
    let key = read_secret(&args.key)?;
    println!("{}", sign_text(&client, &args.target, &key).await?);
    Ok(())
}

/// Sign the revision that `target` names, and describe the signatures it has afterwards.
pub(crate) async fn sign_text(client: &Client, target: &Target, key: &SecretKey) -> Result<String> {
    let revision = target.revision.as_deref().unwrap_or(DEFAULT_BRANCH);
    let repo = &target.repo;
    let list = client
        .sign_revision(&repo.namespace, &repo.name, revision, key)
        .await
        .map_err(remote_error)?;
    Ok(signed_text(&list, &key.public()))
}

/// The line after a signature: the revision, the key's fingerprint and the signature count.
fn signed_text(list: &SignatureList, public: &PublicKey) -> String {
    format!(
        "signed {} with {}: the revision has {} signature(s)",
        output::short_revision(&list.revision),
        public.fingerprint(),
        list.signatures.len()
    )
}

/// The signing key that `push --sign-key` names, if one was given.
pub(crate) fn load_signing_key(path: Option<&Path>) -> Result<Option<Arc<SecretKey>>> {
    path.map(|path| read_secret(path).map(Arc::new)).transpose()
}
