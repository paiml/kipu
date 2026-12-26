// SPDX-License-Identifier: Apache-2.0
//! Tests for the signing key commands: the argument grammar, the private key files, the text that
//! is printed, and whole runs of add, sign, push and revoke against an in-process server.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use kipu_client::{Client, ClientConfig, ClientError, PushOptions};
use kipu_core::signing::PublicKey;
use kipu_core::wire_keys::{KeyInfo, KeyList};
use tempfile::TempDir;

use crate::cli::{Cli, Command, RemoteCommand};
use crate::cli_keys::{KeyCommand, SignArgs};
use crate::commands::read_provenance;
use crate::commands_keys::{
    add, generate, generated_text, key_table, load_signing_key, read_public, read_secret, sign_text,
};
use crate::remote::{RepoRef, Target};
use crate::smoke_tests::live_server_with;

/// The account that the test server bootstraps; it owns the models and keys of these tests.
const ACCOUNT: &str = "ada";
/// Repository used by the push and sign tests.
const MODEL: &str = "keys-test";
/// Scopes of the token that registers keys, pushes and signs.
const SCOPES: [&str; 4] = [
    "models:admin",
    "models:write",
    "tokens:manage",
    "orgs:admin",
];

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(std::iter::once("kipu").chain(args.iter().copied()))
}

fn key_command(args: &[&str]) -> KeyCommand {
    match parse(args).unwrap().command {
        Command::Key(command) => command,
        other => panic!("expected kipu key, got {other:?}"),
    }
}

#[test]
fn key_generate_takes_a_file_and_needs_nothing_else() {
    assert!(matches!(
        key_command(&["key", "generate", "k.pem"]),
        KeyCommand::Generate { file } if file == Path::new("k.pem")
    ));
    assert!(parse(&["key", "generate"]).is_err());
}

#[test]
fn key_add_needs_a_file_and_a_name_and_takes_an_organization() {
    let KeyCommand::Add { file, name, org } =
        key_command(&["key", "add", "k.pem", "--name", "laptop", "--org", "acme"])
    else {
        panic!("expected key add");
    };
    assert_eq!(file, PathBuf::from("k.pem"));
    assert_eq!((name.as_str(), org.as_deref()), ("laptop", Some("acme")));
    assert!(parse(&["key", "add", "k.pem"]).is_err());
    assert!(parse(&["key", "add", "--name", "laptop"]).is_err());
}

#[test]
fn key_list_and_revoke_take_an_optional_organization() {
    assert!(matches!(
        key_command(&["key", "list"]),
        KeyCommand::List { org: None }
    ));
    assert!(matches!(
        key_command(&["key", "list", "--org", "acme"]),
        KeyCommand::List { org: Some(ref org) } if org == "acme"
    ));
    assert!(matches!(
        key_command(&["key", "revoke", "key_1"]),
        KeyCommand::Revoke { ref id, org: None } if id == "key_1"
    ));
    assert!(parse(&["key", "revoke"]).is_err());
}

#[test]
fn sign_takes_a_target_with_an_optional_revision_and_a_key_file() {
    let Command::Sign(SignArgs { target, key }) = parse(&["sign", "ada/bert@v1", "--key", "k.pem"])
        .unwrap()
        .command
    else {
        panic!("expected sign");
    };
    assert_eq!(target.repo.namespace, "ada");
    assert_eq!(target.repo.name, "bert");
    assert_eq!(target.revision.as_deref(), Some("v1"));
    assert_eq!(key, PathBuf::from("k.pem"));
    assert!(parse(&["sign", "ada/bert"]).is_err());
    assert!(parse(&["sign", "--key", "k.pem"]).is_err());
}

#[test]
fn push_takes_an_optional_sign_key() {
    let Command::Remote(RemoteCommand::Push(signed)) =
        parse(&["push", "--to", "ada/bert", "--sign-key", "k.pem"])
            .unwrap()
            .command
    else {
        panic!("expected push");
    };
    assert_eq!(signed.sign_key, Some(PathBuf::from("k.pem")));
    let Command::Remote(RemoteCommand::Push(plain)) =
        parse(&["push", "--to", "ada/bert"]).unwrap().command
    else {
        panic!("expected push");
    };
    assert_eq!(plain.sign_key, None);
}

#[test]
fn a_provenance_file_must_be_json() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("provenance.json");
    fs::write(&path, r#"{"builder": "ci"}"#).unwrap();
    assert_eq!(read_provenance(&path).unwrap()["builder"], "ci");
    fs::write(&path, "builder: ci").unwrap();
    let err = read_provenance(&path).unwrap_err().to_string();
    assert!(err.ends_with("provenance.json is not JSON"), "{err}");
}

#[test]
fn no_sign_key_file_loads_no_key() {
    assert!(load_signing_key(None).unwrap().is_none());
}

/// A new private key file in `dir` with the given name.
fn key_file(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

/// The base64 lines of a PEM file, without its header and footer.
fn pem_body_lines(path: &Path) -> Vec<String> {
    let pem = fs::read_to_string(path).unwrap();
    pem.lines()
        .filter(|line| !line.starts_with("-----"))
        .map(str::to_owned)
        .collect()
}

/// Fail when `text` holds the private key of `pem_file` in any form.
fn assert_no_private_text(text: &str, pem_file: &Path) {
    assert!(!text.contains("PRIVATE KEY"), "{text}");
    for line in pem_body_lines(pem_file) {
        assert!(!text.contains(&line), "{text}");
    }
}

#[test]
fn generate_writes_a_private_file_that_only_its_owner_can_use() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "signing.pem");
    generate(&path).unwrap();
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("-----BEGIN PRIVATE KEY-----"), "{text}");
}

#[test]
fn generate_never_overwrites_an_existing_file() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "signing.pem");
    fs::write(&path, "keep me").unwrap();
    assert!(generate(&path).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "keep me");
}

#[test]
fn each_generated_key_is_new() {
    let dir = TempDir::new().unwrap();
    let first = generate(&key_file(dir.path(), "a.pem")).unwrap();
    let second = generate(&key_file(dir.path(), "b.pem")).unwrap();
    assert_ne!(first.public(), second.public());
}

#[test]
fn the_generated_text_names_the_public_key_and_never_the_private_one() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "signing.pem");
    let key = generate(&path).unwrap();
    let public = key.public();
    let text = generated_text(&path, &public);
    assert!(text.contains(&public.fingerprint()), "{text}");
    assert!(text.contains(&public.to_base64()), "{text}");
    assert!(text.contains("kipu key add"), "{text}");
    assert_no_private_text(&text, &path);
}

#[test]
fn a_private_file_gives_only_its_public_half() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "signing.pem");
    let key = generate(&path).unwrap();
    let public = read_public(&path).unwrap();
    assert_eq!(public, key.public());
    let secret = read_secret(&path).unwrap();
    assert_eq!(secret.public(), public);
}

#[test]
fn a_public_key_pem_file_is_read_as_the_public_half() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "signing.pub");
    let public = generate(&key_file(dir.path(), "signing.pem"))
        .unwrap()
        .public();
    fs::write(&path, spki_pem(&public)).unwrap();
    assert_eq!(read_public(&path).unwrap(), public);
    assert!(read_secret(&path).is_err(), "a public file holds no secret");
}

/// The PEM file of a public key, as OpenSSL writes it.
fn spki_pem(public: &PublicKey) -> String {
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        public.to_base64()
    )
}

#[test]
fn the_printed_public_key_is_read_from_a_file() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "public.txt");
    let public = generate(&key_file(dir.path(), "signing.pem"))
        .unwrap()
        .public();
    fs::write(&path, format!("{}\n", public.to_base64())).unwrap();
    assert_eq!(read_public(&path).unwrap(), public);
}

#[test]
fn bare_bytes_are_refused_because_they_may_be_a_private_seed() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "bare.txt");
    let seed = "2a".repeat(32);
    fs::write(&path, &seed).unwrap();
    let err = read_public(&path).unwrap_err().to_string();
    assert!(err.contains("could be a private key"), "{err}");
    assert!(!err.contains(&seed), "{err}");
}

#[test]
fn a_file_with_no_key_is_refused_without_echoing_its_text() {
    let dir = TempDir::new().unwrap();
    let path = key_file(dir.path(), "junk.txt");
    let junk = "not a key at all";
    fs::write(&path, junk).unwrap();
    let err = read_public(&path).unwrap_err().to_string();
    assert!(err.contains("holds no usable key"), "{err}");
    assert!(!err.contains(junk), "{err}");
    assert!(read_secret(&path).is_err());
}

/// A key row for the list tests.
fn info(id: &str, revoked_at: Option<&str>) -> KeyInfo {
    KeyInfo {
        id: id.to_owned(),
        name: "laptop".to_owned(),
        alg: "ed25519".to_owned(),
        public_key: "AAAA".to_owned(),
        fingerprint: "SHA256:abc".to_owned(),
        created_at: "2026-12-01T10:00:00Z".to_owned(),
        revoked_at: revoked_at.map(str::to_owned),
    }
}

#[test]
fn key_list_shows_one_line_per_key_with_its_state() {
    let list = KeyList {
        keys: vec![
            info("key_a", None),
            info("key_b", Some("2026-12-02T09:00:00Z")),
        ],
    };
    let lines: Vec<String> = key_table(&list).lines().map(str::to_owned).collect();
    assert_eq!(
        lines,
        [
            "key_a  laptop  SHA256:abc  created 2026-12-01T10:00:00Z  active",
            "key_b  laptop  SHA256:abc  created 2026-12-01T10:00:00Z  revoked 2026-12-02T09:00:00Z",
        ]
    );
}

#[test]
fn an_empty_key_list_says_so_in_one_line() {
    assert_eq!(key_table(&KeyList { keys: Vec::new() }), "no signing keys");
}

/// A client for the in-process server, with its cache in `cache`.
fn client_for(endpoint: &str, token: &str, cache: &Path) -> Client {
    Client::new(ClientConfig {
        endpoint: endpoint.to_owned(),
        token: Some(token.to_owned()),
        cache_dir: cache.to_path_buf(),
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn add_sends_only_the_public_half_of_a_private_key_file() {
    let (dir, endpoint, token) = live_server_with(&SCOPES).await;
    let client = client_for(&endpoint, &token, &dir.path().join("cache"));
    let path = key_file(dir.path(), "laptop.pem");
    let key = generate(&path).unwrap();
    let info = add(&client, &path, "laptop", None).await.unwrap();
    assert_eq!(info.public_key, key.public().to_base64());
    assert_eq!(info.fingerprint, key.public().fingerprint());
    let listed = client.list_keys().await.unwrap();
    assert_no_private_text(&format!("{listed:?}"), &path);
    let again = add(&client, &path, "again", None).await;
    assert!(again.is_err(), "the same key cannot be registered twice");
}

#[tokio::test(flavor = "multi_thread")]
async fn add_with_an_organization_registers_the_key_for_it() {
    let (dir, endpoint, token) = live_server_with(&SCOPES).await;
    let client = client_for(&endpoint, &token, &dir.path().join("cache"));
    client.create_org("acme", None).await.unwrap();
    let path = key_file(dir.path(), "ci.pem");
    let key = generate(&path).unwrap();
    let info = add(&client, &path, "ci", Some("acme")).await.unwrap();
    let listed = client.list_org_keys("acme").await.unwrap();
    assert_eq!(listed.keys, [info]);
    assert_eq!(listed.keys[0].public_key, key.public().to_base64());
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_keys_stay_listed_with_their_state() {
    let (dir, endpoint, token) = live_server_with(&SCOPES).await;
    let client = client_for(&endpoint, &token, &dir.path().join("cache"));
    let path = key_file(dir.path(), "laptop.pem");
    generate(&path).unwrap();
    let info = add(&client, &path, "laptop", None).await.unwrap();
    client.revoke_key(&info.id).await.unwrap();
    let text = key_table(&client.list_keys().await.unwrap());
    assert!(text.contains(&format!("{}  laptop", info.id)), "{text}");
    assert!(text.contains("revoked "), "{text}");
    assert!(!text.contains("active"), "{text}");
}

/// Create the test repository for the account and register a new key for it. Returns the key file.
async fn registered_key(client: &Client, dir: &Path) -> PathBuf {
    client.create_model(ACCOUNT, MODEL, None).await.unwrap();
    let path = key_file(dir, "laptop.pem");
    generate(&path).unwrap();
    add(client, &path, "laptop", None).await.unwrap();
    path
}

/// A directory with one file whose content is `body`.
fn source_dir(root: &Path, body: &str) -> PathBuf {
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("weights.txt"), body).unwrap();
    source
}

#[tokio::test(flavor = "multi_thread")]
async fn push_with_a_registered_key_signs_the_revision_and_sign_adds_another() {
    let (dir, endpoint, token) = live_server_with(&SCOPES).await;
    let client = client_for(&endpoint, &token, &dir.path().join("cache"));
    let key_path = registered_key(&client, dir.path()).await;
    let source = source_dir(dir.path(), "v1");

    let signed = PushOptions {
        signing_key: load_signing_key(Some(&key_path)).unwrap(),
        message: "signed".to_owned(),
        ..PushOptions::default()
    };
    let report = client.push(ACCOUNT, MODEL, &source, &signed).await.unwrap();
    let stored = client
        .revision_signatures(ACCOUNT, MODEL, &report.revision.to_string())
        .await
        .unwrap();
    assert_eq!(stored.signatures.len(), 1);
    assert_eq!(stored.signatures[0].state, "verified");

    fs::write(source.join("weights.txt"), "v2").unwrap();
    let plain = PushOptions {
        message: "unsigned".to_owned(),
        ..PushOptions::default()
    };
    client.push(ACCOUNT, MODEL, &source, &plain).await.unwrap();
    let target = Target {
        repo: RepoRef {
            namespace: ACCOUNT.to_owned(),
            name: MODEL.to_owned(),
        },
        revision: None,
    };
    let key = read_secret(&key_path).unwrap();
    let text = sign_text(&client, &target, &key).await.unwrap();
    assert!(text.contains(&key.public().fingerprint()), "{text}");
    assert!(text.contains("the revision has 1 signature(s)"), "{text}");
    assert_no_private_text(&text, &key_path);
}

#[tokio::test(flavor = "multi_thread")]
async fn push_with_an_unregistered_key_is_refused_before_anything_is_uploaded() {
    let (dir, endpoint, token) = live_server_with(&SCOPES).await;
    let client = client_for(&endpoint, &token, &dir.path().join("cache"));
    client.create_model(ACCOUNT, MODEL, None).await.unwrap();
    let path = key_file(dir.path(), "stray.pem");
    let key = generate(&path).unwrap();
    let source = source_dir(dir.path(), "v1");
    let options = PushOptions {
        signing_key: Some(Arc::new(key)),
        ..PushOptions::default()
    };
    let err = client
        .push(ACCOUNT, MODEL, &source, &options)
        .await
        .err()
        .unwrap();
    assert!(matches!(err, ClientError::UnregisteredKey { .. }), "{err}");
    let tree = client.tree(ACCOUNT, MODEL, "main").await;
    assert!(tree.is_err(), "nothing was committed");
}
