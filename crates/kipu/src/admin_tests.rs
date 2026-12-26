// SPDX-License-Identifier: Apache-2.0
//! Tests for `kipu admin reset-password` and `kipu healthcheck`: the password file checks, the
//! reset against a database, and the health probe against small TCP servers that the test starts.

use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use kipu_api::config::Config;
use kipu_api::password::{hash_password, verify_password};
use kipu_api::state::open_store;
use kipu_meta::NewAccount;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::commands_admin::{probe, probe_address, read_password, reset_password_command};

const PASSWORD: &str = "correct horse battery";
const NEW_PASSWORD: &str = "a different long passphrase";
const OK: &str = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const FOUND: &str =
    "HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const BROKEN: &str =
    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// A password file in its own directory with the given contents and mode.
fn password_file(dir: &Path, text: &[u8], mode: u32) -> PathBuf {
    let path = dir.join("password");
    fs::write(&path, text).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn a_private_password_file_gives_its_first_line_without_the_line_ending() {
    let dir = TempDir::new().unwrap();
    let path = password_file(dir.path(), b"correct horse battery\r\n", 0o600);
    assert_eq!(read_password(&path).unwrap(), PASSWORD);
}

#[test]
fn a_password_file_readable_by_others_is_refused() {
    let dir = TempDir::new().unwrap();
    for mode in [0o640, 0o604, 0o644] {
        let path = password_file(dir.path(), PASSWORD.as_bytes(), mode);
        let err = read_password(&path).unwrap_err().to_string();
        assert!(
            err.contains("not be readable by other users"),
            "{mode:o}: {err}"
        );
    }
}

#[test]
fn a_symbolic_link_to_a_password_is_refused() {
    let dir = TempDir::new().unwrap();
    let target = password_file(dir.path(), PASSWORD.as_bytes(), 0o600);
    let link = dir.path().join("link");
    symlink(&target, &link).unwrap();
    let err = read_password(&link).unwrap_err().to_string();
    assert!(err.contains("regular file"), "{err}");
}

#[test]
fn a_directory_is_not_a_password_file() {
    let dir = TempDir::new().unwrap();
    assert!(read_password(dir.path()).is_err());
}

#[test]
fn a_file_with_two_lines_or_too_many_bytes_is_refused() {
    let dir = TempDir::new().unwrap();
    let two = password_file(dir.path(), b"one line\nsecond line\n", 0o600);
    assert!(read_password(&two)
        .unwrap_err()
        .to_string()
        .contains("one line"));
    let big = password_file(dir.path(), &vec![b'x'; 5000], 0o600);
    assert!(read_password(&big)
        .unwrap_err()
        .to_string()
        .contains("too large"));
}

#[test]
fn a_missing_password_file_is_refused_with_its_path() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("nothing-here");
    let err = read_password(&missing).unwrap_err().to_string();
    assert!(err.contains("cannot read password file"), "{err}");
}

#[test]
fn invalid_utf8_is_refused_without_echoing_the_bytes() {
    let dir = TempDir::new().unwrap();
    let path = password_file(dir.path(), &[0xff, 0xfe, b'a'], 0o600);
    let err = read_password(&path).unwrap_err().to_string();
    assert!(err.contains("UTF-8"));
    assert!(!err.contains('\u{fffd}'));
}

#[test]
fn an_unspecified_listen_address_is_probed_on_loopback() {
    let v4: SocketAddr = "0.0.0.0:8080".parse().unwrap();
    let v6: SocketAddr = "[::]:9090".parse().unwrap();
    assert_eq!(probe_address(v4).to_string(), "127.0.0.1:8080");
    assert_eq!(probe_address(v6).to_string(), "[::1]:9090");
    let concrete: SocketAddr = "10.1.2.3:7000".parse().unwrap();
    assert_eq!(probe_address(concrete), concrete);
}

/// Start a server that answers one connection with `response`, or holds it open when `stall`.
/// Returns the base address of the server.
async fn one_shot_server(response: &'static str, stall: bool) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        read_head(&mut socket).await;
        if stall {
            tokio::time::sleep(Duration::from_secs(10)).await;
            return;
        }
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.shutdown().await;
    });
    format!("http://{addr}")
}

/// Read until the blank line that ends a request head, or until the client stops.
async fn read_head(socket: &mut tokio::net::TcpStream) {
    let mut head = Vec::new();
    let mut buf = [0u8; 512];
    while !head.ends_with(b"\r\n\r\n") {
        match socket.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&buf[..n]),
        }
    }
}

#[tokio::test]
async fn a_200_on_healthz_is_healthy() {
    let base = one_shot_server(OK, false).await;
    assert_eq!(probe(&base).await, Ok(()));
    let base = one_shot_server(OK, false).await;
    assert_eq!(probe(&format!("{base}/")).await, Ok(()));
}

#[tokio::test]
async fn a_redirect_is_not_followed_and_is_unhealthy() {
    let base = one_shot_server(FOUND, false).await;
    assert_eq!(
        probe(&base).await,
        Err("the server answered with status 302".to_owned())
    );
}

#[tokio::test]
async fn a_server_error_is_unhealthy() {
    let base = one_shot_server(BROKEN, false).await;
    assert_eq!(
        probe(&base).await,
        Err("the server answered with status 500".to_owned())
    );
}

#[tokio::test]
async fn a_server_that_stalls_times_out_after_three_seconds() {
    let base = one_shot_server(OK, true).await;
    let started = std::time::Instant::now();
    let answer = probe(&base).await;
    assert_eq!(
        answer,
        Err("the server did not answer within 3 seconds".to_owned())
    );
    assert!(started.elapsed() < Duration::from_secs(6));
}

#[tokio::test]
async fn a_closed_port_is_unreachable() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    assert_eq!(
        probe(&format!("http://127.0.0.1:{port}")).await,
        Err("the server cannot be reached".to_owned())
    );
}

/// A configuration file whose database and blobs sit in `dir`.
fn write_config(dir: &Path) -> io::Result<PathBuf> {
    let path = dir.join("kipu.toml");
    fs::write(&path, format!("data_dir = {:?}\n", dir.join("data")))?;
    Ok(path)
}

#[tokio::test]
async fn reset_changes_the_password_of_a_stored_account() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path()).unwrap();
    let config = Config::load(Some(&config_path)).unwrap();
    {
        let store = open_store(&config).await.unwrap();
        store
            .create_account(NewAccount {
                handle: "ada".to_owned(),
                display_name: "Ada".to_owned(),
                email: "ada@example.invalid".to_owned(),
                password_hash: hash_password(PASSWORD).unwrap(),
                instance_admin: true,
            })
            .await
            .unwrap();
    }
    let file = password_file(dir.path(), NEW_PASSWORD.as_bytes(), 0o600);
    reset_password_command(Some(&config_path), "ada", &file, false)
        .await
        .unwrap();
    let store = open_store(&config).await.unwrap();
    let account = store.get_account_by_handle("ada").await.unwrap().unwrap();
    assert!(verify_password(NEW_PASSWORD, &account.password_hash));
    assert!(!verify_password(PASSWORD, &account.password_hash));
}

#[tokio::test]
async fn reset_for_an_unknown_account_fails_with_one_fixed_sentence() {
    let dir = TempDir::new().unwrap();
    let config_path = write_config(dir.path()).unwrap();
    let config = Config::load(Some(&config_path)).unwrap();
    drop(open_store(&config).await.unwrap());
    let file = password_file(dir.path(), NEW_PASSWORD.as_bytes(), 0o600);
    let err = reset_password_command(Some(&config_path), "nobody", &file, false)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("cannot reset the password: "), "{err}");
    assert!(!err.contains(NEW_PASSWORD));
}
