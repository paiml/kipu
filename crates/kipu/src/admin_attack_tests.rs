// SPDX-License-Identifier: Apache-2.0
//! Adversarial tests of `kipu admin reset-password` and `kipu healthcheck`: a named pipe as the
//! password file, a file at the size limit, a carriage return inside the line, a read-only owner
//! file, and a server that trickles its status line so that only the total limit can end the check.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::commands_admin::{probe, read_password};

/// Longest a password read may take before the test calls it a hang.
const READ_PATIENCE: Duration = Duration::from_secs(5);

#[test]
fn a_named_pipe_is_refused_without_blocking_on_it() {
    let dir = TempDir::new().unwrap();
    let pipe = dir.path().join("pipe");
    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let _ = sender.send(read_password(&pipe).map_err(|err| err.to_string()));
    });
    let answer = receiver
        .recv_timeout(READ_PATIENCE)
        .expect("reading a named pipe must not block");
    let err = answer.unwrap_err();
    assert!(err.contains("regular file"), "{err}");
}

#[test]
fn a_file_of_exactly_the_read_limit_is_read_whole() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("password");
    fs::write(&path, vec![b'x'; 4096]).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(read_password(&path).unwrap().len(), 4096);
    fs::write(&path, vec![b'x'; 4097]).unwrap();
    let err = read_password(&path).unwrap_err().to_string();
    assert!(err.contains("too large"), "{err}");
}

#[test]
fn a_carriage_return_inside_the_line_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("password");
    fs::write(&path, b"one\rtwo\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let err = read_password(&path).unwrap_err().to_string();
    assert!(err.contains("one line"), "{err}");
}

#[test]
fn a_read_only_file_for_its_owner_is_accepted() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("password");
    fs::write(&path, b"correct horse battery\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(read_password(&path).unwrap(), "correct horse battery");
}

/// A server that answers the status line one byte at a time, far more slowly than the limit.
/// Returns the base address.
async fn trickling_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((mut socket, _)) = listener.accept().await else {
            return;
        };
        let mut request = [0u8; 512];
        let _ = socket.read(&mut request).await;
        for byte in b"HTTP/1.1 200 OK\r\n" {
            if socket.write_all(&[*byte]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn a_server_that_trickles_its_status_line_is_cut_off_at_the_limit() {
    let base = trickling_server().await;
    let started = Instant::now();
    let answer = probe(&base).await;
    assert_eq!(
        answer,
        Err("the server did not answer within 3 seconds".to_owned())
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}
