// SPDX-License-Identifier: Apache-2.0
//! Tests for the ranged download. The in-crate mock answers only open-ended ranges, so the
//! closed-range answers come from a small server defined here, and the mock covers refusals.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use kipu_core::manifest::Mode;
use tempfile::TempDir;
use tokio::net::TcpListener;

use crate::mock_fixtures::client;
use crate::mock_server::MockServer;
use crate::range::parse_content_range;
use crate::{Client, ClientConfig, ClientError};

/// How the test server answers a closed range.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// `206` with the right `Content-Range` and body.
    Honest,
    /// `200` with the whole file, as a server without range support does.
    IgnoreRange,
    /// `206` whose `Content-Range` names a later first byte than the body holds.
    WrongStart,
    /// `206` whose body is one byte shorter than its `Content-Range`.
    ShortBody,
}

/// The file served and how it is served.
struct Served {
    body: Vec<u8>,
    answer: Answer,
}

/// The `bytes=first-last` span of a request, when it has one.
fn requested_span(headers: &HeaderMap) -> Option<(usize, usize)> {
    let text = headers.get(header::RANGE)?.to_str().ok()?;
    let (first, last) = text.strip_prefix("bytes=")?.split_once('-')?;
    Some((first.parse().ok()?, last.parse().ok()?))
}

async fn serve_file(State(served): State<Arc<Served>>, headers: HeaderMap) -> Response {
    let whole = served.body.len();
    let span = requested_span(&headers).filter(|_| served.answer != Answer::IgnoreRange);
    let Some((start, end)) = span else {
        return (StatusCode::OK, served.body.clone()).into_response();
    };
    if start >= whole {
        return StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    }
    let last = end.min(whole - 1);
    let mut body = served.body[start..=last].to_vec();
    let shown_start = if served.answer == Answer::WrongStart {
        start + 1
    } else {
        start
    };
    if served.answer == Answer::ShortBody {
        body.pop();
    }
    let mut response = (StatusCode::PARTIAL_CONTENT, body).into_response();
    let range = format!("bytes {shown_start}-{last}/{whole}");
    if let Ok(value) = HeaderValue::from_str(&range) {
        response.headers_mut().insert(header::CONTENT_RANGE, value);
    }
    response
}

/// Start a server for `body` on a free localhost port and return its address.
async fn start_range_server(body: Vec<u8>, answer: Answer) -> String {
    let served = Arc::new(Served { body, answer });
    let app = Router::<Arc<Served>>::new()
        .fallback(serve_file)
        .with_state(served);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a localhost port");
    let endpoint = format!("http://{}", listener.local_addr().expect("local address"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    endpoint
}

/// A client for the test server at `endpoint`.
fn client_for(endpoint: String, cache: &TempDir) -> Client {
    Client::new(ClientConfig {
        endpoint,
        token: Some("kipu_test_token".to_owned()),
        cache_dir: cache.path().to_path_buf(),
    })
    .expect("a client")
}

/// The bytes 0, 1, ..., 99 as a file body.
fn numbered_body() -> Vec<u8> {
    (0..100).collect()
}

#[tokio::test]
async fn a_closed_range_returns_exactly_the_bytes_it_names() {
    let endpoint = start_range_server(numbered_body(), Answer::Honest).await;
    let cache = TempDir::new().unwrap();
    let bytes = client_for(endpoint, &cache)
        .download_range("alice", "model", "main", "a.bin", 10, 19)
        .await
        .unwrap();
    assert_eq!(bytes, (10..20).collect::<Vec<u8>>());
}

#[tokio::test]
async fn the_last_byte_alone_is_a_valid_range() {
    let endpoint = start_range_server(numbered_body(), Answer::Honest).await;
    let cache = TempDir::new().unwrap();
    let bytes = client_for(endpoint, &cache)
        .download_range("alice", "model", "main", "a.bin", 99, 99)
        .await
        .unwrap();
    assert_eq!(bytes, vec![99]);
}

#[tokio::test]
async fn a_range_past_the_end_is_refused_with_its_status() {
    let endpoint = start_range_server(numbered_body(), Answer::Honest).await;
    let cache = TempDir::new().unwrap();
    let err = client_for(endpoint, &cache)
        .download_range("alice", "model", "main", "a.bin", 200, 210)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::Problem { status: 416, .. }),
        "{err}"
    );
}

#[tokio::test]
async fn a_content_range_for_another_span_is_refused() {
    let endpoint = start_range_server(numbered_body(), Answer::WrongStart).await;
    let cache = TempDir::new().unwrap();
    let err = client_for(endpoint, &cache)
        .download_range("alice", "model", "main", "a.bin", 10, 19)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Protocol(_)), "{err}");
}

#[tokio::test]
async fn a_body_shorter_than_its_span_is_refused() {
    let endpoint = start_range_server(numbered_body(), Answer::ShortBody).await;
    let cache = TempDir::new().unwrap();
    let err = client_for(endpoint, &cache)
        .download_range("alice", "model", "main", "a.bin", 10, 19)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Protocol(_)), "{err}");
}

#[tokio::test]
async fn a_server_that_ignores_the_range_is_refused_by_the_mock() {
    let mock = MockServer::start().await;
    mock.seed_revision(&[("a.bin", b"0123456789", Mode::File)]);
    let cache = TempDir::new().unwrap();
    let err = client(&mock, cache.path())
        .download_range("alice", "model", "main", "a.bin", 2, 5)
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Protocol(_)), "{err}");
}

#[tokio::test]
async fn a_missing_file_is_the_usual_problem_and_sends_nothing_when_reversed() {
    let mock = MockServer::start().await;
    mock.seed_revision(&[("a.bin", b"0123456789", Mode::File)]);
    let cache = TempDir::new().unwrap();
    let missing = client(&mock, cache.path())
        .download_range("alice", "model", "main", "absent.bin", 0, 3)
        .await
        .unwrap_err();
    assert!(
        matches!(missing, ClientError::Problem { status: 404, .. }),
        "{missing}"
    );
    let reversed = client(&mock, cache.path())
        .download_range("alice", "model", "main", "a.bin", 5, 4)
        .await
        .unwrap_err();
    assert!(matches!(reversed, ClientError::Config(_)), "{reversed}");
    assert_eq!(mock.count(|_| true), 1, "only the missing-file request");
}

#[test]
fn content_range_names_its_first_and_last_byte() {
    assert_eq!(parse_content_range("bytes 0-9/100"), Some((0, 9)));
    assert_eq!(parse_content_range("bytes 5-5/*"), Some((5, 5)));
}

#[test]
fn malformed_content_range_values_are_not_accepted() {
    for text in [
        "",
        "items 0-9/100",
        "bytes 0-9",
        "bytes 0-9/",
        "bytes 0-9/abc",
        "bytes 9-0/100",
        "bytes a-9/100",
        "bytes -9/100",
        "bytes +1-9/100",
    ] {
        assert_eq!(parse_content_range(text), None, "{text:?}");
    }
}
