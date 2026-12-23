// SPDX-License-Identifier: Apache-2.0
//! HTTP plumbing for the S3 backend: client settings, retries, error mapping and body streams.
//!
//! Errors never carry a URL, a key or a secret: transport errors go through `without_url()`
//! and server answers are reduced to the HTTP status and the S3 error code.

use std::io;
use std::time::Duration;

use bytes::Bytes;
use futures::StreamExt;
use reqwest::{RequestBuilder, Response, StatusCode};

use crate::{ByteStream, Result, StorageError};

/// Time allowed to establish a connection; streams have no total timeout.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Retries after the first attempt of a request that failed transiently.
const RETRIES: u32 = 3;

/// Waits before each retry, in milliseconds; the last one repeats for later retries.
const BACKOFF_MS: [u64; 2] = [200, 800];

/// Build the shared HTTP client: no redirects, a connect timeout, no total timeout.
pub(crate) fn build_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(transport)
}

/// Map a transport error to a backend error that holds no URL.
pub(crate) fn transport(err: reqwest::Error) -> StorageError {
    StorageError::Backend(err.without_url().to_string())
}

/// Send the request built by `build`, retrying failed connections, timeouts, 429 and 5xx. A kept
/// connection that the server closed in the meantime counts as a failed one.
///
/// Every request this backend makes carries its body in memory, so `build` can run again.
pub(crate) async fn send(build: impl Fn() -> RequestBuilder) -> Result<Response> {
    let mut retries = 0;
    loop {
        let outcome = build().send().await;
        if !is_transient(&outcome) || retries >= RETRIES {
            return outcome.map_err(transport);
        }
        tokio::time::sleep(backoff(retries)).await;
        retries += 1;
    }
}

/// Whether the request may succeed when it is sent again.
fn is_transient(outcome: &reqwest::Result<Response>) -> bool {
    match outcome {
        Ok(resp) => is_transient_status(resp.status()),
        Err(err) => err.is_connect() || err.is_timeout() || err.is_request(),
    }
}

/// Whether an answer is worth repeating: throttling or a server-side failure.
fn is_transient_status(status: StatusCode) -> bool {
    status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
}

/// Delay before retry number `retry` (counted from zero).
fn backoff(retry: u32) -> Duration {
    let index = (retry as usize).min(BACKOFF_MS.len() - 1);
    Duration::from_millis(BACKOFF_MS[index])
}

/// Error for an unexpected answer to `op`, with the HTTP status and the S3 error code only.
pub(crate) async fn backend_error(op: &str, resp: Response) -> StorageError {
    let status = resp.status().as_u16();
    let code = resp.text().await.ok().and_then(|body| error_code(&body));
    let message = match code {
        Some(code) => format!("{op} failed: HTTP {status} {code}"),
        None => format!("{op} failed: HTTP {status}"),
    };
    StorageError::Backend(message)
}

/// The text of the first `<Code>` element in an S3 XML body, if it is a plain error code.
pub(crate) fn error_code(body: &str) -> Option<String> {
    let start = body.find("<Code>")? + "<Code>".len();
    let end = start + body[start..].find("</Code>")?;
    let code = body[start..end].trim();
    let plain = !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric());
    plain.then(|| code.to_owned())
}

/// Stream a response body; transport failures become I/O errors without a URL.
pub(crate) fn body_stream(resp: Response) -> ByteStream {
    let chunks = resp.bytes_stream().map(|chunk: reqwest::Result<Bytes>| {
        chunk.map_err(|err| io::Error::other(err.without_url().to_string()))
    });
    Box::pin(chunks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_code_reads_the_s3_code_only() {
        let body = "<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>";
        assert_eq!(error_code(body).as_deref(), Some("NoSuchKey"));
        assert_eq!(
            error_code("<Error><Code> SignatureDoesNotMatch </Code></Error>").as_deref(),
            Some("SignatureDoesNotMatch")
        );
    }

    #[test]
    fn error_code_refuses_missing_empty_or_odd_codes() {
        assert_eq!(error_code("<Error></Error>"), None);
        assert_eq!(error_code("<Code></Code>"), None);
        assert_eq!(error_code("<Code>a/../secret</Code>"), None);
        assert_eq!(error_code("<Code>unclosed"), None);
    }

    #[test]
    fn only_throttling_and_server_failures_are_transient() {
        assert!(is_transient_status(StatusCode::TOO_MANY_REQUESTS));
        assert!(is_transient_status(StatusCode::BAD_GATEWAY));
        assert!(is_transient_status(StatusCode::SERVICE_UNAVAILABLE));
        assert!(!is_transient_status(StatusCode::NOT_FOUND));
        assert!(!is_transient_status(StatusCode::FORBIDDEN));
        assert!(!is_transient_status(StatusCode::PARTIAL_CONTENT));
    }

    #[test]
    fn backoff_waits_200_then_800_ms_and_then_keeps_800() {
        assert_eq!(backoff(0), Duration::from_millis(200));
        assert_eq!(backoff(1), Duration::from_millis(800));
        assert_eq!(backoff(2), Duration::from_millis(800));
    }

    #[test]
    fn client_builds_without_a_request() {
        assert!(build_client().is_ok());
    }
}
