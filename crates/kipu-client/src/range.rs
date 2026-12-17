// SPDX-License-Identifier: Apache-2.0
//! Ranged download of one file at a revision. The server must answer with exactly the span that
//! was asked for, named by its `Content-Range`, so a server that ignores `Range` is refused.

use reqwest::header::{CONTENT_RANGE, RANGE};
use reqwest::{Response, StatusCode};

use crate::api::Repo;
use crate::error::ClientError;
use crate::Client;

impl Client {
    /// Download bytes `start` through `end_inclusive`, both included, of one file at `revision`.
    /// The server must answer `206 Partial Content` with a `Content-Range` for exactly that span.
    // The signature is fixed by the contract: each argument names one part of the request.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_range(
        &self,
        namespace: &str,
        name: &str,
        revision: &str,
        path: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, ClientError> {
        if end_inclusive < start {
            return Err(ClientError::Config(format!(
                "the byte range {start}-{end_inclusive} ends before it starts"
            )));
        }
        let repo = Repo { namespace, name };
        let request = self
            .http
            .get(&repo.resolve(revision, path))
            .header(RANGE, format!("bytes={start}-{end_inclusive}"));
        let response = self.http.send(request).await?;
        check_answer(&response, start, end_inclusive)?;
        let bytes = response.bytes().await?;
        check_length(bytes.len(), start, end_inclusive)?;
        Ok(bytes.to_vec())
    }
}

/// Refuse anything but a `206` whose `Content-Range` names the requested span.
fn check_answer(response: &Response, start: u64, end: u64) -> Result<(), ClientError> {
    if response.status() != StatusCode::PARTIAL_CONTENT {
        return Err(ClientError::Protocol(format!(
            "the server answered {} to a range request, not 206",
            response.status().as_u16()
        )));
    }
    let header = response
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if parse_content_range(header) != Some((start, end)) {
        return Err(ClientError::Protocol(format!(
            "Content-Range {header:?} is not the requested bytes {start}-{end}"
        )));
    }
    Ok(())
}

/// The span `start..=end` holds `end - start + 1` bytes; any other body length is refused.
fn check_length(received: usize, start: u64, end: u64) -> Result<(), ClientError> {
    let received = u64::try_from(received).unwrap_or(u64::MAX);
    if received.checked_sub(1) != Some(end - start) {
        return Err(ClientError::Protocol(format!(
            "the range {start}-{end} arrived with {received} bytes"
        )));
    }
    Ok(())
}

/// The first and last byte of a `bytes first-last/total` header. The total is a number or `*`.
pub(crate) fn parse_content_range(text: &str) -> Option<(u64, u64)> {
    let spec = text.strip_prefix("bytes ")?;
    let (span, total) = spec.split_once('/')?;
    let (first, last) = span.split_once('-')?;
    if total != "*" {
        digits(total)?;
    }
    let (first, last) = (digits(first)?, digits(last)?);
    (first <= last).then_some((first, last))
}

/// A non-empty run of ASCII digits as a number.
fn digits(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}
