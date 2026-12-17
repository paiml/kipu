// SPDX-License-Identifier: Apache-2.0
//! HTTP transport: one configured `reqwest` client, path and query encoding, and problem parsing.

use std::fmt;

use kipu_core::wire::{PROTOCOL_HEADER, PROTOCOL_VERSION};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION};
use reqwest::{RequestBuilder, Response};
use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::config::normalize_endpoint;
use crate::error::{ClientError, Result};

/// Everything except the RFC 3986 unreserved characters is escaped, `/` included.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
/// Longest body excerpt kept in a `Problem` when the body is not a problem document.
const MAX_DETAIL_CHARS: usize = 200;

/// A configured HTTP connection to one server.
pub(crate) struct Http {
    client: reqwest::Client,
    endpoint: String,
}

impl fmt::Debug for Http {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl Http {
    /// Build the client. Every request carries the protocol header, the bearer token (when set)
    /// and the user agent.
    pub(crate) fn new(endpoint: &str, token: Option<&str>) -> Result<Self> {
        let endpoint = normalize_endpoint(endpoint)?;
        let client = reqwest::Client::builder()
            .default_headers(default_headers(token)?)
            .user_agent(concat!("kipu-client/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| ClientError::Config(err.to_string()))?;
        Ok(Self { client, endpoint })
    }

    /// The full address of a server path such as `/api/v1/whoami`.
    pub(crate) fn url(&self, path: &str) -> String {
        format!("{}{path}", self.endpoint)
    }

    pub(crate) fn get(&self, path: &str) -> RequestBuilder {
        self.client.get(self.url(path))
    }

    pub(crate) fn post(&self, path: &str) -> RequestBuilder {
        self.client.post(self.url(path))
    }

    pub(crate) fn put(&self, path: &str) -> RequestBuilder {
        self.client.put(self.url(path))
    }

    pub(crate) fn patch(&self, path: &str) -> RequestBuilder {
        self.client.patch(self.url(path))
    }

    pub(crate) fn delete(&self, path: &str) -> RequestBuilder {
        self.client.delete(self.url(path))
    }

    /// Send a request and return the response when its status is a success.
    pub(crate) async fn send(&self, request: RequestBuilder) -> Result<Response> {
        check(request.send().await?).await
    }

    /// Send a request and decode a JSON body of the expected type.
    pub(crate) async fn json<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T> {
        let text = self.send(request).await?.text().await?;
        serde_json::from_str(&text)
            .map_err(|err| ClientError::Protocol(format!("unreadable JSON answer: {err}")))
    }
}

fn default_headers(token: Option<&str>) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    let protocol = HeaderValue::from_str(&PROTOCOL_VERSION.to_string())
        .map_err(|err| ClientError::Config(err.to_string()))?;
    headers.insert(HeaderName::from_static(PROTOCOL_HEADER), protocol);
    if let Some(token) = token {
        let mut value = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| {
            ClientError::Config("the token contains characters that cannot be sent".to_owned())
        })?;
        value.set_sensitive(true);
        headers.insert(AUTHORIZATION, value);
    }
    Ok(headers)
}

/// Pass a success through, and turn any other status into a `Problem`.
async fn check(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    Err(parse_problem(status.as_u16(), &body))
}

/// The body of an error answer, `application/problem+json` (RFC 9457 shape).
#[derive(Deserialize)]
struct ProblemBody {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    request_id: String,
}

/// Build a `Problem` from an error status and its body. A body that is not a problem document
/// keeps its first characters as the detail and has an empty slug.
pub(crate) fn parse_problem(status: u16, body: &str) -> ClientError {
    match serde_json::from_str::<ProblemBody>(body) {
        Ok(problem) => ClientError::Problem {
            status,
            slug: slug_of(&problem.kind),
            detail: problem.detail,
            request_id: problem.request_id,
        },
        Err(_) => ClientError::Problem {
            status,
            slug: String::new(),
            detail: body.chars().take(MAX_DETAIL_CHARS).collect(),
            request_id: String::new(),
        },
    }
}

/// The last path segment of a problem type URI.
pub(crate) fn slug_of(kind: &str) -> String {
    kind.rsplit('/').next().unwrap_or_default().to_owned()
}

/// Percent-encode one path segment or query value.
pub(crate) fn encode(value: &str) -> String {
    utf8_percent_encode(value, SEGMENT).to_string()
}

/// Percent-encode each `/`-separated segment of a repository path and keep the separators.
pub(crate) fn encode_path(path: &str) -> String {
    path.split('/').map(encode).collect::<Vec<_>>().join("/")
}

/// A query string such as `?limit=2&cursor=abc`, or the empty string when no pair has a value.
pub(crate) fn query(pairs: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter_map(|(key, value)| {
            value
                .as_ref()
                .map(|value| format!("{key}={}", encode(value)))
        })
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}
