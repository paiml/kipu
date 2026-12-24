// SPDX-License-Identifier: Apache-2.0
//! A client of the compatibility layer for its tests: one request through the real router, and the
//! parts of the answer that the tests look at.

use axum::body::{to_bytes, Body};
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use kipu_core::Digest;
use serde_json::Value;

use crate::tests::{send, Fixture};

/// The answer of one request.
pub(crate) struct Reply {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    /// The body as JSON.
    pub(crate) fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    /// The value of a header that must be there.
    pub(crate) fn header(&self, name: &str) -> &str {
        self.headers[name].to_str().unwrap()
    }

    /// The error code of an error answer.
    pub(crate) fn code(&self) -> String {
        self.header("x-error-code").to_owned()
    }

    /// The `(code, message)` of an error answer, whose body and header must agree.
    pub(crate) fn error(&self) -> (String, String) {
        let message = self.header("x-error-message").to_owned();
        assert_eq!(self.json()["error"], message.as_str());
        (self.code(), message)
    }

    /// The headers without the request id, which is different for every answer.
    pub(crate) fn without_request_id(&self) -> HeaderMap {
        let mut headers = self.headers.clone();
        headers.remove("x-request-id");
        headers
    }
}

/// One request with an optional bearer token, extra headers and a body.
pub(crate) async fn hf(
    fx: &Fixture,
    method: Method,
    path: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
    body: &str,
) -> Reply {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let request = builder.body(Body::from(body.to_owned())).unwrap();
    let response = send(&fx.app, request).await;
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Reply {
        status,
        headers,
        body: body.to_vec(),
    }
}

/// A `GET` of `path`.
pub(crate) async fn get(fx: &Fixture, path: &str, token: Option<&str>) -> Reply {
    hf(fx, Method::GET, path, token, &[], "").await
}

/// The 40-digit commit id of a revision.
pub(crate) fn commit_of(revision: &Digest) -> String {
    revision.hex()[..40].to_owned()
}
