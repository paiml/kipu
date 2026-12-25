// SPDX-License-Identifier: Apache-2.0
//! Problem-details error responses.
//!
//! Every API error is a JSON object with `type`, `title`, `status`, `detail` and `request_id`,
//! served as `application/problem+json`. The type URL is `{base_url}/problems/{slug}`.

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use kipu_core::{EntityId, IdKind};
use serde_json::{json, Value};

/// Content type of every problem response.
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";

/// The problem types this build raises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProblemKind {
    /// Malformed body or parameters.
    InvalidRequest,
    /// Missing, expired or invalid credentials.
    Unauthenticated,
    /// Authenticated, but not allowed, or a request that failed a CSRF check.
    Forbidden,
    /// Missing, or hidden from the caller.
    NotFound,
    /// The instance has not finished first-run setup.
    SetupRequired,
    /// Too many requests in a short time, such as failed sign-in attempts. Carries `Retry-After`.
    RateLimited,
    /// An unexpected failure inside the server, such as a storage error.
    Internal,
    /// File bytes were requested from a View-only repository.
    ViewOnly,
    /// The reference points somewhere other than the expected head.
    RefMoved,
    /// A namespace, repository or reference name is already used.
    NameTaken,
    /// Another maintenance job is still running.
    JobRunning,
    /// Parts are missing when an upload is completed.
    UploadIncomplete,
    /// The bytes were permanently removed.
    Purged,
    /// A body or part exceeds a size limit.
    TooLarge,
    /// Uploaded bytes do not match the declared digest.
    DigestMismatch,
    /// The manifest is not canonical or fails validation.
    ManifestNotCanonical,
    /// The client speaks a protocol major version this server does not.
    UnsupportedProtocol,
    /// The organization takes only signed revisions on this branch or tag, and the revision is not
    /// signed by a key of its author or organization.
    SignatureRequired,
}

/// Every kind with the slug that ends its type URL and its fixed title.
const NAMES: [(ProblemKind, &str, &str); 18] = [
    (
        ProblemKind::InvalidRequest,
        "invalid-request",
        "Invalid request",
    ),
    (
        ProblemKind::Unauthenticated,
        "unauthenticated",
        "Unauthenticated",
    ),
    (ProblemKind::Forbidden, "forbidden", "Forbidden"),
    (ProblemKind::NotFound, "not-found", "Not found"),
    (
        ProblemKind::SetupRequired,
        "setup-required",
        "Setup required",
    ),
    (
        ProblemKind::RateLimited,
        "rate-limited",
        "Too many requests",
    ),
    (ProblemKind::Internal, "internal-error", "Internal error"),
    (ProblemKind::ViewOnly, "view-only", "View-only repository"),
    (ProblemKind::RefMoved, "ref-moved", "Reference moved"),
    (ProblemKind::NameTaken, "name-taken", "Name taken"),
    (ProblemKind::JobRunning, "job-running", "Job running"),
    (
        ProblemKind::UploadIncomplete,
        "upload-incomplete",
        "Upload incomplete",
    ),
    (ProblemKind::Purged, "purged", "Purged"),
    (ProblemKind::TooLarge, "too-large", "Too large"),
    (
        ProblemKind::DigestMismatch,
        "digest-mismatch",
        "Digest mismatch",
    ),
    (
        ProblemKind::ManifestNotCanonical,
        "manifest-not-canonical",
        "Manifest not canonical",
    ),
    (
        ProblemKind::UnsupportedProtocol,
        "unsupported-protocol",
        "Unsupported protocol version",
    ),
    (
        ProblemKind::SignatureRequired,
        "signature-required",
        "Signature required",
    ),
];

impl ProblemKind {
    /// Slug that ends the problem type URL.
    #[must_use]
    pub fn slug(self) -> &'static str {
        self.names().0
    }

    /// Short, fixed human-readable title.
    #[must_use]
    pub fn title(self) -> &'static str {
        self.names().1
    }

    /// The slug and the title. A test checks that the table holds every kind.
    fn names(self) -> (&'static str, &'static str) {
        NAMES
            .iter()
            .find(|(kind, _, _)| *kind == self)
            .map_or(("internal-error", "Internal error"), |(_, slug, title)| {
                (slug, title)
            })
    }

    /// HTTP status sent with this problem.
    #[must_use]
    pub fn status(self) -> StatusCode {
        match self {
            Self::InvalidRequest | Self::UnsupportedProtocol => StatusCode::BAD_REQUEST,
            Self::Unauthenticated => StatusCode::UNAUTHORIZED,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::SetupRequired => StatusCode::SERVICE_UNAVAILABLE,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Self::RefMoved | Self::NameTaken | Self::JobRunning | Self::UploadIncomplete => {
                StatusCode::CONFLICT
            }
            Self::Purged => StatusCode::GONE,
            Self::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::DigestMismatch | Self::ManifestNotCanonical => StatusCode::UNPROCESSABLE_ENTITY,
            Self::Forbidden | Self::ViewOnly | Self::SignatureRequired => StatusCode::FORBIDDEN,
        }
    }
}

/// One problem-details error, ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    kind: ProblemKind,
    detail: String,
    type_uri: String,
    request_id: String,
}

impl Problem {
    /// A new problem with a fresh `req_` request identifier. `base_url` is the public address
    /// of the instance; a trailing slash on it is ignored.
    #[must_use]
    pub fn new(base_url: &str, kind: ProblemKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            type_uri: format!(
                "{}/problems/{}",
                base_url.trim_end_matches('/'),
                kind.slug()
            ),
            request_id: EntityId::generate(IdKind::Request).to_string(),
        }
    }

    /// The kind of problem.
    #[must_use]
    pub fn kind(&self) -> ProblemKind {
        self.kind
    }

    /// The problem type URL.
    #[must_use]
    pub fn type_uri(&self) -> &str {
        &self.type_uri
    }

    /// The request identifier that this problem carries.
    #[must_use]
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// The problem-details JSON object.
    #[must_use]
    pub fn to_value(&self) -> Value {
        json!({
            "type": self.type_uri,
            "title": self.kind.title(),
            "status": self.kind.status().as_u16(),
            "detail": self.detail,
            "request_id": self.request_id,
        })
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let body = serde_json::to_vec(&self.to_value()).unwrap_or_default();
        (
            self.kind.status(),
            [(header::CONTENT_TYPE, PROBLEM_CONTENT_TYPE)],
            body,
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    const ALL: [ProblemKind; 7] = [
        ProblemKind::InvalidRequest,
        ProblemKind::Unauthenticated,
        ProblemKind::Forbidden,
        ProblemKind::NotFound,
        ProblemKind::SetupRequired,
        ProblemKind::RateLimited,
        ProblemKind::Internal,
    ];

    #[test]
    fn every_kind_has_the_documented_slug_and_status() {
        let table = [
            (ProblemKind::InvalidRequest, "invalid-request", 400),
            (ProblemKind::Unauthenticated, "unauthenticated", 401),
            (ProblemKind::Forbidden, "forbidden", 403),
            (ProblemKind::NotFound, "not-found", 404),
            (ProblemKind::SetupRequired, "setup-required", 503),
            (ProblemKind::RateLimited, "rate-limited", 429),
            (ProblemKind::Internal, "internal-error", 500),
            (ProblemKind::ViewOnly, "view-only", 403),
            (ProblemKind::RefMoved, "ref-moved", 409),
            (ProblemKind::NameTaken, "name-taken", 409),
            (ProblemKind::JobRunning, "job-running", 409),
            (ProblemKind::UploadIncomplete, "upload-incomplete", 409),
            (ProblemKind::Purged, "purged", 410),
            (ProblemKind::TooLarge, "too-large", 413),
            (ProblemKind::DigestMismatch, "digest-mismatch", 422),
            (
                ProblemKind::ManifestNotCanonical,
                "manifest-not-canonical",
                422,
            ),
            (
                ProblemKind::UnsupportedProtocol,
                "unsupported-protocol",
                400,
            ),
            (ProblemKind::SignatureRequired, "signature-required", 403),
        ];
        assert_eq!(table.len(), NAMES.len());
        for (kind, slug, status) in table {
            assert_eq!(kind.slug(), slug);
            assert_eq!(kind.status().as_u16(), status);
            assert_ne!(kind.title(), "");
        }
    }

    #[test]
    fn rate_limited_has_the_documented_title_and_status() {
        assert_eq!(ProblemKind::RateLimited.title(), "Too many requests");
        assert_eq!(
            ProblemKind::RateLimited.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        let problem = Problem::new("http://x", ProblemKind::RateLimited, "slow down");
        assert_eq!(problem.to_value()["type"], "http://x/problems/rate-limited");
        assert_eq!(problem.to_value()["status"], 429);
    }

    #[test]
    fn internal_has_a_500_status_and_fixed_title() {
        assert_eq!(ProblemKind::Internal.title(), "Internal error");
        assert_eq!(
            ProblemKind::Internal.status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn type_url_joins_base_url_and_slug_without_double_slash() {
        let problem = Problem::new("https://kipu.example.org/", ProblemKind::NotFound, "gone");
        assert_eq!(
            problem.type_uri(),
            "https://kipu.example.org/problems/not-found"
        );
    }

    #[test]
    fn json_body_has_the_five_fields() {
        let problem = Problem::new("http://127.0.0.1:8080", ProblemKind::Forbidden, "no");
        let value = problem.to_value();
        assert_eq!(value["type"], "http://127.0.0.1:8080/problems/forbidden");
        assert_eq!(value["title"], "Forbidden");
        assert_eq!(value["status"], 403);
        assert_eq!(value["detail"], "no");
        assert_eq!(value["request_id"], problem.request_id());
    }

    #[test]
    fn request_ids_are_unique_req_uuidv7_values() {
        let first = Problem::new("http://x", ProblemKind::NotFound, "a");
        let second = Problem::new("http://x", ProblemKind::NotFound, "b");
        assert_ne!(first.request_id(), second.request_id());
        let id = EntityId::parse_as(IdKind::Request, first.request_id()).unwrap();
        assert_eq!(id.uuid().get_version_num(), 7);
    }

    #[tokio::test]
    async fn response_has_status_and_problem_content_type() {
        for kind in ALL {
            let response = Problem::new("http://x", kind, "d").into_response();
            assert_eq!(response.status(), kind.status());
            assert_eq!(
                response.headers()[header::CONTENT_TYPE],
                PROBLEM_CONTENT_TYPE
            );
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["status"], kind.status().as_u16());
        }
    }

    #[test]
    fn detail_text_is_kept_verbatim_in_json() {
        let problem = Problem::new("http://x", ProblemKind::InvalidRequest, "<b>\"quoted\"</b>");
        assert_eq!(problem.to_value()["detail"], "<b>\"quoted\"</b>");
    }
}
