// SPDX-License-Identifier: Apache-2.0
//! Security headers sent on every response, including errors and the setup gate's answers.

use axum::extract::Request;
use axum::http::{header, HeaderName, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;

/// Content Security Policy: nothing loads unless it comes from this origin, and no framing. Pages
/// may call this origin's API (`connect-src`), and `'wasm-unsafe-eval'` lets the browser compile
/// the uploader's WebAssembly module; it does not allow `eval` or inline script.
pub const CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
     style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; \
     form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Policy for SVG files such as the favicon, which carry an inline `<style>` block. Opened on
/// their own they would otherwise lose their colors. Nothing else is allowed, and `sandbox`
/// blocks scripts and forms if the file is ever navigated to.
pub const SVG_CONTENT_SECURITY_POLICY: &str =
    "default-src 'none'; style-src 'unsafe-inline'; sandbox";

const SVG_CONTENT_TYPE: &str = "image/svg+xml";

const HEADERS: [(HeaderName, &str); 2] = [
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "same-origin"),
];

/// The Content Security Policy that fits the response's content type.
fn policy_for(response: &Response) -> &'static str {
    let is_svg = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with(SVG_CONTENT_TYPE));
    if is_svg {
        SVG_CONTENT_SECURITY_POLICY
    } else {
        CONTENT_SECURITY_POLICY
    }
}

/// Middleware that adds the security headers to the response.
pub async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let policy = policy_for(&response);
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(policy),
    );
    for (name, value) in HEADERS {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_blocks_everything_by_default_and_forbids_framing() {
        assert!(CONTENT_SECURITY_POLICY.starts_with("default-src 'none'"));
        assert!(CONTENT_SECURITY_POLICY.contains("frame-ancestors 'none'"));
        assert!(CONTENT_SECURITY_POLICY.contains("script-src 'self'"));
        assert!(CONTENT_SECURITY_POLICY.contains("base-uri 'none'"));
    }

    fn response_typed(content_type: &str) -> Response {
        let mut response = Response::new(axum::body::Body::empty());
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_str(content_type).unwrap(),
        );
        response
    }

    #[test]
    fn svg_files_may_style_themselves_and_nothing_else() {
        let policy = policy_for(&response_typed("image/svg+xml"));
        assert_eq!(policy, SVG_CONTENT_SECURITY_POLICY);
        assert!(policy.starts_with("default-src 'none'"));
        assert!(policy.contains("sandbox") && !policy.contains("script-src"));
    }

    #[test]
    fn everything_else_keeps_the_strict_policy() {
        for content_type in [
            "text/html; charset=utf-8",
            "text/css",
            "application/problem+json",
        ] {
            let policy = policy_for(&response_typed(content_type));
            assert_eq!(policy, CONTENT_SECURITY_POLICY, "{content_type}");
            assert!(!policy.contains("unsafe-inline"));
        }
        assert_eq!(
            policy_for(&Response::new(axum::body::Body::empty())),
            CONTENT_SECURITY_POLICY
        );
    }

    #[test]
    fn header_table_has_nosniff_and_same_origin_referrer() {
        assert!(HEADERS.contains(&(header::X_CONTENT_TYPE_OPTIONS, "nosniff")));
        assert!(HEADERS.contains(&(header::REFERRER_POLICY, "same-origin")));
    }
}
