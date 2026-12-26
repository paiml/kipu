// SPDX-License-Identifier: Apache-2.0
//! Adversarial tests of the metrics listener and the series: paths and methods a caller picks,
//! the edges of the scrape route, and durations that sit on a bucket bound or past the last one.

use std::time::Duration;

use axum::http::{Method, StatusCode};

use crate::metrics::{self, Metrics};
use crate::tests::{fixture, send};

/// A request with the method and path given, and no body.
fn request(method: &str, path: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method(method)
        .uri(path)
        .body(axum::body::Body::empty())
        .unwrap()
}

#[tokio::test]
async fn the_scrape_route_refuses_trailing_slashes_double_slashes_and_head() {
    let fixture = fixture().await;
    let app = metrics::scrape_router(fixture.state.clone());
    for (method, path) in [
        ("GET", "/metrics/"),
        ("GET", "//metrics"),
        ("HEAD", "/metrics"),
        ("PUT", "/metrics"),
    ] {
        let response = send(&app, request(method, path)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[tokio::test]
async fn a_query_string_does_not_change_what_the_scrape_answers() {
    let fixture = fixture().await;
    let app = metrics::scrape_router(fixture.state.clone());
    let response = send(&app, request("GET", "/metrics?name=/models/secret")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = crate::tests::text_of(response).await;
    assert!(!body.contains("secret"));
}

#[test]
fn a_duration_on_a_bucket_bound_falls_into_that_bucket() {
    let metrics = Metrics::default();
    metrics.observe(Duration::from_millis(5));
    let text = metrics::render(&metrics, None);
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"0.005\"} 1\n"));
}

#[test]
fn a_duration_past_the_last_bound_is_counted_only_in_inf() {
    let metrics = Metrics::default();
    metrics.observe(Duration::from_secs(31));
    let text = metrics::render(&metrics, None);
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"30\"} 0\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"+Inf\"} 1\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_count 1\n"));
}

#[test]
fn an_unusual_method_name_is_never_written_into_a_label() {
    let metrics = Metrics::default();
    let odd = Method::from_bytes(b"PROPFIND").unwrap();
    metrics.record(&odd, StatusCode::OK, Duration::ZERO);
    let text = metrics::render(&metrics, None);
    assert!(!text.contains("PROPFIND"));
    assert!(text.contains("kipu_http_requests_total{method=\"OTHER\",status=\"2xx\"} 1\n"));
}
