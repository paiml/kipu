// SPDX-License-Identifier: Apache-2.0
//! Tests of the metrics: the scrape answers, what it counts, the text it writes, and the reuse of
//! instance totals.

use std::fs;
use std::sync::atomic::AtomicI64;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use kipu_meta::SystemStats;
use tempfile::TempDir;
use tokio::net::TcpListener;

use crate::config::BootstrapConfig;
use crate::metrics::{self, InFlight, Metrics, Sample, TOTALS_TTL};
use crate::state::AppState;
use crate::tests::{fixture, fixture_with_config, get, send, text_of, PASSWORD};

/// The request that asks for the scrape, with the method and path given.
fn request(method: &str, path: &str) -> axum::http::Request<axum::body::Body> {
    axum::http::Request::builder()
        .method(method)
        .uri(path)
        .body(axum::body::Body::empty())
        .unwrap()
}

/// The scrape router for `state`, as a test can call it without a socket.
fn scrape_app(state: &AppState) -> axum::Router {
    metrics::scrape_router(state.clone())
}

/// The text of a scrape of `state`, answered by the scrape router.
async fn scrape_text(state: &AppState) -> String {
    let response = send(&scrape_app(state), get("/metrics", None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    text_of(response).await
}

#[tokio::test]
async fn the_public_listener_has_no_metrics_route() {
    let dir = TempDir::new().unwrap();
    let password_file = dir.path().join("pw");
    fs::write(&password_file, PASSWORD).unwrap();
    let fixture = fixture_with_config(|config| {
        config.bootstrap = Some(BootstrapConfig {
            handle: "ada".to_owned(),
            password_file,
        });
    })
    .await;
    let response = send(&fixture.app, get("/metrics", None)).await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_scrape_answers_in_the_prometheus_text_format() {
    let fixture = fixture().await;
    let response = send(&scrape_app(&fixture.state), get("/metrics", None)).await;
    assert_eq!(response.status(), StatusCode::OK);
    let content_type = response
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    assert_eq!(content_type, "text/plain; version=0.0.4; charset=utf-8");
    let text = text_of(response).await;
    assert!(text.contains("# TYPE kipu_http_requests_total counter\n"));
    assert!(text.contains("# TYPE kipu_http_request_duration_seconds histogram\n"));
    assert!(text.contains(&format!(
        "kipu_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(text.contains("kipu_database_up 1\n"));
    assert!(text.contains("kipu_accounts 0\n"));
}

#[tokio::test]
async fn the_scrape_listener_answers_nothing_but_get_metrics() {
    let fixture = fixture().await;
    let app = scrape_app(&fixture.state);
    for (method, path) in [("POST", "/metrics"), ("GET", "/healthz"), ("GET", "/")] {
        let response = send(&app, request(method, path)).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[tokio::test]
async fn the_scrape_listener_serves_over_a_real_socket() {
    let fixture = fixture().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(metrics::serve(listener, fixture.state.clone()));
    let client = reqwest::Client::new();
    let base = format!("http://{address}");
    let answer = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(answer.status(), reqwest::StatusCode::OK);
    let refused = client.post(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(refused.status(), reqwest::StatusCode::NOT_FOUND);
    task.abort();
}

#[tokio::test]
async fn answered_requests_are_counted_by_method_and_status_class() {
    let fixture = fixture().await;
    let health = send(&fixture.app, get("/healthz", None)).await;
    assert_eq!(health.status(), StatusCode::OK);
    let _ = text_of(health).await;
    let _ = send(&fixture.app, get("/healthz", None)).await;
    let text = scrape_text(&fixture.state).await;
    assert!(text.contains("kipu_http_requests_total{method=\"GET\",status=\"2xx\"} 2\n"));
    assert!(text.contains("kipu_http_requests_total{method=\"GET\",status=\"4xx\"} 0\n"));
}

#[tokio::test]
async fn a_method_without_its_own_series_is_counted_as_other() {
    let fixture = fixture().await;
    let response = send(&fixture.app, request("OPTIONS", "/healthz")).await;
    let class = response.status().as_u16() / 100;
    let _ = text_of(response).await;
    let text = scrape_text(&fixture.state).await;
    assert!(text.contains(&format!(
        "kipu_http_requests_total{{method=\"OTHER\",status=\"{class}xx\"}} 1\n"
    )));
}

#[tokio::test]
async fn the_public_listener_is_counted_and_a_scrape_is_not() {
    let fixture = fixture().await;
    let request = axum::http::Request::builder().uri("/healthz");
    let health = request.body(axum::body::Body::empty()).unwrap();
    crate::tests::send(&fixture.app, health).await;
    let _ = scrape_text(&fixture.state).await;
    let text = scrape_text(&fixture.state).await;
    assert!(text.contains("kipu_http_requests_total{method=\"GET\",status=\"2xx\"} 1\n"));
}

#[test]
fn every_series_is_present_before_any_request() {
    let text = metrics::render(&Metrics::default(), None);
    assert!(text.contains("kipu_http_requests_total{method=\"OTHER\",status=\"5xx\"} 0\n"));
    assert!(text.contains("kipu_http_requests_total{method=\"HEAD\",status=\"3xx\"} 0\n"));
    assert!(text.contains("kipu_http_requests_in_flight 0\n"));
}

#[test]
fn statuses_outside_2xx_to_5xx_are_not_counted() {
    let metrics = Metrics::default();
    metrics.record(&Method::GET, StatusCode::CONTINUE, Duration::ZERO);
    let text = metrics::render(&metrics, None);
    assert!(text.contains("kipu_http_requests_total{method=\"GET\",status=\"2xx\"} 0\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_count 1\n"));
}

#[test]
fn the_method_and_class_are_placed_in_their_series() {
    let metrics = Metrics::default();
    metrics.record(&Method::PATCH, StatusCode::NO_CONTENT, Duration::ZERO);
    metrics.record(
        &Method::DELETE,
        StatusCode::INTERNAL_SERVER_ERROR,
        Duration::ZERO,
    );
    let text = metrics::render(&metrics, None);
    assert!(text.contains("kipu_http_requests_total{method=\"PATCH\",status=\"2xx\"} 1\n"));
    assert!(text.contains("kipu_http_requests_total{method=\"DELETE\",status=\"5xx\"} 1\n"));
}

#[test]
fn histogram_buckets_are_cumulative_and_end_at_inf() {
    let metrics = Metrics::default();
    metrics.observe(Duration::from_millis(1));
    metrics.observe(Duration::from_secs(2));
    metrics.observe(Duration::from_secs(60));
    let text = metrics::render(&metrics, None);
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"0.005\"} 1\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"1\"} 1\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"5\"} 2\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"30\"} 2\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_bucket{le=\"+Inf\"} 3\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_count 3\n"));
    assert!(text.contains("kipu_http_request_duration_seconds_sum 62.00"));
}

#[test]
fn the_in_flight_gauge_is_released_when_its_guard_is_dropped() {
    let gauge = AtomicI64::new(0);
    {
        let _guard = InFlight::enter(&gauge);
        assert_eq!(gauge.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
    assert_eq!(gauge.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[test]
fn without_totals_the_database_is_down_and_the_totals_are_left_out() {
    let text = metrics::render(&Metrics::default(), None);
    assert!(text.contains("kipu_database_up 0\n"));
    assert!(!text.contains("kipu_accounts"));
    assert!(!text.contains("kipu_models"));
    assert!(!text.contains("kipu_stored_bytes"));
}

#[test]
fn with_totals_the_gauges_show_them() {
    let totals = SystemStats {
        accounts: 3,
        models: 2,
        blob_bytes: 10,
        ..SystemStats::default()
    };
    let text = metrics::render(&Metrics::default(), Some(totals));
    assert!(text.contains("kipu_database_up 1\n"));
    assert!(text.contains("kipu_accounts 3\n"));
    assert!(text.contains("kipu_models 2\n"));
    assert!(text.contains("kipu_stored_bytes 10\n"));
}

#[test]
fn totals_are_reused_only_within_the_ttl() {
    let taken = std::time::Instant::now();
    let held = Sample {
        taken,
        totals: None,
    };
    assert!(metrics::is_fresh(&held, taken));
    let just_before = taken + TOTALS_TTL.checked_sub(Duration::from_millis(1)).unwrap();
    assert!(metrics::is_fresh(&held, just_before));
    assert!(!metrics::is_fresh(&held, taken + TOTALS_TTL));
}
