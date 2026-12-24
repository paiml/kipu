// SPDX-License-Identifier: Apache-2.0
//! Prometheus metrics. Request counters, a latency histogram and an in-flight gauge are updated
//! with atomic counters on every request. Instance totals are read when Prometheus scrapes, at
//! most once per [`TOTALS_TTL`]. The scrape is served on its own listener, which only answers
//! `GET /metrics`.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use kipu_meta::SystemStats;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use crate::error::ServeError;
use crate::state::AppState;

/// Upper bounds, in seconds, of the request duration histogram. Slower requests fall into `+Inf`.
const BUCKETS: [f64; 7] = [0.005, 0.025, 0.1, 0.5, 1.0, 5.0, 30.0];
/// Methods with their own series. Every other method is counted as `OTHER`.
const METHODS: [&str; 7] = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OTHER"];
/// Status classes with their own series: `2xx` to `5xx`.
const CLASSES: [&str; 4] = ["2xx", "3xx", "4xx", "5xx"];
/// How long instance totals are reused before a scrape reads them again.
pub(crate) const TOTALS_TTL: Duration = Duration::from_secs(15);
/// How long a scrape waits for the database. A slower database counts as down.
const DATABASE_LIMIT: Duration = Duration::from_secs(5);
/// Content type of the Prometheus text format, version 0.0.4.
const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Counters and gauges shared by every request, kept in [`AppState`].
#[derive(Debug, Default)]
pub(crate) struct Metrics {
    /// Responses by method and status class, indexed as `[method][class]`.
    responses: [[AtomicU64; CLASSES.len()]; METHODS.len()],
    /// Requests whose duration fell into each bucket, not cumulative. The last entry is `+Inf`.
    buckets: [AtomicU64; BUCKETS.len() + 1],
    /// Number of durations recorded.
    duration_count: AtomicU64,
    /// Sum of the recorded durations, in microseconds.
    duration_micros: AtomicU64,
    /// Requests being answered right now.
    in_flight: AtomicI64,
    /// The last instance totals read, kept also when the read failed.
    totals: Mutex<Option<Sample>>,
}

/// Instance totals as read at `taken`. `None` means the database did not answer.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Sample {
    /// When the totals were read.
    pub(crate) taken: Instant,
    /// The totals, or `None` when the database did not answer.
    pub(crate) totals: Option<SystemStats>,
}

/// Holds one unit of the in-flight gauge for as long as it lives. Dropping it releases the unit,
/// so a request whose client went away is no longer counted.
pub(crate) struct InFlight<'a>(&'a AtomicI64);

impl<'a> InFlight<'a> {
    /// Count one more request in flight.
    pub(crate) fn enter(gauge: &'a AtomicI64) -> Self {
        gauge.fetch_add(1, Ordering::Relaxed);
        Self(gauge)
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Metrics {
    /// Count a response with `status` to `method`, and record how long it took.
    pub(crate) fn record(&self, method: &Method, status: StatusCode, elapsed: Duration) {
        if let Some(class) = status_class(status) {
            self.responses[method_index(method)][class].fetch_add(1, Ordering::Relaxed);
        }
        self.observe(elapsed);
    }

    /// Add one duration to the histogram.
    pub(crate) fn observe(&self, elapsed: Duration) {
        let seconds = elapsed.as_secs_f64();
        let bucket = BUCKETS
            .iter()
            .position(|&bound| seconds <= bound)
            .unwrap_or(BUCKETS.len());
        self.buckets[bucket].fetch_add(1, Ordering::Relaxed);
        self.duration_count.fetch_add(1, Ordering::Relaxed);
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.duration_micros.fetch_add(micros, Ordering::Relaxed);
    }
}

/// Index of the status class of `status` in [`CLASSES`]. Statuses outside `2xx` to `5xx` have no
/// series and are not counted.
fn status_class(status: StatusCode) -> Option<usize> {
    match status.as_u16() / 100 {
        class @ 2..=5 => Some(usize::from(class) - 2),
        _ => None,
    }
}

/// Index of `method` in [`METHODS`].
fn method_index(method: &Method) -> usize {
    match method.as_str() {
        "GET" => 0,
        "HEAD" => 1,
        "POST" => 2,
        "PUT" => 3,
        "PATCH" => 4,
        "DELETE" => 5,
        _ => 6,
    }
}

/// Middleware for the public listener: count the request that `next` answers, with its method,
/// the class of its status and the time to its response headers.
pub(crate) async fn count_requests(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let metrics = state.metrics.clone();
    let method = request.method().clone();
    let _in_flight = InFlight::enter(&metrics.in_flight);
    let started = Instant::now();
    let response = next.run(request).await;
    metrics.record(&method, response.status(), started.elapsed());
    response
}

/// Serve the scrape endpoint on `listener` until the process stops.
pub(crate) async fn serve(listener: TcpListener, state: AppState) -> Result<(), ServeError> {
    axum::serve(listener, scrape_router(state)).await?;
    Ok(())
}

/// The scrape listener: `GET /metrics` answers, and every other request gets 404.
pub(crate) fn scrape_router(state: AppState) -> Router {
    Router::new().fallback(scrape).with_state(state)
}

/// Answer `GET /metrics` with the text format, and 404 for anything else.
async fn scrape(State(state): State<AppState>, method: Method, uri: Uri) -> Response {
    if method != Method::GET || uri.path() != "/metrics" {
        return StatusCode::NOT_FOUND.into_response();
    }
    let totals = instance_totals(&state).await;
    let body = render(&state.metrics, totals);
    ([(header::CONTENT_TYPE, CONTENT_TYPE)], body).into_response()
}

/// The instance totals to show now. A value read less than [`TOTALS_TTL`] ago is reused, and a
/// failed read is reused the same way, so a database that is down is not asked on every scrape.
pub(crate) async fn instance_totals(state: &AppState) -> Option<SystemStats> {
    let mut sample = state.metrics.totals.lock().await;
    if let Some(held) = sample
        .as_ref()
        .filter(|held| is_fresh(held, Instant::now()))
    {
        return held.totals;
    }
    let totals = read_totals(state).await;
    *sample = Some(Sample {
        taken: Instant::now(),
        totals,
    });
    totals
}

/// Whether the totals in `held` were read less than [`TOTALS_TTL`] before `now`.
pub(crate) fn is_fresh(held: &Sample, now: Instant) -> bool {
    now.saturating_duration_since(held.taken) < TOTALS_TTL
}

/// Read the instance totals from the database, waiting at most [`DATABASE_LIMIT`]. A failure is
/// logged here, because the scrape itself still answers.
async fn read_totals(state: &AppState) -> Option<SystemStats> {
    match tokio::time::timeout(DATABASE_LIMIT, state.meta.system_stats()).await {
        Ok(Ok(totals)) => Some(totals),
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "metrics could not read the instance totals");
            None
        }
        Err(_) => {
            tracing::warn!("metrics: the database did not answer in time");
            None
        }
    }
}

/// The whole scrape in the Prometheus text format. Without totals, the database is reported as
/// down and the totals series are left out.
pub(crate) fn render(metrics: &Metrics, totals: Option<SystemStats>) -> String {
    let mut out = String::new();
    push_requests(&mut out, metrics);
    push_duration(&mut out, metrics);
    push_gauge(
        &mut out,
        "kipu_http_requests_in_flight",
        "Requests being answered right now.",
        &metrics.in_flight.load(Ordering::Relaxed).to_string(),
    );
    push_header(
        &mut out,
        "kipu_build_info",
        "Build information. The value is always 1.",
        "gauge",
    );
    let _ = writeln!(
        out,
        "kipu_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    push_totals(&mut out, totals);
    out
}

/// The request counter, with a series for every method and status class.
fn push_requests(out: &mut String, metrics: &Metrics) {
    out.push_str("# HELP kipu_http_requests_total Responses sent, by method and status class.\n");
    out.push_str("# TYPE kipu_http_requests_total counter\n");
    for (method, row) in METHODS.iter().zip(&metrics.responses) {
        for (class, count) in CLASSES.iter().zip(row) {
            let value = count.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "kipu_http_requests_total{{method=\"{method}\",status=\"{class}\"}} {value}"
            );
        }
    }
}

/// The latency histogram. Bucket counts are made cumulative, as the format requires.
fn push_duration(out: &mut String, metrics: &Metrics) {
    const NAME: &str = "kipu_http_request_duration_seconds";
    let _ = writeln!(
        out,
        "# HELP {NAME} Time from receiving a request to its response headers."
    );
    let _ = writeln!(out, "# TYPE {NAME} histogram");
    let mut running = 0_u64;
    for (bound, count) in BUCKETS.iter().zip(&metrics.buckets) {
        running += count.load(Ordering::Relaxed);
        let _ = writeln!(out, "{NAME}_bucket{{le=\"{bound}\"}} {running}");
    }
    running += metrics.buckets[BUCKETS.len()].load(Ordering::Relaxed);
    let _ = writeln!(out, "{NAME}_bucket{{le=\"+Inf\"}} {running}");
    let micros = metrics.duration_micros.load(Ordering::Relaxed);
    let sum = Duration::from_micros(micros).as_secs_f64();
    let _ = writeln!(out, "{NAME}_sum {sum}");
    let count = metrics.duration_count.load(Ordering::Relaxed);
    let _ = writeln!(out, "{NAME}_count {count}");
}

/// The database status and the instance totals.
fn push_totals(out: &mut String, totals: Option<SystemStats>) {
    let up = if totals.is_some() { "1" } else { "0" };
    push_gauge(
        out,
        "kipu_database_up",
        "1 when the metadata database answers, 0 when it does not.",
        up,
    );
    let Some(totals) = totals else {
        return;
    };
    push_gauge(
        out,
        "kipu_accounts",
        "Accounts of every state.",
        &totals.accounts.to_string(),
    );
    push_gauge(
        out,
        "kipu_models",
        "Models that are not deleted.",
        &totals.models.to_string(),
    );
    push_gauge(
        out,
        "kipu_stored_bytes",
        "Bytes of the stored files, counted once however many models hold them.",
        &totals.blob_bytes.to_string(),
    );
}

/// The help line and type line of one metric.
fn push_header(out: &mut String, name: &str, help: &str, kind: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// One gauge without labels: its help line, type line and value.
fn push_gauge(out: &mut String, name: &str, help: &str, value: &str) {
    push_header(out, name, help, "gauge");
    let _ = writeln!(out, "{name} {value}");
}
