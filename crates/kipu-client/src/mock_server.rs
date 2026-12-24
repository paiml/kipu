// SPDX-License-Identifier: Apache-2.0
//! In-process axum server that implements the v1 API as the client sees it, for tests. It checks
//! the protocol headers on every request, keeps state in memory, and can be told to misbehave.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, USER_AGENT};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::Router;
use kipu_core::manifest::{Entry, Mode};
use kipu_core::wire::{CommitInfo, ModelSummary, PART_SIZE};
use kipu_core::Digest;
use serde_json::json;
use tokio::net::TcpListener;

use crate::mock_keys::{self, KeyState};
use crate::mock_lifecycle;
use crate::mock_orgs::{self, OrgState};
use crate::mock_routes;
use crate::mock_transfer;

/// The bearer token the mock accepts.
pub(crate) const TOKEN: &str = "kipu_test_token";
/// The timestamp the mock stamps on what it creates.
pub(crate) const NOW: &str = "2026-12-16T10:11:00Z";

/// Shared handle on the mock's state, cloned into every handler.
pub(crate) type Shared = Arc<Mutex<MockState>>;

/// Behaviors the tests switch on to make the server misbehave.
#[derive(Debug, Default, Clone)]
pub(crate) struct Faults {
    /// Size of every part but the last. Defaults to the protocol's 32 MiB.
    pub(crate) part_size: Option<u64>,
    /// Part answers 400 for this part number, every time.
    pub(crate) reject_part: Option<u32>,
    /// The next N part uploads answer 503.
    pub(crate) flaky_puts: u32,
    /// Commits answer 409 `ref-moved`, naming this digest as the current head.
    pub(crate) ref_moved_to: Option<Digest>,
    /// Completing an upload answers 422 `digest-mismatch`.
    pub(crate) bad_digest: bool,
    /// Downloads serve bytes with the first byte altered, under the honest digest.
    pub(crate) corrupt_downloads: bool,
    /// Part answers carry an `ETag` that is not the part's `BLAKE3`.
    pub(crate) bad_etag: bool,
}

/// An upload session for one blob, keyed by the blob's BLAKE3 digest.
#[derive(Debug, Clone)]
pub(crate) struct Session {
    pub(crate) size: u64,
    pub(crate) part_size: u64,
    pub(crate) parts: u32,
    pub(crate) stored: BTreeMap<u32, Vec<u8>>,
}

impl Session {
    pub(crate) fn new(size: u64, part_size: u64) -> Self {
        let parts = if size == 0 {
            1
        } else {
            size.div_ceil(part_size)
        };
        Self {
            size,
            part_size,
            parts: u32::try_from(parts).unwrap_or(u32::MAX),
            stored: BTreeMap::new(),
        }
    }

    /// The length part `number` must have.
    pub(crate) fn expected_len(&self, number: u32) -> u64 {
        let offset = (u64::from(number) - 1) * self.part_size;
        self.part_size.min(self.size - offset)
    }
}

/// Everything the mock remembers.
#[derive(Debug, Default)]
pub(crate) struct MockState {
    pub(crate) faults: Faults,
    pub(crate) account: String,
    pub(crate) models: BTreeMap<(String, String), ModelSummary>,
    /// Soft-deleted repositories, restorable by their owner until purged.
    pub(crate) deleted: BTreeMap<(String, String), ModelSummary>,
    /// Whether the mock account is an instance administrator.
    pub(crate) admin: bool,
    pub(crate) heads: BTreeMap<String, Digest>,
    pub(crate) trees: HashMap<Digest, Vec<Entry>>,
    pub(crate) commits: HashMap<Digest, CommitInfo>,
    pub(crate) blobs: HashMap<Digest, Vec<u8>>,
    pub(crate) sessions: HashMap<Digest, Session>,
    /// Organizations, members, invitations, teams and repository roles.
    pub(crate) orgs: OrgState,
    /// One `METHOD path?query` line per request, in arrival order.
    pub(crate) log: Vec<String>,
    /// How many requests carried a `Range` header.
    pub(crate) ranges: usize,
    /// Signing keys, signatures and the manifests of accepted commits.
    pub(crate) keys: KeyState,
}

impl MockState {
    /// The part size the mock hands out.
    pub(crate) fn part_size(&self) -> u64 {
        self.faults.part_size.unwrap_or(PART_SIZE)
    }
}

/// A running mock server.
pub(crate) struct MockServer {
    endpoint: String,
    state: Shared,
}

impl MockServer {
    /// Bind to a free port on localhost and serve until the test ends.
    pub(crate) async fn start() -> Self {
        let state: Shared = Arc::new(Mutex::new(MockState {
            account: kipu_core::EntityId::generate(kipu_core::IdKind::Account).to_string(),
            ..MockState::default()
        }));
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind a localhost port");
        let addr = listener.local_addr().expect("local address");
        let app = router(Arc::clone(&state));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            endpoint: format!("http://{addr}"),
            state,
        }
    }

    /// Base address, for `ClientConfig::endpoint`.
    pub(crate) fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Run `f` against the state.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut MockState) -> R) -> R {
        let mut guard = lock(&self.state);
        f(&mut guard)
    }

    /// How many logged requests satisfy `pred`.
    pub(crate) fn count(&self, pred: impl Fn(&str) -> bool) -> usize {
        self.with(|state| state.log.iter().filter(|line| pred(line)).count())
    }

    /// Commit `files` directly on `main`, as an earlier push would have. Returns the revision.
    pub(crate) fn seed_revision(&self, files: &[(&str, &[u8], Mode)]) -> Digest {
        self.with(|state| {
            let entries: Vec<Entry> = files
                .iter()
                .map(|(path, bytes, mode)| seed_entry(state, path, bytes, *mode))
                .collect();
            let revision = Digest::blake3_of(format!("seed-{}", state.trees.len()).as_bytes());
            let author = state.account.clone();
            state
                .commits
                .insert(revision, seed_commit(revision, author));
            state.trees.insert(revision, entries);
            state.heads.insert("refs/heads/main".to_owned(), revision);
            revision
        })
    }
}

fn seed_entry(state: &mut MockState, path: &str, bytes: &[u8], mode: Mode) -> Entry {
    let blake3 = Digest::blake3_of(bytes);
    state.blobs.insert(blake3, bytes.to_vec());
    Entry {
        path: path.to_owned(),
        blake3,
        sha256: Digest::sha256_of(bytes),
        size: bytes.len() as u64,
        mode,
    }
}

fn seed_commit(revision: Digest, author: String) -> CommitInfo {
    CommitInfo {
        revision,
        message: "seed".to_owned(),
        author,
        at: NOW.to_owned(),
        parents: Vec::new(),
    }
}

pub(crate) fn lock(shared: &Shared) -> MutexGuard<'_, MockState> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn router(state: Shared) -> Router {
    Router::new()
        .route("/api/v1/whoami", get(mock_routes::whoami))
        .route(
            "/api/v1/models/{ns}/{name}/tree/{revision}",
            get(mock_routes::tree),
        )
        .route(
            "/api/v1/models/{ns}/{name}/commits",
            get(mock_routes::commits),
        )
        .route(
            "/api/v1/models/{ns}/{name}/preupload",
            post(mock_transfer::preupload),
        )
        .route("/api/v1/models/{ns}/{name}/commit", post(mock_keys::commit))
        .route(
            "/api/v1/uploads/{id}/parts/{n}",
            put(mock_transfer::put_part),
        )
        .route(
            "/api/v1/uploads/{id}/complete",
            post(mock_transfer::complete),
        )
        .route(
            "/models/{ns}/{name}/resolve/{revision}/{*path}",
            get(mock_transfer::resolve),
        )
        .merge(model_routes())
        .merge(mock_orgs::routes())
        .merge(mock_keys::routes())
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            check_headers,
        ))
        .with_state(state)
}

/// The repository routes: creation, reads, references, visibility, deletion, restore and purge.
fn model_routes() -> Router<Shared> {
    Router::new()
        .route(
            "/api/v1/models",
            get(mock_routes::list_models).post(mock_routes::create_model),
        )
        .route(
            "/api/v1/models/{ns}/{name}",
            get(mock_routes::get_model)
                .patch(mock_lifecycle::patch_model)
                .delete(mock_lifecycle::delete_model),
        )
        .route(
            "/api/v1/models/{ns}/{name}/refs",
            get(mock_routes::refs).post(mock_lifecycle::create_ref),
        )
        .route(
            "/api/v1/models/{ns}/{name}/refs/{kind}/{*ref_name}",
            delete(mock_lifecycle::delete_ref),
        )
        .route(
            "/api/v1/models/{ns}/{name}/restore",
            post(mock_lifecycle::restore_model),
        )
        .route(
            "/api/v1/models/{ns}/{name}/purge",
            post(mock_lifecycle::purge),
        )
        .route(
            "/api/v1/deleted-models",
            get(mock_lifecycle::deleted_models),
        )
        .route(
            "/api/v1/admin/models/{ns}/{name}",
            delete(mock_lifecycle::hard_delete_model),
        )
}

/// Log every request, then reject those without the protocol header, the bearer token or the
/// client's user agent.
async fn check_headers(State(shared): State<Shared>, request: Request, next: Next) -> Response {
    let line = format!("{} {}", request.method(), request.uri());
    let headers = request.headers();
    let protocol = headers.get("kipu-protocol").and_then(|v| v.to_str().ok());
    let auth = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    let agent = headers.get(USER_AGENT).and_then(|v| v.to_str().ok());
    let bearer = format!("Bearer {TOKEN}");
    lock(&shared).log.push(line);
    if protocol != Some("1") {
        return problem(
            StatusCode::BAD_REQUEST,
            "invalid-request",
            "no protocol header",
        );
    }
    if auth != Some(bearer.as_str()) {
        return problem(StatusCode::UNAUTHORIZED, "unauthenticated", "bad token");
    }
    if !agent.is_some_and(|value| value.starts_with("kipu-client/")) {
        return problem(StatusCode::BAD_REQUEST, "invalid-request", "no user agent");
    }
    next.run(request).await
}

/// A problem-details answer with the given status and slug.
pub(crate) fn problem(status: StatusCode, slug: &str, detail: &str) -> Response {
    let body = json!({
        "type": format!("https://kipu.example.internal/problems/{slug}"),
        "title": slug,
        "status": status.as_u16(),
        "detail": detail,
        "request_id": "req_test",
    });
    let header = HeaderValue::from_static("application/problem+json");
    (
        status,
        [(axum::http::header::CONTENT_TYPE, header)],
        body.to_string(),
    )
        .into_response()
}
