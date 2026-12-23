// SPDX-License-Identifier: Apache-2.0
//! Shared application state, the setup gate flag, and the startup sequence that prepares them.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError};

use kipu_core::card::CardMeta;
use kipu_core::Digest;
use kipu_meta::{MetadataStore, Repo, SqliteStore};
use kipu_storage::BlobStore;
use tokio::sync::{Mutex, MutexGuard};

use crate::blob_locks::BlobLocks;
use crate::blob_stores::BlobStores;
use crate::config::Config;
use crate::csrf::constant_eq;
use crate::error::ServeError;
use crate::repo_auth::Refusal;
use crate::setup::{self, PreparedToken};
use crate::throttle::LoginThrottle;

/// State shared by every request handler.
#[derive(Clone)]
pub struct AppState {
    /// Control-plane storage: accounts, settings, repositories and audit.
    pub meta: Arc<dyn MetadataStore>,
    /// The configured blob backends. Use [`AppState::blobs_of`] to reach a repository's backend.
    pub blobs: Arc<BlobStores>,
    /// Held while the bytes and the row of one blob change together.
    pub blob_locks: Arc<BlobLocks>,
    /// Validated configuration.
    pub config: Arc<Config>,
    /// Runtime state directory, also recorded in `config`.
    pub data_dir: PathBuf,
    /// First-run setup: the one-time token and the completion flag.
    pub setup: Arc<SetupGate>,
    /// Failed sign-in attempts per handle, counted in memory.
    pub throttle: Arc<LoginThrottle>,
    /// Card metadata of recently listed revisions, so the Models view reads each card once.
    pub card_meta: Arc<CardMetaCache>,
}

impl AppState {
    /// Open the stores, migrate the database, run the configured bootstrap or create the setup
    /// token, and return the state the router needs.
    pub async fn open(config: Config) -> Result<Self, ServeError> {
        fs::create_dir_all(&config.data_dir)?;
        let meta: Arc<dyn MetadataStore> = Arc::new(open_sqlite(&config).await?);
        let blobs = Arc::new(BlobStores::open(&config)?);
        let token = startup_setup(meta.as_ref(), &config).await?;
        sweep_sessions(meta.as_ref()).await;
        end_interrupted_jobs(meta.as_ref()).await;
        Ok(Self {
            data_dir: config.data_dir.clone(),
            config: Arc::new(config),
            meta,
            blobs,
            blob_locks: Arc::new(BlobLocks::default()),
            setup: Arc::new(SetupGate::new(token)),
            throttle: Arc::new(LoginThrottle::new()),
            card_meta: Arc::new(CardMetaCache::default()),
        })
    }
}

impl AppState {
    /// The blob backend that holds the files of `repo`. A repository bound to a backend that the
    /// configuration does not name is logged and answered as an internal error.
    pub(crate) fn blobs_of(&self, repo: &Repo) -> Result<&Arc<dyn BlobStore>, Refusal> {
        self.blobs.get(&repo.storage_backend).ok_or_else(|| {
            tracing::error!(
                namespace = %repo.namespace,
                name = %repo.name,
                backend = %repo.storage_backend,
                "repository uses a storage backend that the configuration does not define"
            );
            Refusal::internal()
        })
    }
}

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState")
            .field("data_dir", &self.data_dir)
            .field("setup", &self.setup)
            .finish_non_exhaustive()
    }
}

/// Most revisions whose card metadata is kept; the whole cache is dropped when it is reached.
const CARD_META_CAPACITY: usize = 4096;

/// Parsed card metadata by revision. A revision never changes, so an entry is never stale; the
/// bound only keeps memory in check on an instance with very many models.
#[derive(Default)]
pub struct CardMetaCache {
    entries: std::sync::Mutex<HashMap<Digest, Arc<CardMeta>>>,
}

impl fmt::Debug for CardMetaCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CardMetaCache")
            .field("revisions", &self.len())
            .finish()
    }
}

impl CardMetaCache {
    /// The metadata kept for `revision`.
    #[must_use]
    pub fn get(&self, revision: &Digest) -> Option<Arc<CardMeta>> {
        let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.get(revision).cloned()
    }

    /// Keep `meta` for `revision`.
    pub fn put(&self, revision: Digest, meta: Arc<CardMeta>) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.len() >= CARD_META_CAPACITY {
            entries.clear();
        }
        entries.insert(revision, meta);
    }

    /// Revisions kept.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether nothing is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Setup state shared by the gate, the unlock flow and the setup handler.
pub struct SetupGate {
    token: Option<String>,
    complete: AtomicBool,
    serial: Mutex<()>,
}

impl SetupGate {
    /// A gate that is complete exactly when there is no token to unlock with.
    #[must_use]
    pub fn new(token: Option<String>) -> Self {
        let complete = token.is_none();
        Self {
            token,
            complete: AtomicBool::new(complete),
            serial: Mutex::new(()),
        }
    }

    /// Whether first-run setup has finished.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.complete.load(Ordering::Acquire)
    }

    /// Record that setup has finished; the gate then lets every route through.
    pub fn mark_complete(&self) {
        self.complete.store(true, Ordering::Release);
    }

    /// Whether `given` is the setup token, compared in constant time.
    #[must_use]
    pub fn token_matches(&self, given: Option<&str>) -> bool {
        match (self.token.as_deref(), given) {
            (Some(expected), Some(given)) => constant_eq(expected, given),
            _ => false,
        }
    }

    /// Hold this guard while completing setup, so two submissions cannot both succeed.
    pub async fn serialize(&self) -> MutexGuard<'_, ()> {
        self.serial.lock().await
    }
}

impl fmt::Debug for SetupGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetupGate")
            .field("complete", &self.is_complete())
            .finish_non_exhaustive()
    }
}

/// Open the SQLite database named in the configuration and migrate it. The parent directory is
/// created first, because SQLite creates the file but not its folders.
pub async fn open_sqlite(config: &Config) -> Result<SqliteStore, ServeError> {
    if let Some(parent) = config
        .database_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let store = SqliteStore::open(&config.database_path).await?;
    store.migrate().await?;
    Ok(store)
}

/// Run first-run startup. Returns the setup token while setup is still pending, or `None` once
/// it is complete (either already, or by the configured bootstrap that runs here).
async fn startup_setup(
    meta: &dyn MetadataStore,
    config: &Config,
) -> Result<Option<String>, ServeError> {
    if meta.is_setup_complete().await? {
        return Ok(None);
    }
    if let Some(bootstrap) = &config.bootstrap {
        setup::bootstrap_admin(meta, config, &bootstrap.handle, &bootstrap.password_file).await?;
        tracing::info!(handle = %bootstrap.handle, "administrator created from configuration; setup complete");
        return Ok(None);
    }
    let prepared = setup::prepare_token(&config.data_dir)?;
    log_token(&prepared, &config.data_dir);
    Ok(Some(prepared.into_value()))
}

/// Log the setup token once, at warn level, with the path of its file.
fn log_token(prepared: &PreparedToken, data_dir: &Path) {
    let path = setup::token_path(data_dir);
    match prepared {
        PreparedToken::Created(token) => tracing::warn!(
            token = %token,
            path = %path.display(),
            "first-run setup token written; enter it on /unlock to begin setup"
        ),
        PreparedToken::Existing(_) => tracing::warn!(
            path = %path.display(),
            "first-run setup is pending; reusing the existing setup token file"
        ),
    }
}

/// Mark the jobs that were running when the server stopped. One that stays marked as running would
/// keep every later job from starting, so a failure is logged as an error.
async fn end_interrupted_jobs(meta: &dyn MetadataStore) {
    let now = kipu_core::timestamp::now_rfc3339();
    if let Err(err) = meta.interrupt_jobs(&now).await {
        tracing::error!(error = %err, "could not end the jobs that a restart interrupted");
    }
}

/// Remove sessions that expired while the server was down. A failure only costs disk space.
async fn sweep_sessions(meta: &dyn MetadataStore) {
    let now = kipu_core::timestamp::now_rfc3339();
    if let Err(err) = meta.delete_expired_sessions(&now).await {
        tracing::warn!(error = %err, "could not remove expired sessions");
    }
}
