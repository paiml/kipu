// SPDX-License-Identifier: Apache-2.0
//! Shared application state, the setup gate flag, and the startup sequence that prepares them.

use std::fmt;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use kipu_meta::{MetaError, MetadataStore, PgStore, Repo, SqliteStore};
use kipu_storage::{BlobStore, LocalStore};
use tokio::sync::{Mutex, MutexGuard};

use crate::apr_files::AprCache;
use crate::blob_locks::BlobLocks;
use crate::blob_stores::BlobStores;
use crate::config::{Config, StorageKind};
use crate::csrf::constant_eq;
use crate::database_settings::{DatabaseConfig, PostgresSettings};
use crate::error::ServeError;
use crate::metrics::Metrics;
use crate::oidc_pages::ExternalSignIn;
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
    /// Header and metadata of `.apr` files already read, by blob digest.
    pub(crate) apr_cache: Arc<AprCache>,
    /// The external sign-in service, when `[oidc]` is configured.
    pub(crate) external: Option<Arc<ExternalSignIn>>,
    /// Request counters and gauges read by the metrics listener.
    pub(crate) metrics: Arc<Metrics>,
}

impl AppState {
    /// Open the stores, migrate the database, run the configured bootstrap or create the setup
    /// token, and return the state the router needs.
    pub async fn open(config: Config) -> Result<Self, ServeError> {
        let external = ExternalSignIn::open(&config)?.map(Arc::new);
        fs::create_dir_all(&config.data_dir)?;
        let meta = connect_store(&config).await?;
        claim_database(meta.as_ref()).await?;
        meta.migrate().await?;
        refuse_unmounted(meta.as_ref(), &config).await?;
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
            apr_cache: Arc::new(AprCache::default()),
            external,
            metrics: Arc::new(Metrics::default()),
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

/// Refuse to start when the database lists files on a local backend whose folder holds none, as
/// when a disk or a network share is not mounted. Pushes would otherwise fill the folder below the
/// mount point. This runs before the backends are opened, because that creates their folders.
async fn refuse_unmounted(meta: &dyn MetadataStore, config: &Config) -> Result<(), ServeError> {
    for totals in meta.backend_totals().await? {
        let Some(StorageKind::Local { root }) = config.storage.get(&totals.backend) else {
            continue;
        };
        if totals.blobs > 0 && !LocalStore::holds_blobs(root) {
            return Err(ServeError::StorageEmpty {
                name: totals.backend,
                root: root.clone(),
                files: totals.blobs,
            });
        }
    }
    Ok(())
}

/// How many times a server tries to claim its database at startup, and the pause between tries.
/// Thirty tries one second apart give a restart time to overlap a server that is still stopping.
pub const CLAIM_ATTEMPTS: u32 = 30;
/// Pause between two tries to claim the database.
pub const CLAIM_PAUSE: Duration = Duration::from_secs(1);

/// Open the metadata database and apply the pending migrations, for a command that runs next to a
/// server or without one. A database that needs migrations is claimed first, so that a running
/// server never finds its tables changed.
pub async fn open_store(config: &Config) -> Result<Arc<dyn MetadataStore>, ServeError> {
    let store = connect_store(config).await?;
    if !store.pending_migrations().await?.is_empty() {
        if !store.claim_server().await? {
            return Err(ServeError::DatabaseInUse);
        }
        store.migrate().await?;
    }
    Ok(store)
}

/// Open the metadata database named in the configuration as it is. The SQLite parent
/// directory is created first, because SQLite creates the file but not its folders. A PostgreSQL
/// password is read here, from the variable or file the configuration names.
pub async fn connect_store(config: &Config) -> Result<Arc<dyn MetadataStore>, ServeError> {
    match &config.database {
        DatabaseConfig::Sqlite(path) => {
            let store = open_sqlite_file(path).await?;
            Ok(Arc::new(store))
        }
        DatabaseConfig::Postgres(settings) => {
            let store = open_postgres(settings).await?;
            Ok(Arc::new(store))
        }
    }
}

/// Open the SQLite file at `path`.
async fn open_sqlite_file(path: &Path) -> Result<SqliteStore, ServeError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    Ok(SqliteStore::open(path).await?)
}

/// Connect to the PostgreSQL server named in `settings`.
async fn open_postgres(settings: &PostgresSettings) -> Result<PgStore, ServeError> {
    let password = settings.load_password()?;
    Ok(PgStore::open(&settings.url, password.as_deref()).await?)
}

/// Claim the database for this server, waiting for an earlier server to let go of it.
async fn claim_database(meta: &dyn MetadataStore) -> Result<(), ServeError> {
    let claimed = retry_claim(|| meta.claim_server(), CLAIM_ATTEMPTS, CLAIM_PAUSE).await?;
    if claimed {
        Ok(())
    } else {
        Err(ServeError::DatabaseInUse)
    }
}

/// Call `claim` until it answers true, at most `attempts` times, pausing `pause` between two
/// calls. The result is the last answer: true when claimed, false when every try was refused, or
/// the error of the last try. Taking the attempts and the pause as arguments lets a test run the
/// whole wait without waiting.
pub async fn retry_claim<F, Fut>(
    mut claim: F,
    attempts: u32,
    pause: Duration,
) -> Result<bool, MetaError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<bool, MetaError>>,
{
    let mut last = Ok(false);
    for attempt in 1..=attempts {
        last = claim().await;
        if matches!(last, Ok(true)) {
            break;
        }
        if attempt < attempts {
            tokio::time::sleep(pause).await;
        }
    }
    last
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[tokio::test]
    async fn a_claim_that_succeeds_at_once_is_not_repeated() {
        let calls = Cell::new(0);
        let claim = || {
            calls.set(calls.get() + 1);
            std::future::ready(Ok(true))
        };
        assert!(retry_claim(claim, 30, Duration::ZERO).await.unwrap());
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn a_claim_that_frees_up_later_succeeds_within_the_attempts() {
        let calls = Cell::new(0);
        let claim = || {
            calls.set(calls.get() + 1);
            std::future::ready(Ok(calls.get() == 3))
        };
        assert!(retry_claim(claim, 5, Duration::ZERO).await.unwrap());
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn a_claim_that_is_always_refused_gives_up_after_the_last_attempt() {
        let calls = Cell::new(0);
        let claim = || {
            calls.set(calls.get() + 1);
            std::future::ready(Ok(false))
        };
        assert!(!retry_claim(claim, 4, Duration::ZERO).await.unwrap());
        assert_eq!(calls.get(), 4);
    }

    #[tokio::test]
    async fn an_error_on_the_last_attempt_is_returned() {
        let calls = Cell::new(0);
        let claim = || {
            calls.set(calls.get() + 1);
            std::future::ready(Err(MetaError::NotFound))
        };
        assert!(matches!(
            retry_claim(claim, 2, Duration::ZERO).await,
            Err(MetaError::NotFound)
        ));
        assert_eq!(calls.get(), 2);
    }

    #[tokio::test]
    async fn zero_attempts_never_call_the_claim() {
        let calls = Cell::new(0);
        let claim = || {
            calls.set(calls.get() + 1);
            std::future::ready(Ok(true))
        };
        assert!(!retry_claim(claim, 0, Duration::ZERO).await.unwrap());
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn the_wait_is_thirty_seconds() {
        assert_eq!(CLAIM_ATTEMPTS, 30);
        assert_eq!(CLAIM_PAUSE, Duration::from_secs(1));
    }
}
