// SPDX-License-Identifier: Apache-2.0
//! SQLite implementation of the `MetadataStore` trait.
//!
//! File databases run in WAL mode with a five second busy timeout, and foreign keys are enforced
//! on every connection. Commits begin with `BEGIN IMMEDIATE`, so concurrent writers queue on the
//! write lock instead of failing on a stale read snapshot.

use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use async_trait::async_trait;
use kipu_core::{Algorithm, Digest, EntityId, IdKind, Visibility};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteRow};
use sqlx::{Connection, Row, Sqlite, SqliteConnection, SqlitePool};

use crate::sqlite_admin;
use crate::sqlite_lifecycle as lifecycle;
use crate::sqlite_locations as locations;
use crate::sqlite_transfer as transfer;
use crate::validate::{fold_handle, require_algorithm, require_repo_name, validate_commit};
use crate::{
    Account, AccountState, AdminChange, AuditEvent, BackendTotals, BlobRecord, CommitRequest,
    EntryRow, MetaError, MetadataStore, NewAccount, NewRepo, NewSession, NewToken, NewUpload,
    RefRecord, Repo, RepoState, Result, RevisionRecord, Session, SystemStats, Token, Tombstone,
    Upload, UploadState,
};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);
const FILE_POOL_SIZE: u32 = 8;
const BEGIN_IMMEDIATE: &str = "BEGIN IMMEDIATE";
const DEFAULT_BRANCH: &str = "main";
/// Length of a SHA-256 digest written as lowercase hex.
const HASH_HEX_LEN: usize = 64;
const DISPLAY_NAME_MAX: usize = 100;
const EMAIL_MAX: usize = 254;

// SQLite extended result codes, see https://www.sqlite.org/rescode.html.
const CODE_PRIMARY_KEY: &str = "1555";
const CODE_UNIQUE: &str = "2067";
const CODE_FOREIGN_KEY: &str = "787";

const ACCOUNT_SELECT: &str =
    "SELECT id, handle, display_name, email, password_hash, instance_admin, \
     state, created_at FROM accounts WHERE handle = ?";
const REPO_SELECT: &str = "SELECT id, namespace, name, visibility, storage_backend, \
     default_branch, state, deleted_at FROM repos WHERE namespace = ? AND name = ?";
const INSERT_NAMESPACE: &str =
    "INSERT INTO namespaces (handle, kind, owner_id) VALUES (?, 'account', ?)";
const INSERT_ACCOUNT: &str = "INSERT INTO accounts \
     (id, handle, display_name, email, password_hash, instance_admin, state, created_at) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
const INSERT_REPO: &str = "INSERT INTO repos \
     (id, namespace, name, visibility, storage_backend, default_branch, state) \
     VALUES (?, ?, ?, ?, ?, ?, ?)";
const REPO_BACKEND: &str = "SELECT storage_backend FROM repos WHERE id = ?";
const INSERT_REVISION: &str = "INSERT INTO revisions \
     (repo_id, id, manifest_bytes, author_id, created_at) VALUES (?, ?, ?, ?, ?) \
     ON CONFLICT (repo_id, id) DO NOTHING";
const INSERT_ENTRY: &str = "INSERT INTO revision_entries \
     (repo_id, revision_id, path, blake3, size, mode) VALUES (?, ?, ?, ?, ?, ?)";
const INSERT_PARENT: &str = "INSERT INTO revision_parents (repo_id, revision_id, parent_id) \
     VALUES (?, ?, ?) ON CONFLICT (repo_id, revision_id, parent_id) DO NOTHING";
const CREATE_REF: &str = "INSERT INTO refs (repo_id, name, revision_id, updated_at, updated_by) \
     VALUES (?, ?, ?, ?, ?) ON CONFLICT (repo_id, name) DO NOTHING";
const ADVANCE_REF: &str = "UPDATE refs SET revision_id = ?, updated_at = ?, updated_by = ? \
     WHERE repo_id = ? AND name = ? AND revision_id = ?";
const READ_REF: &str = "SELECT revision_id FROM refs WHERE repo_id = ? AND name = ?";
const INSERT_AUDIT: &str =
    "INSERT INTO audit_events (at, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)";
const LIST_AUDIT: &str = "SELECT at, actor, action, target, detail, ip \
     FROM audit_events ORDER BY id DESC LIMIT ?";
const ACCOUNT_BY_ID: &str =
    "SELECT id, handle, display_name, email, password_hash, instance_admin, \
     state, created_at FROM accounts WHERE id = ?";
const UPDATE_PROFILE: &str = "UPDATE accounts SET display_name = ?, email = ? WHERE id = ?";
const UPDATE_PASSWORD: &str = "UPDATE accounts SET password_hash = ? WHERE id = ?";
const INSERT_SESSION: &str =
    "INSERT INTO sessions (id, account_id, ip, user_agent, created_at, expires_at) \
     VALUES (?, ?, ?, ?, ?, ?)";
const LIVE_SESSION: &str = "SELECT id, account_id, ip, user_agent, created_at, expires_at \
     FROM sessions WHERE id = ? AND expires_at > ?";
const DELETE_SESSION: &str = "DELETE FROM sessions WHERE id = ?";
const DELETE_ACCOUNT_SESSIONS: &str = "DELETE FROM sessions WHERE account_id = ?";
const DELETE_EXPIRED_SESSIONS: &str = "DELETE FROM sessions WHERE expires_at <= ?";
const INSERT_TOKEN: &str = "INSERT INTO tokens \
     (id, owner_id, name, token_hash, scopes, namespaces, expires_at, created_at) \
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
const LIST_TOKENS: &str = "SELECT id, owner_id, name, scopes, namespaces, created_at, expires_at, \
     last_used_at FROM tokens WHERE owner_id = ? ORDER BY created_at DESC, id DESC";
const LIVE_TOKEN: &str = "SELECT id, owner_id, name, scopes, namespaces, created_at, expires_at, \
     last_used_at FROM tokens WHERE token_hash = ? AND expires_at > ?";
const REVOKE_TOKEN: &str = "DELETE FROM tokens WHERE owner_id = ? AND id = ?";
const TOUCH_TOKEN: &str = "UPDATE tokens SET last_used_at = ? WHERE id = ?";

/// SQLite-backed metadata store.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pub(crate) pool: SqlitePool,
}

impl SqliteStore {
    /// Open or create a database file in WAL mode with foreign keys enforced.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let pool = SqlitePoolOptions::new()
            .max_connections(FILE_POOL_SIZE)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// Open a private in-memory database. One connection is kept for the store's lifetime,
    /// because each in-memory connection would otherwise see its own empty database.
    pub async fn open_memory() -> Result<Self> {
        let options = SqliteConnectOptions::new()
            .in_memory(true)
            .foreign_keys(true)
            .busy_timeout(BUSY_TIMEOUT);
        let pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }
}

#[async_trait]
impl MetadataStore for SqliteStore {
    async fn migrate(&self) -> Result<()> {
        sqlx::migrate!("./migrations")
            .run(&self.pool)
            .await
            .map_err(|e| MetaError::Db(e.into()))
    }

    async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let value: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(value)
    }

    async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES (?, ?) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_account(&self, new: NewAccount) -> Result<Account> {
        let account = Account {
            id: EntityId::generate(IdKind::Account),
            handle: fold_handle(&new.handle)?,
            display_name: new.display_name,
            email: new.email,
            password_hash: new.password_hash,
            instance_admin: new.instance_admin,
            state: AccountState::Active,
            created_at: timestamp_now(),
        };
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
        insert_account(&mut tx, &account).await?;
        tx.commit().await?;
        Ok(account)
    }

    async fn list_accounts(&self, limit: u32) -> Result<Vec<Account>> {
        sqlite_admin::list_accounts(&self.pool, limit).await
    }

    async fn set_instance_admin(&self, id: EntityId, admin: bool) -> Result<AdminChange> {
        sqlite_admin::set_instance_admin(&self.pool, id, admin).await
    }

    async fn system_stats(&self) -> Result<SystemStats> {
        sqlite_admin::system_stats(&self.pool).await
    }

    async fn get_account_by_handle(&self, handle: &str) -> Result<Option<Account>> {
        let folded = fold_handle(handle)?;
        let row = sqlx::query(ACCOUNT_SELECT)
            .bind(folded)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    async fn get_account(&self, id: EntityId) -> Result<Option<Account>> {
        let row = sqlx::query(ACCOUNT_BY_ID)
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(account_from_row).transpose()
    }

    async fn update_account_profile(
        &self,
        id: EntityId,
        display_name: &str,
        email: &str,
    ) -> Result<()> {
        check_profile(display_name, email)?;
        let done = sqlx::query(UPDATE_PROFILE)
            .bind(display_name)
            .bind(email)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        require_changed(done.rows_affected())
    }

    async fn update_password_hash(&self, id: EntityId, password_hash: &str) -> Result<()> {
        let done = sqlx::query(UPDATE_PASSWORD)
            .bind(password_hash)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        require_changed(done.rows_affected())
    }

    async fn create_session(&self, new: NewSession) -> Result<()> {
        sqlx::query(INSERT_SESSION)
            .bind(&new.id_hash)
            .bind(new.account_id.to_string())
            .bind(new.ip)
            .bind(new.user_agent)
            .bind(timestamp_now())
            .bind(&new.expires_at)
            .execute(&self.pool)
            .await
            .map_err(classify)?;
        Ok(())
    }

    async fn get_live_session(&self, id_hash: &str, now: &str) -> Result<Option<Session>> {
        let row = sqlx::query(LIVE_SESSION)
            .bind(id_hash)
            .bind(now)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(session_from_row).transpose()
    }

    async fn delete_session(&self, id_hash: &str) -> Result<()> {
        sqlx::query(DELETE_SESSION)
            .bind(id_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_sessions_for_account(&self, account_id: EntityId) -> Result<u64> {
        let done = sqlx::query(DELETE_ACCOUNT_SESSIONS)
            .bind(account_id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    async fn delete_expired_sessions(&self, now: &str) -> Result<u64> {
        let done = sqlx::query(DELETE_EXPIRED_SESSIONS)
            .bind(now)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    async fn create_token(&self, new: NewToken) -> Result<Token> {
        check_new_token(&new)?;
        let token = Token {
            id: EntityId::generate(IdKind::Token),
            owner_id: new.owner_id,
            name: new.name,
            scopes: new.scopes,
            namespaces: new.namespaces,
            created_at: timestamp_now(),
            expires_at: new.expires_at,
            last_used_at: None,
        };
        insert_token(&self.pool, &token, &new.token_hash).await?;
        Ok(token)
    }

    async fn list_tokens(&self, owner_id: &str) -> Result<Vec<Token>> {
        let rows = sqlx::query(LIST_TOKENS)
            .bind(owner_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(token_from_row).collect()
    }

    async fn get_live_token(&self, token_hash: &str, now: &str) -> Result<Option<Token>> {
        let row = sqlx::query(LIVE_TOKEN)
            .bind(token_hash)
            .bind(now)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(token_from_row).transpose()
    }

    async fn revoke_token(&self, owner_id: &str, token_id: EntityId) -> Result<bool> {
        let done = sqlx::query(REVOKE_TOKEN)
            .bind(owner_id)
            .bind(token_id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() == 1)
    }

    async fn touch_token(&self, token_id: EntityId, now: &str) -> Result<()> {
        sqlx::query(TOUCH_TOKEN)
            .bind(now)
            .bind(token_id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn create_repo(&self, new: NewRepo) -> Result<Repo> {
        require_repo_name(&new.name)?;
        let repo = Repo {
            id: EntityId::generate(IdKind::Repo),
            namespace: fold_handle(&new.namespace)?,
            name: new.name,
            visibility: new.visibility,
            storage_backend: new.storage_backend,
            default_branch: DEFAULT_BRANCH.to_owned(),
            state: RepoState::Active,
            deleted_at: None,
        };
        insert_repo(&self.pool, &repo).await?;
        Ok(repo)
    }

    async fn get_repo(&self, namespace: &str, name: &str) -> Result<Option<Repo>> {
        let folded = fold_handle(namespace)?;
        let row = sqlx::query(REPO_SELECT)
            .bind(folded)
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(repo_from_row).transpose()
    }

    async fn put_blob_record(&self, record: BlobRecord) -> Result<()> {
        locations::put_blob_record(&self.pool, record).await
    }

    async fn blob_on(&self, blake3: Digest, backend: &str) -> Result<Option<BlobRecord>> {
        locations::blob_on(&self.pool, blake3, backend).await
    }

    async fn blob_backends(&self, blake3: Digest) -> Result<Vec<String>> {
        locations::blob_backends(&self.pool, blake3).await
    }

    async fn backend_totals(&self) -> Result<Vec<BackendTotals>> {
        locations::backend_totals(&self.pool).await
    }

    async fn blob_exists(&self, blake3: Digest) -> Result<bool> {
        require_algorithm(&blake3, Algorithm::Blake3)?;
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM blobs WHERE blake3 = ? AND state = 'present'")
                .bind(blake3.hex())
                .fetch_optional(&self.pool)
                .await?;
        Ok(found.is_some())
    }

    async fn get_repo_by_id(&self, id: EntityId) -> Result<Option<Repo>> {
        transfer::get_repo_by_id(&self.pool, id).await
    }

    async fn list_repos(&self, after: Option<(&str, &str)>, limit: u32) -> Result<Vec<Repo>> {
        transfer::list_repos(&self.pool, after, limit).await
    }

    async fn get_blob(&self, blake3: Digest) -> Result<Option<BlobRecord>> {
        transfer::get_blob(&self.pool, blake3).await
    }

    async fn get_revision(&self, repo_id: EntityId, id: Digest) -> Result<Option<RevisionRecord>> {
        transfer::get_revision(&self.pool, repo_id, id).await
    }

    async fn list_entries(&self, repo_id: EntityId, revision: Digest) -> Result<Vec<EntryRow>> {
        transfer::list_entries(&self.pool, repo_id, revision).await
    }

    async fn revision_totals(&self, repo_id: EntityId, revision: Digest) -> Result<(u64, u64)> {
        transfer::revision_totals(&self.pool, repo_id, revision).await
    }

    async fn count_revisions(&self, repo_id: EntityId) -> Result<u64> {
        transfer::count_revisions(&self.pool, repo_id).await
    }

    async fn list_refs(&self, repo_id: EntityId) -> Result<Vec<RefRecord>> {
        transfer::list_refs(&self.pool, repo_id).await
    }

    async fn create_upload(&self, new: NewUpload) -> Result<()> {
        transfer::create_upload(&self.pool, new).await
    }

    async fn get_upload(&self, id: EntityId) -> Result<Option<Upload>> {
        transfer::get_upload(&self.pool, id).await
    }

    async fn find_open_upload(
        &self,
        repo_id: EntityId,
        account_id: EntityId,
        blake3: Digest,
        now: &str,
    ) -> Result<Option<Upload>> {
        transfer::find_open_upload(&self.pool, repo_id, account_id, blake3, now).await
    }

    async fn set_upload_state(&self, id: EntityId, state: UploadState) -> Result<bool> {
        transfer::set_upload_state(&self.pool, id, state).await
    }

    async fn expire_uploads(&self, now: &str) -> Result<Vec<EntityId>> {
        transfer::expire_uploads(&self.pool, now).await
    }

    async fn commit_revision(&self, req: CommitRequest) -> Result<Option<Digest>> {
        validate_commit(&req)?;
        let mut conn = self.pool.acquire().await?;
        let mut tx = conn.begin_with(BEGIN_IMMEDIATE).await?;
        write_revision(&mut tx, &req).await?;
        move_ref(&mut tx, &req).await?;
        tx.commit().await?;
        Ok(req.expected_head)
    }

    async fn get_ref(&self, repo_id: EntityId, name: &str) -> Result<Option<Digest>> {
        read_ref(&self.pool, repo_id, name).await
    }

    async fn append_audit(&self, event: AuditEvent) -> Result<()> {
        if event.action.is_empty() {
            return Err(MetaError::Invalid("audit action is empty".to_owned()));
        }
        sqlx::query(INSERT_AUDIT)
            .bind(event.at)
            .bind(event.actor)
            .bind(event.action)
            .bind(event.target)
            .bind(event.detail)
            .bind(event.ip)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_audit(&self, limit: u32) -> Result<Vec<AuditEvent>> {
        let rows = sqlx::query(LIST_AUDIT)
            .bind(i64::from(limit))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(audit_from_row).collect()
    }

    async fn create_tag(
        &self,
        repo_id: EntityId,
        name: &str,
        revision: Digest,
        by: EntityId,
        at: &str,
    ) -> Result<bool> {
        lifecycle::create_tag(&self.pool, repo_id, name, revision, by, at).await
    }

    async fn delete_ref(&self, repo_id: EntityId, name: &str) -> Result<bool> {
        lifecycle::delete_ref(&self.pool, repo_id, name).await
    }

    async fn set_visibility(&self, repo_id: EntityId, visibility: Visibility) -> Result<bool> {
        lifecycle::set_visibility(&self.pool, repo_id, visibility).await
    }

    async fn transition_repo(
        &self,
        repo_id: EntityId,
        from: RepoState,
        to: RepoState,
        deleted_at: Option<&str>,
    ) -> Result<bool> {
        lifecycle::transition_repo(&self.pool, repo_id, from, to, deleted_at).await
    }

    async fn list_repos_in_state(&self, state: RepoState, limit: u32) -> Result<Vec<Repo>> {
        lifecycle::list_repos_in_state(&self.pool, state, limit).await
    }

    async fn delete_repo_rows(&self, repo_id: EntityId) -> Result<bool> {
        lifecycle::delete_repo_rows(&self.pool, repo_id).await
    }

    async fn blob_repos(&self, blake3: Digest) -> Result<Vec<(String, String)>> {
        lifecycle::blob_repos(&self.pool, blake3).await
    }

    async fn purge_blob(
        &self,
        blake3: Digest,
        reason: &str,
        at: &str,
        refuse_reupload: bool,
    ) -> Result<bool> {
        lifecycle::purge_blob(&self.pool, blake3, reason, at, refuse_reupload).await
    }

    async fn tombstone(&self, blake3: Digest) -> Result<Option<Tombstone>> {
        lifecycle::tombstone(&self.pool, blake3).await
    }

    async fn purged_digests(&self, repo_id: EntityId, revision: Digest) -> Result<Vec<Digest>> {
        lifecycle::purged_digests(&self.pool, repo_id, revision).await
    }
}

/// Current UTC time as RFC 3339 with whole seconds.
fn timestamp_now() -> String {
    kipu_core::timestamp::now_rfc3339()
}

/// Convert an unsigned size or count to the signed integer SQLite stores.
pub(crate) fn to_i64(value: u64) -> Result<i64> {
    i64::try_from(value)
        .map_err(|_| MetaError::Invalid(format!("{value} exceeds the signed 64-bit range")))
}

/// Map a database error to a domain error for constraint violations.
pub(crate) fn classify(err: sqlx::Error) -> MetaError {
    let code = db_code(&err);
    match code.as_deref() {
        Some(CODE_PRIMARY_KEY | CODE_UNIQUE) => MetaError::NameTaken,
        Some(CODE_FOREIGN_KEY) => MetaError::NotFound,
        _ => MetaError::Db(err),
    }
}

/// The SQLite extended result code of a database error, if it has one.
fn db_code(err: &sqlx::Error) -> Option<String> {
    err.as_database_error()?.code().map(String::from)
}

/// Parse a value read from storage, reporting corrupt data as `Invalid`.
pub(crate) fn stored<T: FromStr>(text: &str, what: &str) -> Result<T> {
    text.parse()
        .map_err(|_| MetaError::Invalid(format!("stored {what} is malformed: {text}")))
}

/// Parse a stored entity id that must carry the given prefix.
pub(crate) fn stored_id(kind: IdKind, text: &str) -> Result<EntityId> {
    EntityId::parse_as(kind, text)
        .map_err(|_| MetaError::Invalid(format!("stored id is malformed: {text}")))
}

async fn insert_account(conn: &mut SqliteConnection, account: &Account) -> Result<()> {
    sqlx::query(INSERT_NAMESPACE)
        .bind(&account.handle)
        .bind(account.id.to_string())
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    sqlx::query(INSERT_ACCOUNT)
        .bind(account.id.to_string())
        .bind(&account.handle)
        .bind(&account.display_name)
        .bind(&account.email)
        .bind(&account.password_hash)
        .bind(i64::from(account.instance_admin))
        .bind(account.state.as_str())
        .bind(&account.created_at)
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    Ok(())
}

async fn insert_repo(pool: &SqlitePool, repo: &Repo) -> Result<()> {
    sqlx::query(INSERT_REPO)
        .bind(repo.id.to_string())
        .bind(&repo.namespace)
        .bind(&repo.name)
        .bind(repo.visibility.as_str())
        .bind(&repo.storage_backend)
        .bind(&repo.default_branch)
        .bind(repo.state.as_str())
        .execute(pool)
        .await
        .map_err(classify)?;
    Ok(())
}

pub(crate) fn account_from_row(row: &SqliteRow) -> Result<Account> {
    let id: String = row.try_get("id")?;
    let state: String = row.try_get("state")?;
    Ok(Account {
        id: stored_id(IdKind::Account, &id)?,
        handle: row.try_get("handle")?,
        display_name: row.try_get("display_name")?,
        email: row.try_get("email")?,
        password_hash: row.try_get("password_hash")?,
        instance_admin: row.try_get::<i64, _>("instance_admin")? != 0,
        state: stored(&state, "account state")?,
        created_at: row.try_get("created_at")?,
    })
}

pub(crate) fn repo_from_row(row: &SqliteRow) -> Result<Repo> {
    let id: String = row.try_get("id")?;
    let visibility: String = row.try_get("visibility")?;
    let state: String = row.try_get("state")?;
    Ok(Repo {
        id: stored_id(IdKind::Repo, &id)?,
        namespace: row.try_get("namespace")?,
        name: row.try_get("name")?,
        visibility: stored::<Visibility>(&visibility, "visibility")?,
        storage_backend: row.try_get("storage_backend")?,
        default_branch: row.try_get("default_branch")?,
        state: stored(&state, "repository state")?,
        deleted_at: row.try_get("deleted_at")?,
    })
}

fn audit_from_row(row: &SqliteRow) -> Result<AuditEvent> {
    Ok(AuditEvent {
        at: row.try_get("at")?,
        actor: row.try_get("actor")?,
        action: row.try_get("action")?,
        target: row.try_get("target")?,
        detail: row.try_get("detail")?,
        ip: row.try_get("ip")?,
    })
}

/// Fail with `NotFound` when an update matched no row.
fn require_changed(rows: u64) -> Result<()> {
    if rows == 0 {
        return Err(MetaError::NotFound);
    }
    Ok(())
}

/// Check a profile's display name and email before they are stored.
fn check_profile(display_name: &str, email: &str) -> Result<()> {
    let name_ok = !display_name.is_empty() && display_name.chars().count() <= DISPLAY_NAME_MAX;
    if !name_ok {
        return Err(MetaError::Invalid(format!(
            "display name must be 1 to {DISPLAY_NAME_MAX} characters"
        )));
    }
    let email_ok = email.contains('@') && email.chars().count() <= EMAIL_MAX;
    if !email_ok {
        return Err(MetaError::Invalid(format!(
            "email must contain @ and be at most {EMAIL_MAX} characters"
        )));
    }
    Ok(())
}

/// Reject a token hash that is not exactly 64 lowercase hex characters.
fn require_token_hash(hash: &str) -> Result<()> {
    let hex =
        hash.len() == HASH_HEX_LEN && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !hex {
        return Err(MetaError::Invalid(
            "token hash must be 64 lowercase hex characters".to_owned(),
        ));
    }
    Ok(())
}

/// Check a token request before anything is written.
fn check_new_token(new: &NewToken) -> Result<()> {
    require_token_hash(&new.token_hash)?;
    if new.name.is_empty() {
        return Err(MetaError::Invalid("token name is empty".to_owned()));
    }
    Ok(())
}

/// Encode a list as the JSON array stored in a token column.
fn encode_list(items: &[String]) -> Result<String> {
    serde_json::to_string(items).map_err(|e| MetaError::Invalid(e.to_string()))
}

/// Decode a JSON array read from a token column.
fn decode_list(text: &str, what: &str) -> Result<Vec<String>> {
    serde_json::from_str(text)
        .map_err(|_| MetaError::Invalid(format!("stored {what} is malformed: {text}")))
}

async fn insert_token(pool: &SqlitePool, token: &Token, token_hash: &str) -> Result<()> {
    sqlx::query(INSERT_TOKEN)
        .bind(token.id.to_string())
        .bind(&token.owner_id)
        .bind(&token.name)
        .bind(token_hash)
        .bind(encode_list(&token.scopes)?)
        .bind(encode_list(&token.namespaces)?)
        .bind(&token.expires_at)
        .bind(&token.created_at)
        .execute(pool)
        .await
        .map_err(classify)?;
    Ok(())
}

fn session_from_row(row: &SqliteRow) -> Result<Session> {
    let account_id: String = row.try_get("account_id")?;
    Ok(Session {
        id_hash: row.try_get("id")?,
        account_id: stored_id(IdKind::Account, &account_id)?,
        ip: row.try_get("ip")?,
        user_agent: row.try_get("user_agent")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
    })
}

fn token_from_row(row: &SqliteRow) -> Result<Token> {
    let id: String = row.try_get("id")?;
    let scopes: String = row.try_get("scopes")?;
    let namespaces: String = row.try_get("namespaces")?;
    Ok(Token {
        id: stored_id(IdKind::Token, &id)?,
        owner_id: row.try_get("owner_id")?,
        name: row.try_get("name")?,
        scopes: decode_list(&scopes, "token scopes")?,
        namespaces: decode_list(&namespaces, "token namespaces")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        last_used_at: row.try_get("last_used_at")?,
    })
}

/// Store the revision and its entries. An identical revision already stored is left alone.
async fn write_revision(conn: &mut SqliteConnection, req: &CommitRequest) -> Result<()> {
    let inserted = sqlx::query(INSERT_REVISION)
        .bind(req.repo_id.to_string())
        .bind(req.revision_id.to_string())
        .bind(&req.manifest_bytes)
        .bind(req.author.to_string())
        .bind(&req.created_at)
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    insert_parent(&mut *conn, req).await?;
    if inserted.rows_affected() == 0 {
        return Ok(());
    }
    let backend = repo_backend(&mut *conn, req).await?;
    for entry in &req.entries {
        check_blob(&mut *conn, &backend, entry).await?;
        insert_entry(&mut *conn, req, entry).await?;
    }
    Ok(())
}

/// Record the head the commit moved from as the parent of the revision.
async fn insert_parent(conn: &mut SqliteConnection, req: &CommitRequest) -> Result<()> {
    let Some(parent) = req.expected_head else {
        return Ok(());
    };
    sqlx::query(INSERT_PARENT)
        .bind(req.repo_id.to_string())
        .bind(req.revision_id.to_string())
        .bind(parent.to_string())
        .execute(conn)
        .await
        .map_err(classify)?;
    Ok(())
}

/// The storage backend of the commit's repository.
async fn repo_backend(conn: &mut SqliteConnection, req: &CommitRequest) -> Result<String> {
    let backend: Option<String> = sqlx::query_scalar(REPO_BACKEND)
        .bind(req.repo_id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    backend.ok_or(MetaError::NotFound)
}

/// Check that an entry's blob is located on the repository's backend with the declared size.
async fn check_blob(conn: &mut SqliteConnection, backend: &str, entry: &EntryRow) -> Result<()> {
    let size: Option<i64> = sqlx::query_scalar(locations::SIZE_ON)
        .bind(entry.blake3.hex())
        .bind(backend)
        .fetch_optional(&mut *conn)
        .await?;
    let size = size.ok_or_else(|| {
        MetaError::Invalid(format!(
            "blob {} for {} is not stored on backend {backend}",
            entry.blake3, entry.path
        ))
    })?;
    if size != to_i64(entry.size)? {
        return Err(MetaError::Invalid(format!(
            "size of {} does not match its blob",
            entry.path
        )));
    }
    Ok(())
}

async fn insert_entry(
    conn: &mut SqliteConnection,
    req: &CommitRequest,
    entry: &EntryRow,
) -> Result<()> {
    sqlx::query(INSERT_ENTRY)
        .bind(req.repo_id.to_string())
        .bind(req.revision_id.to_string())
        .bind(&entry.path)
        .bind(entry.blake3.hex())
        .bind(to_i64(entry.size)?)
        .bind(&entry.mode)
        .execute(&mut *conn)
        .await
        .map_err(classify)?;
    Ok(())
}

/// Move the reference from the expected head, or fail with the actual head.
async fn move_ref(conn: &mut SqliteConnection, req: &CommitRequest) -> Result<()> {
    let moved = match req.expected_head {
        None => create_ref(&mut *conn, req).await?,
        Some(expected) => advance_ref(&mut *conn, req, expected).await?,
    };
    if moved {
        return Ok(());
    }
    let current = read_ref(&mut *conn, req.repo_id, &req.ref_name).await?;
    Err(MetaError::RefMoved { current })
}

async fn create_ref(conn: &mut SqliteConnection, req: &CommitRequest) -> Result<bool> {
    let done = sqlx::query(CREATE_REF)
        .bind(req.repo_id.to_string())
        .bind(&req.ref_name)
        .bind(req.revision_id.to_string())
        .bind(&req.created_at)
        .bind(req.author.to_string())
        .execute(conn)
        .await?;
    Ok(done.rows_affected() == 1)
}

async fn advance_ref(
    conn: &mut SqliteConnection,
    req: &CommitRequest,
    expected: Digest,
) -> Result<bool> {
    let done = sqlx::query(ADVANCE_REF)
        .bind(req.revision_id.to_string())
        .bind(&req.created_at)
        .bind(req.author.to_string())
        .bind(req.repo_id.to_string())
        .bind(&req.ref_name)
        .bind(expected.to_string())
        .execute(conn)
        .await?;
    Ok(done.rows_affected() == 1)
}

async fn read_ref<'c, E>(exec: E, repo_id: EntityId, name: &str) -> Result<Option<Digest>>
where
    E: sqlx::Executor<'c, Database = Sqlite>,
{
    let target: Option<String> = sqlx::query_scalar(READ_REF)
        .bind(repo_id.to_string())
        .bind(name)
        .fetch_optional(exec)
        .await?;
    target
        .map(|text| stored(&text, "reference target"))
        .transpose()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::conformance::run_conformance;

    const OWNER_ID: &str = "acct_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11";
    const REPO_ID: &str = "repo_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c12";

    async fn migrated_memory() -> SqliteStore {
        let store = SqliteStore::open_memory().await.expect("open memory");
        store.migrate().await.expect("migrate");
        store
    }

    /// Run a raw statement and report whether the database accepted it.
    async fn accepted(store: &SqliteStore, sql: &str) -> bool {
        sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
            .execute(&store.pool)
            .await
            .is_ok()
    }

    /// Create an owner, a repository and one empty revision; returns the repo id.
    async fn seeded_revision(store: &SqliteStore) -> EntityId {
        let owner = store
            .create_account(NewAccount {
                handle: "owner".to_owned(),
                display_name: "Owner".to_owned(),
                email: "owner@example.test".to_owned(),
                password_hash: "hash".to_owned(),
                instance_admin: false,
            })
            .await
            .expect("account");
        let repo = store
            .create_repo(NewRepo {
                namespace: "owner".to_owned(),
                name: "seed".to_owned(),
                visibility: Visibility::Public,
                storage_backend: "local".to_owned(),
            })
            .await
            .expect("repo");
        let manifest = b"{\"format\":1}".to_vec();
        store
            .commit_revision(CommitRequest {
                repo_id: repo.id,
                ref_name: "refs/heads/main".to_owned(),
                expected_head: None,
                revision_id: Digest::blake3_of(&manifest),
                manifest_bytes: manifest,
                author: owner.id,
                created_at: "2026-12-15T10:11:00Z".to_owned(),
                entries: vec![],
            })
            .await
            .expect("commit");
        repo.id
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn conformance_passes_on_a_file_database() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = SqliteStore::open(dir.path().join("kipu-meta.db"))
            .await
            .expect("open file");
        run_conformance(Arc::new(store)).await.expect("conformance");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn conformance_passes_on_memory() {
        let store = SqliteStore::open_memory().await.expect("open memory");
        run_conformance(Arc::new(store)).await.expect("conformance");
    }

    #[tokio::test]
    async fn migrations_apply_twice() {
        let store = SqliteStore::open_memory().await.expect("open memory");
        store.migrate().await.expect("first run");
        store.migrate().await.expect("second run");
    }

    #[tokio::test]
    async fn migrations_are_idempotent_across_reopening_a_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("kipu-meta.db");
        let first = SqliteStore::open(&path).await.expect("open");
        first.migrate().await.expect("first migrate");
        drop(first);
        let second = SqliteStore::open(&path).await.expect("reopen");
        second.migrate().await.expect("second migrate");
    }

    #[tokio::test]
    async fn foreign_keys_are_enforced() {
        let store = migrated_memory().await;
        let on: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&store.pool)
            .await
            .expect("pragma");
        assert_eq!(on, 1);
        let orphan = format!(
            "INSERT INTO repos (id, namespace, name, visibility, storage_backend) \
             VALUES ('{REPO_ID}', 'nobody', 'x', 'public', 'local')"
        );
        assert!(!accepted(&store, &orphan).await);
    }

    #[tokio::test]
    async fn file_database_runs_in_wal_mode() {
        let dir = tempfile::tempdir().expect("temp dir");
        let store = SqliteStore::open(dir.path().join("kipu-meta.db"))
            .await
            .expect("open file");
        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&store.pool)
            .await
            .expect("pragma");
        assert_eq!(mode, "wal");
    }

    #[tokio::test]
    async fn schema_rejects_bad_states_handles_and_ids() {
        let store = migrated_memory().await;
        let mixed_case = format!(
            "INSERT INTO namespaces (handle, kind, owner_id) VALUES ('Mixed', 'account', '{OWNER_ID}')"
        );
        assert!(!accepted(&store, &mixed_case).await);
        let lower_handle = format!(
            "INSERT INTO namespaces (handle, kind, owner_id) VALUES ('bob', 'account', '{OWNER_ID}')"
        );
        assert!(accepted(&store, &lower_handle).await);
        let org_id_as_account = "INSERT INTO accounts (id, handle, display_name, email, \
             password_hash, created_at) \
             VALUES ('org_0194f3c2-7a1b-7c3e-9d41-2b8e6f0a5c11', 'bob', 'B', 'b', 'h', 'now')";
        assert!(!accepted(&store, org_id_as_account).await);
        let bad_visibility = format!(
            "INSERT INTO repos (id, namespace, name, visibility, storage_backend) \
             VALUES ('{REPO_ID}', 'bob', 'x', 'secret', 'local')"
        );
        assert!(!accepted(&store, &bad_visibility).await);
        let upper_hex = format!(
            "INSERT INTO blobs (blake3, size, backend) VALUES ('{}', 1, 'local')",
            "A".repeat(64)
        );
        assert!(!accepted(&store, &upper_hex).await);
    }

    #[tokio::test]
    async fn audit_rows_cannot_be_changed_or_removed() {
        let store = migrated_memory().await;
        store
            .append_audit(AuditEvent {
                at: "2026-12-15T10:11:00Z".to_owned(),
                actor: "system".to_owned(),
                action: "setup.complete".to_owned(),
                target: String::new(),
                detail: String::new(),
                ip: None,
            })
            .await
            .expect("append");
        assert!(!accepted(&store, "UPDATE audit_events SET actor = 'mallory'").await);
        assert!(!accepted(&store, "DELETE FROM audit_events").await);
        assert_eq!(store.list_audit(10).await.expect("list").len(), 1);
    }

    #[tokio::test]
    async fn revisions_are_immutable() {
        let store = migrated_memory().await;
        seeded_revision(&store).await;
        assert!(!accepted(&store, "UPDATE revisions SET author_id = author_id").await);
    }

    #[tokio::test]
    async fn revision_entries_require_stored_blobs() {
        let store = migrated_memory().await;
        seeded_revision(&store).await;
        let dangling = format!(
            "INSERT INTO revision_entries (repo_id, revision_id, path, blake3, size, mode) \
             SELECT repo_id, id, 'x', '{}', 1, 'file' FROM revisions LIMIT 1",
            "b".repeat(64)
        );
        assert!(!accepted(&store, &dangling).await);
    }

    #[test]
    fn to_i64_refuses_values_beyond_the_signed_range() {
        assert_eq!(to_i64(42).unwrap(), 42);
        assert!(to_i64(u64::MAX).is_err());
    }

    #[test]
    fn stored_parsing_reports_corruption() {
        assert!(stored::<Visibility>("public", "visibility").is_ok());
        assert!(matches!(
            stored::<Visibility>("secret", "visibility"),
            Err(MetaError::Invalid(_))
        ));
        assert!(stored_id(IdKind::Repo, OWNER_ID).is_err());
    }

    /// The SHA-256 hex digest of a test secret.
    fn hash_of(secret: &str) -> String {
        Digest::sha256_of(secret.as_bytes()).hex()
    }

    /// Create an account with the given handle and return it.
    async fn account(store: &SqliteStore, handle: &str) -> crate::Account {
        store
            .create_account(NewAccount {
                handle: handle.to_owned(),
                display_name: "Test".to_owned(),
                email: "test@example.test".to_owned(),
                password_hash: "argon2id$test".to_owned(),
                instance_admin: false,
            })
            .await
            .expect("account")
    }

    #[tokio::test]
    async fn migration_0002_adds_instance_admin_and_token_created_at() {
        let store = migrated_memory().await;
        let account_columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('accounts')")
                .fetch_all(&store.pool)
                .await
                .expect("accounts columns");
        assert!(account_columns.iter().any(|c| c == "instance_admin"));
        let token_columns: Vec<String> =
            sqlx::query_scalar("SELECT name FROM pragma_table_info('tokens')")
                .fetch_all(&store.pool)
                .await
                .expect("tokens columns");
        assert!(token_columns.iter().any(|c| c == "created_at"));
    }

    #[tokio::test]
    async fn secret_columns_hold_only_what_was_given() {
        let store = migrated_memory().await;
        let owner = account(&store, "secret-owner").await;
        let stored_password: String =
            sqlx::query_scalar("SELECT password_hash FROM accounts WHERE id = ?")
                .bind(owner.id.to_string())
                .fetch_one(&store.pool)
                .await
                .expect("password hash");
        assert_eq!(stored_password, owner.password_hash);
        let plaintext = "kipu_pat_plaintext_example";
        let token_hash = hash_of(plaintext);
        let token = store
            .create_token(NewToken {
                owner_id: owner.id.to_string(),
                name: "ci".to_owned(),
                token_hash: token_hash.clone(),
                scopes: vec!["models:read".to_owned()],
                namespaces: vec![],
                expires_at: "2030-01-01T00:00:00Z".to_owned(),
            })
            .await
            .expect("token");
        let stored: String = sqlx::query_scalar("SELECT token_hash FROM tokens WHERE id = ?")
            .bind(token.id.to_string())
            .fetch_one(&store.pool)
            .await
            .expect("stored hash");
        assert_eq!(stored, token_hash);
        let tokens_dump: String = sqlx::query_scalar(
            "SELECT group_concat(owner_id || ' ' || name || ' ' || token_hash || ' ' || \
             scopes || ' ' || namespaces || ' ' || expires_at || ' ' || created_at, ' ') \
             FROM tokens",
        )
        .fetch_one(&store.pool)
        .await
        .expect("token dump");
        assert!(!tokens_dump.contains(plaintext));
        assert!(tokens_dump.contains(&token_hash));

        let cookie_hash = hash_of("session-cookie-value");
        store
            .create_session(NewSession {
                id_hash: cookie_hash.clone(),
                account_id: owner.id,
                ip: None,
                user_agent: None,
                expires_at: "2030-01-01T00:00:00Z".to_owned(),
            })
            .await
            .expect("session");
        let session_ids: Vec<String> = sqlx::query_scalar("SELECT id FROM sessions")
            .fetch_all(&store.pool)
            .await
            .expect("session ids");
        assert_eq!(session_ids, vec![cookie_hash]);
    }

    #[test]
    fn token_hashes_must_be_lowercase_hex_of_digest_length() {
        assert!(require_token_hash(&"a".repeat(HASH_HEX_LEN)).is_ok());
        assert!(require_token_hash(&hash_of("kipu")).is_ok());
        let bad = [
            String::new(),
            "abc".to_owned(),
            "A".repeat(HASH_HEX_LEN),
            "g".repeat(HASH_HEX_LEN),
            "a".repeat(HASH_HEX_LEN + 1),
        ];
        for hash in &bad {
            assert!(matches!(
                require_token_hash(hash),
                Err(MetaError::Invalid(_))
            ));
        }
    }

    #[test]
    fn profile_fields_are_bounded() {
        assert!(check_profile(&"n".repeat(DISPLAY_NAME_MAX), "a@example.test").is_ok());
        assert!(check_profile(&"n".repeat(DISPLAY_NAME_MAX + 1), "a@example.test").is_err());
        assert!(check_profile("", "a@example.test").is_err());
        assert!(check_profile("Name", "no-at-sign.example").is_err());
        assert!(check_profile("Name", "").is_err());
        let at_limit = format!("{}@x.io", "a".repeat(EMAIL_MAX - 5));
        assert!(check_profile("Name", &at_limit).is_ok());
        let over = format!("{}@x.io", "a".repeat(EMAIL_MAX - 4));
        assert!(check_profile("Name", &over).is_err());
    }

    #[test]
    fn stored_lists_round_trip_and_reject_corruption() {
        let items = vec!["models:read".to_owned(), "models:write".to_owned()];
        let text = encode_list(&items).expect("encode");
        assert_eq!(decode_list(&text, "scopes").expect("decode"), items);
        assert!(matches!(
            decode_list("not json", "scopes"),
            Err(MetaError::Invalid(_))
        ));
    }

    #[test]
    fn require_changed_reports_a_missing_row() {
        assert!(require_changed(1).is_ok());
        assert!(matches!(require_changed(0), Err(MetaError::NotFound)));
    }
}
