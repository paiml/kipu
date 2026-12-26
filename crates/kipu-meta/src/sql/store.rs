// SPDX-License-Identifier: Apache-2.0
//! The `MetadataStore` operations: accounts, sessions, tokens, repositories, commits and audit.
//!
//! Every commit runs in one write transaction, so concurrent writers queue instead of failing on
//! a stale read.

use std::collections::HashMap;
use std::str::FromStr;

use async_trait::async_trait;
use kipu_core::{Algorithm, Digest, EntityId, IdKind, Visibility};
use sqlx::Row;

use super::signing::put_signatures;
use super::{admin, lifecycle, locations, transfer};
use super::{begin_write, write_one, Conn, Db, DbRow, Pool, Store};
use crate::validate::{fold_handle, require_algorithm, require_repo_name, validate_commit};
use crate::{
    Account, AccountState, AdminChange, AuditEvent, BackendTotals, BlobRecord, CommitRequest,
    EntryRow, MetaError, MetadataStore, NewAccount, NewRepo, NewSession, NewToken, NewUpload,
    RefRecord, Repo, RepoState, Result, RevisionRecord, Session, SystemStats, Token, Tombstone,
    Upload, UploadState,
};

const DEFAULT_BRANCH: &str = "main";
/// Length of a SHA-256 digest written as lowercase hex.
pub(crate) const HASH_HEX_LEN: usize = 64;
pub(crate) const DISPLAY_NAME_MAX: usize = 100;
pub(crate) const EMAIL_MAX: usize = 254;

const ACCOUNT_SELECT: &str =
    "SELECT id, handle, display_name, email, password_hash, instance_admin, \
     state, created_at FROM accounts WHERE handle = $1";
const REPO_SELECT: &str = "SELECT id, namespace, name, visibility, storage_backend, \
     default_branch, state, deleted_at FROM repos WHERE namespace = $1 AND name = $2";
const INSERT_NAMESPACE: &str =
    "INSERT INTO namespaces (handle, kind, owner_id) VALUES ($1, 'account', $2)";
const INSERT_ACCOUNT: &str = "INSERT INTO accounts \
     (id, handle, display_name, email, password_hash, instance_admin, state, created_at) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";
const INSERT_REPO: &str = "INSERT INTO repos \
     (id, namespace, name, visibility, storage_backend, default_branch, state) \
     VALUES ($1, $2, $3, $4, $5, $6, $7)";
const REPO_BACKEND: &str = "SELECT storage_backend FROM repos WHERE id = $1";
const INSERT_REVISION: &str = "INSERT INTO revisions \
     (repo_id, id, manifest_bytes, author_id, created_at) VALUES ($1, $2, $3, $4, $5) \
     ON CONFLICT (repo_id, id) DO NOTHING";
const INSERT_ENTRY: &str = "INSERT INTO revision_entries \
     (repo_id, revision_id, path, blake3, size, mode) VALUES ($1, $2, $3, $4, $5, $6)";
const INSERT_PARENT: &str = "INSERT INTO revision_parents (repo_id, revision_id, parent_id) \
     VALUES ($1, $2, $3) ON CONFLICT (repo_id, revision_id, parent_id) DO NOTHING";
const CREATE_REF: &str = "INSERT INTO refs (repo_id, name, revision_id, updated_at, updated_by) \
     VALUES ($1, $2, $3, $4, $5) ON CONFLICT (repo_id, name) DO NOTHING";
const ADVANCE_REF: &str = "UPDATE refs SET revision_id = $1, updated_at = $2, updated_by = $3 \
     WHERE repo_id = $4 AND name = $5 AND revision_id = $6";
const READ_REF: &str = "SELECT revision_id FROM refs WHERE repo_id = $1 AND name = $2";
const INSERT_AUDIT: &str =
    "INSERT INTO audit_events (at, actor, action, target, detail, ip) VALUES ($1, $2, $3, $4, $5, $6)";
const LIST_AUDIT: &str = "SELECT at, actor, action, target, detail, ip \
     FROM audit_events ORDER BY id DESC LIMIT $1";
pub(super) const ACCOUNT_BY_ID: &str =
    "SELECT id, handle, display_name, email, password_hash, instance_admin, \
     state, created_at FROM accounts WHERE id = $1";
const UPDATE_PROFILE: &str = "UPDATE accounts SET display_name = $1, email = $2 \
     WHERE id = $3 AND state <> 'erased'";
const UPDATE_PASSWORD: &str = "UPDATE accounts SET password_hash = $1 \
     WHERE id = $2 AND state <> 'erased'";
const INSERT_SESSION: &str =
    "INSERT INTO sessions (id, account_id, ip, user_agent, created_at, expires_at) \
     VALUES ($1, $2, $3, $4, $5, $6)";
const LIVE_SESSION: &str = "SELECT id, account_id, ip, user_agent, created_at, expires_at \
     FROM sessions WHERE id = $1 AND expires_at > $2";
const DELETE_SESSION: &str = "DELETE FROM sessions WHERE id = $1";
const DELETE_ACCOUNT_SESSIONS: &str = "DELETE FROM sessions WHERE account_id = $1";
const DELETE_EXPIRED_SESSIONS: &str = "DELETE FROM sessions WHERE expires_at <= $1";
const INSERT_TOKEN: &str = "INSERT INTO tokens \
     (id, owner_id, name, token_hash, scopes, namespaces, expires_at, created_at) \
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)";
const LIST_TOKENS: &str = "SELECT id, owner_id, name, scopes, namespaces, created_at, expires_at, \
     last_used_at FROM tokens WHERE owner_id = $1 ORDER BY created_at DESC, id DESC";
const LIVE_TOKEN: &str = "SELECT id, owner_id, name, scopes, namespaces, created_at, expires_at, \
     last_used_at FROM tokens WHERE token_hash = $1 AND expires_at > $2";
const REVOKE_TOKEN: &str = "DELETE FROM tokens WHERE owner_id = $1 AND id = $2";
const TOUCH_TOKEN: &str = "UPDATE tokens SET last_used_at = $1 WHERE id = $2";

#[async_trait]
impl MetadataStore for Store {
    async fn migrate(&self) -> Result<()> {
        super::MIGRATOR
            .run(&self.pool)
            .await
            .map_err(|e| MetaError::Db(e.into()))
    }

    async fn claim_server(&self) -> Result<bool> {
        self.take_server_lock().await
    }

    async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let value: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(value)
    }

    async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ($1, $2) \
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
        )
        .bind(key)
        .bind(value)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn create_account(&self, new: NewAccount) -> Result<Account> {
        let account = account_from_new(new)?;
        let mut tx = begin_write(&self.pool).await?;
        insert_account(&mut tx, &account).await?;
        tx.commit().await?;
        Ok(account)
    }

    async fn list_accounts(&self, limit: u32) -> Result<Vec<Account>> {
        admin::list_accounts(&self.pool, limit).await
    }

    async fn set_instance_admin(&self, id: EntityId, admin: bool) -> Result<AdminChange> {
        admin::set_instance_admin(&self.pool, id, admin).await
    }

    async fn system_stats(&self) -> Result<SystemStats> {
        admin::system_stats(&self.pool).await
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
        let found: Option<i64> = sqlx::query_scalar(
            "SELECT CAST(1 AS BIGINT) FROM blobs WHERE blake3 = $1 AND state = 'present'",
        )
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

    async fn revision_by_prefix(&self, repo_id: EntityId, hex: &str) -> Result<Option<Digest>> {
        transfer::revision_by_prefix(&self.pool, repo_id, hex).await
    }

    async fn revision_sha256s(
        &self,
        repo_id: EntityId,
        revision: Digest,
    ) -> Result<HashMap<Digest, Digest>> {
        transfer::revision_sha256s(&self.pool, repo_id, revision).await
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
        let mut tx = begin_write(&self.pool).await?;
        write_revision(&mut tx, &req).await?;
        put_signatures(&mut tx, req.repo_id, req.revision_id, &req.signatures).await?;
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
    match err.as_database_error() {
        Some(db) if db.is_unique_violation() => MetaError::NameTaken,
        Some(db) if db.is_foreign_key_violation() => MetaError::NotFound,
        _ => MetaError::Db(err),
    }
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

/// A new active account with its id, its folded handle and the time of its creation.
pub(super) fn account_from_new(new: NewAccount) -> Result<Account> {
    Ok(Account {
        id: EntityId::generate(IdKind::Account),
        handle: fold_handle(&new.handle)?,
        display_name: new.display_name,
        email: new.email,
        password_hash: new.password_hash,
        instance_admin: new.instance_admin,
        state: AccountState::Active,
        created_at: timestamp_now(),
    })
}

pub(super) async fn insert_account(conn: &mut Conn, account: &Account) -> Result<()> {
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

async fn insert_repo(pool: &Pool, repo: &Repo) -> Result<()> {
    let insert = sqlx::query(INSERT_REPO)
        .bind(repo.id.to_string())
        .bind(&repo.namespace)
        .bind(&repo.name)
        .bind(repo.visibility.as_str())
        .bind(&repo.storage_backend)
        .bind(&repo.default_branch)
        .bind(repo.state.as_str());
    write_one(pool, insert).await.map_err(classify)?;
    Ok(())
}

pub(crate) fn account_from_row(row: &DbRow) -> Result<Account> {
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

pub(crate) fn repo_from_row(row: &DbRow) -> Result<Repo> {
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

pub(super) fn audit_from_row(row: &DbRow) -> Result<AuditEvent> {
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
pub(crate) fn require_changed(rows: u64) -> Result<()> {
    if rows == 0 {
        return Err(MetaError::NotFound);
    }
    Ok(())
}

/// Check a profile's display name and email before they are stored.
pub(crate) fn check_profile(display_name: &str, email: &str) -> Result<()> {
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
pub(crate) fn require_token_hash(hash: &str) -> Result<()> {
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
pub(crate) fn encode_list(items: &[String]) -> Result<String> {
    serde_json::to_string(items).map_err(|e| MetaError::Invalid(e.to_string()))
}

/// Decode a JSON array read from a token column.
pub(crate) fn decode_list(text: &str, what: &str) -> Result<Vec<String>> {
    serde_json::from_str(text)
        .map_err(|_| MetaError::Invalid(format!("stored {what} is malformed: {text}")))
}

async fn insert_token(pool: &Pool, token: &Token, token_hash: &str) -> Result<()> {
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

fn session_from_row(row: &DbRow) -> Result<Session> {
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

fn token_from_row(row: &DbRow) -> Result<Token> {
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
async fn write_revision(conn: &mut Conn, req: &CommitRequest) -> Result<()> {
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
async fn insert_parent(conn: &mut Conn, req: &CommitRequest) -> Result<()> {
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
async fn repo_backend(conn: &mut Conn, req: &CommitRequest) -> Result<String> {
    let backend: Option<String> = sqlx::query_scalar(REPO_BACKEND)
        .bind(req.repo_id.to_string())
        .fetch_optional(&mut *conn)
        .await?;
    backend.ok_or(MetaError::NotFound)
}

/// Check that an entry's blob is located on the repository's backend with the declared size.
async fn check_blob(conn: &mut Conn, backend: &str, entry: &EntryRow) -> Result<()> {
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

async fn insert_entry(conn: &mut Conn, req: &CommitRequest, entry: &EntryRow) -> Result<()> {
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
async fn move_ref(conn: &mut Conn, req: &CommitRequest) -> Result<()> {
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

async fn create_ref(conn: &mut Conn, req: &CommitRequest) -> Result<bool> {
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

async fn advance_ref(conn: &mut Conn, req: &CommitRequest, expected: Digest) -> Result<bool> {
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
    E: sqlx::Executor<'c, Database = Db>,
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
