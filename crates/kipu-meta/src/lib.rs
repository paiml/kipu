// SPDX-License-Identifier: Apache-2.0
//! Metadata store: the `MetadataStore` trait, its record types and error type.
//!
//! Implementations live in [`sqlite`] and [`postgres`]. The shared [`conformance`] suite is what every
//! implementation must pass.

mod access;
mod backup;
mod backup_format;
mod backup_tables;
pub mod conformance;
mod conformance_access;
mod conformance_admin;
mod conformance_backup;
mod conformance_gc;
mod conformance_identities;
mod conformance_jobs;
mod conformance_lifecycle;
mod conformance_locations;
mod conformance_moves;
mod conformance_orgs;
mod conformance_privacy;
mod conformance_search;
mod conformance_signing;
mod conformance_teams;
mod conformance_transfer;
mod identities;
mod lifecycle;
mod maintenance;
mod orgs;
#[allow(clippy::duplicate_mod)] // Both stores compile the statements in `sql`.
pub mod postgres;
mod privacy;
mod search;
mod signing;
#[allow(clippy::duplicate_mod)] // Both stores compile the statements in `sql`.
pub mod sqlite;
mod teams;
mod transfer;
mod validate;

use std::collections::HashMap;
use std::str::FromStr;

use async_trait::async_trait;
use kipu_core::{CoreError, Digest, EntityId, Visibility};

pub use access::{AccessStore, HeldGrant, PasswordReset, SuspendedBy, Suspension};
pub use backup::{
    BackupEnd, BackupError, BackupHeader, BackupStore, BACKUP_FORMAT, BACKUP_VERSION,
};
pub use identities::{Identity, IdentityStore, MappedTeam, NewIdentity, TeamSync, Unlinked};
pub use lifecycle::Tombstone;
pub use maintenance::{
    BackendSwitch, BlobMark, Job, JobKind, JobState, MaintenanceStore, RevisionMarks,
};
pub use orgs::{
    FieldVisibility, Invitation, InviteOutcome, Member, MemberChange, Org, OrgDeletion, OrgProfile,
    OrgStore,
};
pub use postgres::PgStore;
pub use privacy::{
    AuthoredRevision, EraseBlocker, EraseOutcome, OwnedRepo, PersonalData, PrivacyStore,
    SessionInfo, PSEUDONYM_PREFIX,
};
pub use search::{
    index_text, words, Audience, FoundHead, FoundModel, ModelCounts, ModelFilter, ModelIndex,
    ModelPage, ModelSort, ModelStart, SearchStore, MAX_INDEX_TEXT,
};
pub use signing::{KeyOwner, NewSignature, SigningKey, SigningStore, StoredSignature};
pub use sqlite::SqliteStore;
pub use teams::{AccountGrants, RepoGrant, Subject, Team, TeamStore};
pub use transfer::{NewUpload, RefRecord, RevisionRecord, Upload, UploadState};

/// Setting key that records whether the setup wizard has finished.
pub const SETUP_COMPLETE_KEY: &str = "setup_complete";

/// Failures raised by a metadata store.
#[derive(Debug, thiserror::Error)]
pub enum MetaError {
    /// A handle, namespace or repository name is already in use.
    #[error("name already taken")]
    NameTaken,
    /// The referenced record does not exist.
    #[error("not found")]
    NotFound,
    /// The reference no longer points at the expected revision; `current` is its actual head.
    #[error("reference moved")]
    RefMoved {
        /// The revision the reference points at now, if any.
        current: Option<Digest>,
    },
    /// The database rejected or failed the statement.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// The request or stored data violates an invariant.
    #[error("invalid: {0}")]
    Invalid(String),
}

/// Result alias for metadata operations.
pub type Result<T> = std::result::Result<T, MetaError>;

/// Lifecycle state of an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountState {
    /// The account can sign in.
    Active,
    /// Sign-in is blocked, by an administrator or by the sign-in service.
    Suspended,
    /// The personal data was erased; the handle remains reserved.
    Erased,
}

impl AccountState {
    /// Stable lowercase name used in storage.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Erased => "erased",
        }
    }
}

impl FromStr for AccountState {
    type Err = CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, CoreError> {
        match s {
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            "erased" => Ok(Self::Erased),
            _ => Err(CoreError::UnknownValue(s.to_owned())),
        }
    }
}

/// Lifecycle state of a repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepoState {
    /// Normal state.
    Active,
    /// Deleted by its owner and restorable.
    SoftDeleted,
    /// Hidden by an operator.
    TakenDown,
}

impl RepoState {
    /// Stable lowercase name used in storage.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::SoftDeleted => "soft_deleted",
            Self::TakenDown => "taken_down",
        }
    }
}

impl FromStr for RepoState {
    type Err = CoreError;

    fn from_str(s: &str) -> std::result::Result<Self, CoreError> {
        match s {
            "active" => Ok(Self::Active),
            "soft_deleted" => Ok(Self::SoftDeleted),
            "taken_down" => Ok(Self::TakenDown),
            _ => Err(CoreError::UnknownValue(s.to_owned())),
        }
    }
}

/// Input for [`MetadataStore::create_account`].
#[derive(Clone, PartialEq, Eq)]
pub struct NewAccount {
    /// Requested handle; stored case-folded.
    pub handle: String,
    /// Name shown on the profile.
    pub display_name: String,
    /// Contact address.
    pub email: String,
    /// Argon2id hash of the password.
    pub password_hash: String,
    /// Whether the account holds the instance-administrator role.
    pub instance_admin: bool,
}

/// A stored account.
#[derive(Clone, PartialEq, Eq)]
pub struct Account {
    /// Identifier with the `acct_` prefix.
    pub id: EntityId,
    /// Case-folded handle.
    pub handle: String,
    /// Name shown on the profile.
    pub display_name: String,
    /// Contact address.
    pub email: String,
    /// Argon2id hash of the password.
    pub password_hash: String,
    /// Whether the account holds the instance-administrator role.
    pub instance_admin: bool,
    /// Lifecycle state.
    pub state: AccountState,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
}

/// Input for [`MetadataStore::create_repo`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRepo {
    /// Owning namespace; stored case-folded.
    pub namespace: String,
    /// Repository name, unique within the namespace.
    pub name: String,
    /// Who can see the repository.
    pub visibility: Visibility,
    /// Name of the blob backend that holds the file bytes.
    pub storage_backend: String,
}

/// A stored repository.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repo {
    /// Identifier with the `repo_` prefix.
    pub id: EntityId,
    /// Case-folded owning namespace.
    pub namespace: String,
    /// Repository name.
    pub name: String,
    /// Who can see the repository.
    pub visibility: Visibility,
    /// Name of the blob backend that holds the file bytes.
    pub storage_backend: String,
    /// Branch that `main`-style defaults point at; `main` unless changed.
    pub default_branch: String,
    /// Lifecycle state.
    pub state: RepoState,
    /// Deletion time when soft-deleted.
    pub deleted_at: Option<String>,
}

/// A blob known to the store, identified by its BLAKE3 digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRecord {
    /// Content address; must use BLAKE3.
    pub blake3: Digest,
    /// Optional SHA-256 recorded for compatibility; must use SHA-256.
    pub sha256: Option<Digest>,
    /// Size in bytes.
    pub size: u64,
    /// Backend that holds the bytes. Set to the asked-for backend by [`MetadataStore::blob_on`].
    pub backend: String,
}

/// What one backend holds, for the storage administration page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendTotals {
    /// Name of the backend.
    pub backend: String,
    /// Present blobs located on the backend.
    pub blobs: u64,
    /// Bytes of those blobs.
    pub bytes: u64,
    /// Repositories that use the backend, in any lifecycle state.
    pub repos: u64,
}

/// One file of a revision, as listed in its manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    /// Repository path, `/`-separated.
    pub path: String,
    /// Content digest of the file.
    pub blake3: Digest,
    /// Size in bytes; must equal the stored blob's size.
    pub size: u64,
    /// `file` or `exec`.
    pub mode: String,
}

/// A commit: a revision and the compare-and-swap that publishes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRequest {
    /// Repository that receives the revision.
    pub repo_id: EntityId,
    /// Full reference name, `refs/heads/...` or `refs/tags/...`.
    pub ref_name: String,
    /// Head the caller expects; `None` creates the reference.
    pub expected_head: Option<Digest>,
    /// BLAKE3 digest of `manifest_bytes`.
    pub revision_id: Digest,
    /// Canonical manifest, stored verbatim.
    pub manifest_bytes: Vec<u8>,
    /// Account that made the commit.
    pub author: EntityId,
    /// RFC 3339 UTC timestamp from the manifest.
    pub created_at: String,
    /// Files of the revision; every blob must already be stored.
    pub entries: Vec<EntryRow>,
    /// Signatures over the revision id, already checked by the caller.
    pub signatures: Vec<NewSignature>,
}

/// Input for [`MetadataStore::create_session`].
#[derive(Clone, PartialEq, Eq)]
pub struct NewSession {
    /// Lowercase hex SHA-256 of the cookie value; the cookie itself is never stored.
    pub id_hash: String,
    /// The account that signed in.
    pub account_id: EntityId,
    /// Client address, when known.
    pub ip: Option<String>,
    /// Client `User-Agent`, when sent.
    pub user_agent: Option<String>,
    /// RFC 3339 UTC timestamp after which the session is dead.
    pub expires_at: String,
}

/// A stored web session.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    /// Lowercase hex SHA-256 of the cookie value.
    pub id_hash: String,
    /// The account that signed in.
    pub account_id: EntityId,
    /// Client address, when known.
    pub ip: Option<String>,
    /// Client `User-Agent`, when sent.
    pub user_agent: Option<String>,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
    /// RFC 3339 UTC timestamp after which the session is dead.
    pub expires_at: String,
}

/// Input for [`MetadataStore::create_token`].
#[derive(Clone, PartialEq, Eq)]
pub struct NewToken {
    /// The owning account or organization id.
    pub owner_id: String,
    /// Label shown on the token page; unique per owner.
    pub name: String,
    /// Lowercase hex SHA-256 of the token; the token itself is never stored.
    pub token_hash: String,
    /// Granted scopes, such as `models:read`.
    pub scopes: Vec<String>,
    /// Namespaces the token is limited to; empty means no restriction.
    pub namespaces: Vec<String>,
    /// RFC 3339 UTC timestamp after which the token is refused.
    pub expires_at: String,
}

/// A stored API token, without its secret or its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Identifier with the `tok_` prefix.
    pub id: EntityId,
    /// The owning account or organization id.
    pub owner_id: String,
    /// Label shown on the token page.
    pub name: String,
    /// Granted scopes.
    pub scopes: Vec<String>,
    /// Namespaces the token is limited to; empty means no restriction.
    pub namespaces: Vec<String>,
    /// RFC 3339 UTC timestamp.
    pub created_at: String,
    /// RFC 3339 UTC timestamp after which the token is refused.
    pub expires_at: String,
    /// When the token last authenticated a request.
    pub last_used_at: Option<String>,
}

/// One entry in the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEvent {
    /// RFC 3339 UTC timestamp.
    pub at: String,
    /// Who acted, such as an `acct_` id or `system`.
    pub actor: String,
    /// What happened, such as `token.create`.
    pub action: String,
    /// What it happened to.
    pub target: String,
    /// Free-form detail, usually JSON text.
    pub detail: String,
    /// Client address, when known.
    pub ip: Option<String>,
}

/// Totals shown on the administration overview.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemStats {
    /// Models that are not deleted.
    pub models: u64,
    /// Models in the deleted list, which can still be restored.
    pub deleted_models: u64,
    /// Commits across every model.
    pub revisions: u64,
    /// Stored files, counted once however many models hold them.
    pub blobs: u64,
    /// Bytes of the stored files, counted once however many models hold them.
    pub blob_bytes: u64,
    /// Accounts of every state.
    pub accounts: u64,
    /// Accounts that hold the instance-administrator role.
    pub admins: u64,
}

/// What [`MetadataStore::set_instance_admin`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminChange {
    /// The role was granted or taken away.
    Changed,
    /// The account already was as asked.
    Unchanged,
    /// Refused: the account is the last administrator, and an instance needs one.
    LastAdmin,
    /// No such account.
    NotFound,
}

/// Control-plane storage: settings, accounts, repositories, revisions, refs and audit.
#[async_trait]
pub trait MetadataStore:
    OrgStore
    + AccessStore
    + TeamStore
    + MaintenanceStore
    + SearchStore
    + BackupStore
    + SigningStore
    + PrivacyStore
    + IdentityStore
{
    /// Apply every pending schema migration. Safe to call repeatedly.
    async fn migrate(&self) -> Result<()>;
    /// Claim the database for this server for as long as the store lives. False when another
    /// running server has it: jobs and locks inside a server do not reach across servers.
    async fn claim_server(&self) -> Result<bool>;
    /// Read an instance setting.
    async fn get_setting(&self, key: &str) -> Result<Option<String>>;
    /// Create or overwrite an instance setting.
    async fn set_setting(&self, key: &str, value: &str) -> Result<()>;
    /// Whether the setup wizard has finished; false until `setup_complete` is `true`.
    async fn is_setup_complete(&self) -> Result<bool> {
        Ok(self.get_setting(SETUP_COMPLETE_KEY).await?.as_deref() == Some("true"))
    }
    /// Create an account. The handle is case-folded; `NameTaken` if it is in use.
    async fn create_account(&self, new: NewAccount) -> Result<Account>;
    /// Every account, ordered by handle, up to `limit`.
    async fn list_accounts(&self, limit: u32) -> Result<Vec<Account>>;
    /// Grant or take away the instance-administrator role. The last administrator keeps it.
    async fn set_instance_admin(&self, id: EntityId, admin: bool) -> Result<AdminChange>;
    /// Totals over the whole instance.
    async fn system_stats(&self) -> Result<SystemStats>;
    /// Look up an account by handle, ignoring case.
    async fn get_account_by_handle(&self, handle: &str) -> Result<Option<Account>>;
    /// Look up an account by id.
    async fn get_account(&self, id: EntityId) -> Result<Option<Account>>;
    /// Replace an account's display name and email. `NotFound` if the account is missing.
    async fn update_account_profile(
        &self,
        id: EntityId,
        display_name: &str,
        email: &str,
    ) -> Result<()>;
    /// Replace an account's password hash. `NotFound` if the account is missing.
    async fn update_password_hash(&self, id: EntityId, password_hash: &str) -> Result<()>;
    /// Store a new session.
    async fn create_session(&self, new: NewSession) -> Result<()>;
    /// The session with this hash, unless it expired at or before `now`.
    async fn get_live_session(&self, id_hash: &str, now: &str) -> Result<Option<Session>>;
    /// Remove one session; removing a missing session is not an error.
    async fn delete_session(&self, id_hash: &str) -> Result<()>;
    /// Remove every session of an account and return how many there were.
    async fn delete_sessions_for_account(&self, account_id: EntityId) -> Result<u64>;
    /// Remove sessions that expired at or before `now` and return how many there were.
    async fn delete_expired_sessions(&self, now: &str) -> Result<u64>;
    /// Store a token's hash. `NameTaken` if the owner already has a token with this name.
    async fn create_token(&self, new: NewToken) -> Result<Token>;
    /// Tokens of an owner, newest first.
    async fn list_tokens(&self, owner_id: &str) -> Result<Vec<Token>>;
    /// The token with this hash, unless it expired at or before `now`.
    async fn get_live_token(&self, token_hash: &str, now: &str) -> Result<Option<Token>>;
    /// Delete a token of `owner_id`. False when no such token exists for that owner.
    async fn revoke_token(&self, owner_id: &str, token_id: EntityId) -> Result<bool>;
    /// Record that a token authenticated a request at `now`.
    async fn touch_token(&self, token_id: EntityId, now: &str) -> Result<()>;
    /// Create a repository on the default branch; `NameTaken` if the name exists.
    async fn create_repo(&self, new: NewRepo) -> Result<Repo>;
    /// Look up a repository by namespace and name, ignoring case in the namespace.
    async fn get_repo(&self, namespace: &str, name: &str) -> Result<Option<Repo>>;
    /// Record a blob on `record.backend`. Recording the same digest on another backend adds a
    /// location; recording it on the same backend again is a no-op.
    async fn put_blob_record(&self, record: BlobRecord) -> Result<()>;
    /// The present blob with this digest, if it is located on `backend`.
    async fn blob_on(&self, blake3: Digest, backend: &str) -> Result<Option<BlobRecord>>;
    /// Backends that hold the present blob, the backend it was first recorded on first.
    async fn blob_backends(&self, blake3: Digest) -> Result<Vec<String>>;
    /// Blob and repository totals for every backend that holds a blob or is used by a repository.
    async fn backend_totals(&self) -> Result<Vec<BackendTotals>>;
    /// Whether a present blob with this BLAKE3 digest is stored.
    async fn blob_exists(&self, blake3: Digest) -> Result<bool>;
    /// A repository by id, in any state.
    async fn get_repo_by_id(&self, id: EntityId) -> Result<Option<Repo>>;
    /// Active repositories after `(namespace, name)`, ordered by namespace then name.
    async fn list_repos(&self, after: Option<(&str, &str)>, limit: u32) -> Result<Vec<Repo>>;
    /// The present blob with this BLAKE3 digest.
    async fn get_blob(&self, blake3: Digest) -> Result<Option<BlobRecord>>;
    /// A revision of a repository, with its manifest bytes.
    async fn get_revision(&self, repo_id: EntityId, id: Digest) -> Result<Option<RevisionRecord>>;
    /// The revision of a repository whose id starts with `hex`, 40 or more lowercase hexadecimal
    /// digits of its BLAKE3 digest. `None` for shorter or other text, and when two ids match.
    async fn revision_by_prefix(&self, repo_id: EntityId, hex: &str) -> Result<Option<Digest>>;
    /// The SHA-256 of the files of a revision by their BLAKE3 digest, where one is recorded.
    async fn revision_sha256s(
        &self,
        repo_id: EntityId,
        revision: Digest,
    ) -> Result<HashMap<Digest, Digest>>;
    /// The files of a revision, ordered by path.
    async fn list_entries(&self, repo_id: EntityId, revision: Digest) -> Result<Vec<EntryRow>>;
    /// File count and total size in bytes of one revision.
    async fn revision_totals(&self, repo_id: EntityId, revision: Digest) -> Result<(u64, u64)>;
    /// How many revisions the repository holds.
    async fn count_revisions(&self, repo_id: EntityId) -> Result<u64>;
    /// Branches and tags of a repository, ordered by name.
    async fn list_refs(&self, repo_id: EntityId) -> Result<Vec<RefRecord>>;
    /// Open an upload session for one blob.
    async fn create_upload(&self, new: NewUpload) -> Result<()>;
    /// An upload session by id, in any state.
    async fn get_upload(&self, id: EntityId) -> Result<Option<Upload>>;
    /// The open, unexpired session of `account_id` for `blake3` in `repo_id`, if any.
    async fn find_open_upload(
        &self,
        repo_id: EntityId,
        account_id: EntityId,
        blake3: Digest,
        now: &str,
    ) -> Result<Option<Upload>>;
    /// Move an open session to `state`. False when the session was not open.
    async fn set_upload_state(&self, id: EntityId, state: UploadState) -> Result<bool>;
    /// Abort every open session that lapsed at or before `now`; returns their ids.
    async fn expire_uploads(&self, now: &str) -> Result<Vec<EntityId>>;
    /// Store a revision and its entries, and move the reference by compare-and-swap, in one
    /// transaction. Returns the previous head. `RefMoved` when the head is not `expected_head`.
    async fn commit_revision(&self, req: CommitRequest) -> Result<Option<Digest>>;
    /// The revision a reference points at, if the reference exists.
    async fn get_ref(&self, repo_id: EntityId, name: &str) -> Result<Option<Digest>>;
    /// Append an audit event. Events are never updated, and are deleted only by
    /// [`PrivacyStore::delete_audit_before`].
    async fn append_audit(&self, event: AuditEvent) -> Result<()>;
    /// The most recent audit events, newest first.
    async fn list_audit(&self, limit: u32) -> Result<Vec<AuditEvent>>;

    /// Create a tag at a revision of the repository. `false` when the name is already used: a
    /// tag never moves.
    async fn create_tag(
        &self,
        repo_id: EntityId,
        name: &str,
        revision: Digest,
        by: EntityId,
        at: &str,
    ) -> Result<bool>;

    /// Remove a branch or tag; `false` when it did not exist.
    async fn delete_ref(&self, repo_id: EntityId, name: &str) -> Result<bool>;

    /// Change who can see a repository; `false` when it does not exist.
    async fn set_visibility(&self, repo_id: EntityId, visibility: Visibility) -> Result<bool>;

    /// Move a repository between lifecycle states, stamping `deleted_at`; `false` when it was not
    /// in state `from`.
    async fn transition_repo(
        &self,
        repo_id: EntityId,
        from: RepoState,
        to: RepoState,
        deleted_at: Option<&str>,
    ) -> Result<bool>;

    /// Repositories in a lifecycle state, ordered by namespace and name.
    async fn list_repos_in_state(&self, state: RepoState, limit: u32) -> Result<Vec<Repo>>;

    /// Remove a soft-deleted repository with its revisions, references and grants. Blob rows stay.
    /// `false` when the repository is not soft-deleted.
    async fn delete_repo_rows(&self, repo_id: EntityId) -> Result<bool>;

    /// `(namespace, name)` of every repository whose revisions list the blob.
    async fn blob_repos(&self, blake3: Digest) -> Result<Vec<(String, String)>>;

    /// Mark a blob purged, remove its locations on every backend and write its tombstone;
    /// `false` when it was not present.
    async fn purge_blob(
        &self,
        blake3: Digest,
        reason: &str,
        at: &str,
        refuse_reupload: bool,
    ) -> Result<bool>;

    /// The tombstone a purge left for a blob.
    async fn tombstone(&self, blake3: Digest) -> Result<Option<Tombstone>>;

    /// Digests of purged blobs among the files of one revision.
    async fn purged_digests(&self, repo_id: EntityId, revision: Digest) -> Result<Vec<Digest>>;
}

impl std::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAccount")
            .field("handle", &self.handle)
            .field("password_hash", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account")
            .field("id", &self.id)
            .field("handle", &self.handle)
            .field("password_hash", &"<redacted>")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NewSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSession")
            .field("account_id", &self.account_id)
            .field("id_hash", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("account_id", &self.account_id)
            .field("id_hash", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for NewToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewToken")
            .field("owner_id", &self.owner_id)
            .field("name", &self.name)
            .field("token_hash", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_states_round_trip_and_reject_unknown() {
        for state in [
            AccountState::Active,
            AccountState::Suspended,
            AccountState::Erased,
        ] {
            assert_eq!(state.as_str().parse::<AccountState>().unwrap(), state);
        }
        assert!("deleted".parse::<AccountState>().is_err());
    }

    #[test]
    fn repo_states_round_trip_and_reject_unknown() {
        for state in [
            RepoState::Active,
            RepoState::SoftDeleted,
            RepoState::TakenDown,
        ] {
            assert_eq!(state.as_str().parse::<RepoState>().unwrap(), state);
        }
        assert!("archived".parse::<RepoState>().is_err());
    }
    #[test]
    fn debug_output_redacts_password_hash() {
        let account = NewAccount {
            handle: "ada".into(),
            display_name: "Ada".into(),
            email: "ada@example.org".into(),
            password_hash: "$argon2id$secret".into(),
            instance_admin: false,
        };
        let shown = format!("{account:?}");
        assert!(!shown.contains("argon2id"));
        assert!(shown.contains("<redacted>"));
    }
}
