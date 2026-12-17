-- Kipu metadata schema, version 1 (SQLite dialect).
--
-- Conventions:
--   * Entity ids are stored in their prefixed text form (acct_..., repo_...).
--   * Revision ids and reference targets are full digest strings (blake3:<hex>).
--   * Blob and entry digests are bare lowercase hex; the column name names the algorithm.
--   * Timestamps are RFC 3339 UTC text with a trailing Z.
--   * Handles are stored case-folded (lowercase). The CHECK constraints enforce it.
--   * Revisions are scoped to a repository, so identical manifests may exist in two repositories.
--   * Polymorphic owners (namespace owners, token owners, grant subjects) carry no foreign key.

CREATE TABLE settings (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);

-- One row per handle, shared by accounts and organizations.
CREATE TABLE namespaces (
    handle   TEXT PRIMARY KEY NOT NULL CHECK (handle <> '' AND handle = lower(handle)),
    kind     TEXT NOT NULL CHECK (kind IN ('account', 'org')),
    owner_id TEXT NOT NULL
);

CREATE TABLE accounts (
    id            TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 5) = 'acct_'),
    handle        TEXT NOT NULL UNIQUE REFERENCES namespaces (handle),
    display_name  TEXT NOT NULL,
    email         TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    totp_secret   TEXT,
    state         TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'erased')),
    created_at    TEXT NOT NULL,
    CHECK (handle = lower(handle))
);

CREATE TABLE orgs (
    id                       TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'org_'),
    namespace                TEXT NOT NULL UNIQUE REFERENCES namespaces (handle),
    display_name             TEXT NOT NULL DEFAULT '',
    display_name_visibility  TEXT NOT NULL DEFAULT 'public'
        CHECK (display_name_visibility IN ('public', 'signed_in', 'members')),
    description              TEXT NOT NULL DEFAULT '',
    description_visibility   TEXT NOT NULL DEFAULT 'public'
        CHECK (description_visibility IN ('public', 'signed_in', 'members')),
    website                  TEXT NOT NULL DEFAULT '',
    website_visibility       TEXT NOT NULL DEFAULT 'public'
        CHECK (website_visibility IN ('public', 'signed_in', 'members')),
    default_storage          TEXT NOT NULL DEFAULT 'local' CHECK (default_storage <> ''),
    allow_member_repo_create INTEGER NOT NULL DEFAULT 0 CHECK (allow_member_repo_create IN (0, 1)),
    created_at               TEXT NOT NULL
);

CREATE TABLE memberships (
    org_id     TEXT NOT NULL REFERENCES orgs (id),
    account_id TEXT NOT NULL REFERENCES accounts (id),
    role       TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
    PRIMARY KEY (org_id, account_id)
);
CREATE INDEX memberships_by_account ON memberships (account_id);

CREATE TABLE teams (
    id     TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 5) = 'team_'),
    org_id TEXT NOT NULL REFERENCES orgs (id),
    name   TEXT NOT NULL CHECK (name <> ''),
    UNIQUE (org_id, name)
);

CREATE TABLE team_members (
    team_id    TEXT NOT NULL REFERENCES teams (id),
    account_id TEXT NOT NULL REFERENCES accounts (id),
    PRIMARY KEY (team_id, account_id)
);
CREATE INDEX team_members_by_account ON team_members (account_id);

-- Repository names are unique per namespace.
CREATE TABLE repos (
    id              TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 5) = 'repo_'),
    namespace       TEXT NOT NULL REFERENCES namespaces (handle),
    name            TEXT NOT NULL CHECK (name <> ''),
    visibility      TEXT NOT NULL
        CHECK (visibility IN ('public', 'view_only', 'internal', 'gated', 'private')),
    storage_backend TEXT NOT NULL CHECK (storage_backend <> ''),
    default_branch  TEXT NOT NULL DEFAULT 'main' CHECK (default_branch <> ''),
    state           TEXT NOT NULL DEFAULT 'active'
        CHECK (state IN ('active', 'soft_deleted', 'taken_down')),
    deleted_at      TEXT,
    UNIQUE (namespace, name)
);

CREATE TABLE repo_grants (
    repo_id      TEXT NOT NULL REFERENCES repos (id),
    subject_kind TEXT NOT NULL CHECK (subject_kind IN ('account', 'team')),
    subject_id   TEXT NOT NULL,
    role         TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    PRIMARY KEY (repo_id, subject_kind, subject_id)
);
CREATE INDEX repo_grants_by_subject ON repo_grants (subject_id);

CREATE TABLE redirects (
    old_namespace TEXT NOT NULL CHECK (old_namespace = lower(old_namespace)),
    old_name      TEXT NOT NULL,
    repo_id       TEXT NOT NULL REFERENCES repos (id),
    created_at    TEXT NOT NULL,
    PRIMARY KEY (old_namespace, old_name)
);
CREATE INDEX redirects_by_repo ON redirects (repo_id);

-- One row per BLAKE3 digest; deduplication is per backend.
CREATE TABLE blobs (
    blake3       TEXT PRIMARY KEY NOT NULL
        CHECK (length(blake3) = 64 AND blake3 NOT GLOB '*[^0-9a-f]*'),
    sha256       TEXT CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*')),
    size         INTEGER NOT NULL CHECK (size >= 0),
    backend      TEXT NOT NULL CHECK (backend <> ''),
    state        TEXT NOT NULL DEFAULT 'present' CHECK (state IN ('present', 'purged')),
    purged_at    TEXT,
    purge_reason TEXT,
    CHECK ((state = 'purged') = (purged_at IS NOT NULL))
);
CREATE INDEX blobs_by_backend ON blobs (backend, state);
CREATE INDEX blobs_by_sha256 ON blobs (sha256);

-- Manifests are stored verbatim and never change.
CREATE TABLE revisions (
    repo_id        TEXT NOT NULL REFERENCES repos (id),
    id             TEXT NOT NULL CHECK (substr(id, 1, 7) = 'blake3:' AND length(id) = 71),
    manifest_bytes BLOB NOT NULL,
    author_id      TEXT NOT NULL REFERENCES accounts (id),
    created_at     TEXT NOT NULL,
    PRIMARY KEY (repo_id, id)
);

CREATE TRIGGER revisions_no_update BEFORE UPDATE ON revisions
BEGIN
    SELECT RAISE(ABORT, 'revisions are immutable');
END;

-- Denormalized from the manifest for listing and search.
CREATE TABLE revision_entries (
    repo_id     TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    path        TEXT NOT NULL CHECK (path <> ''),
    blake3      TEXT NOT NULL REFERENCES blobs (blake3),
    size        INTEGER NOT NULL CHECK (size >= 0),
    mode        TEXT NOT NULL CHECK (mode IN ('file', 'exec')),
    PRIMARY KEY (repo_id, revision_id, path),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);
CREATE INDEX revision_entries_by_revision ON revision_entries (revision_id);

-- Moved only by compare-and-swap on the previous value.
CREATE TABLE refs (
    repo_id     TEXT NOT NULL REFERENCES repos (id),
    name        TEXT NOT NULL CHECK (name LIKE 'refs/heads/%' OR name LIKE 'refs/tags/%'),
    revision_id TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    updated_by  TEXT NOT NULL REFERENCES accounts (id),
    PRIMARY KEY (repo_id, name),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);

-- Public keys only.
CREATE TABLE signing_keys (
    id          TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'key_'),
    owner_kind  TEXT NOT NULL CHECK (owner_kind IN ('account', 'org')),
    owner_id    TEXT NOT NULL,
    alg         TEXT NOT NULL CHECK (alg = 'ed25519'),
    public_key  TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT
);

-- key_id has no foreign key: state unknown_key records signatures whose key is not known.
CREATE TABLE signatures (
    repo_id     TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    key_id      TEXT NOT NULL,
    alg         TEXT NOT NULL CHECK (alg = 'ed25519'),
    sig         TEXT NOT NULL,
    state       TEXT NOT NULL
        CHECK (state IN ('verified', 'unknown_key', 'invalid', 'revoked_key')),
    PRIMARY KEY (repo_id, revision_id, key_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);

CREATE TABLE upload_sessions (
    id         TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 3) = 'up_'),
    repo_id    TEXT NOT NULL REFERENCES repos (id),
    account_id TEXT NOT NULL REFERENCES accounts (id),
    blake3     TEXT NOT NULL,
    size       INTEGER NOT NULL CHECK (size >= 0),
    backend    TEXT NOT NULL,
    state      TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'completed', 'aborted')),
    expires_at TEXT NOT NULL
);
CREATE INDEX upload_sessions_by_state_expiry ON upload_sessions (state, expires_at);

-- Only the SHA-256 of the token is stored.
CREATE TABLE tokens (
    id           TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'tok_'),
    owner_id     TEXT NOT NULL,
    name         TEXT NOT NULL CHECK (name <> ''),
    token_hash   TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    scopes       TEXT NOT NULL DEFAULT '[]',
    namespaces   TEXT NOT NULL DEFAULT '[]',
    expires_at   TEXT NOT NULL,
    last_used_at TEXT,
    UNIQUE (owner_id, name)
);

CREATE TABLE sessions (
    id         TEXT PRIMARY KEY NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts (id),
    ip         TEXT,
    user_agent TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX sessions_by_account ON sessions (account_id);

-- Append-only: rows can be inserted but never changed or removed.
CREATE TABLE audit_events (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     TEXT NOT NULL,
    actor  TEXT NOT NULL CHECK (actor <> ''),
    action TEXT NOT NULL CHECK (action <> ''),
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    ip     TEXT
);
CREATE INDEX audit_events_by_at ON audit_events (at);

CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

-- Written by a purge; a tombstone outlives the purged blob row.
CREATE TABLE tombstones (
    blake3          TEXT PRIMARY KEY NOT NULL REFERENCES blobs (blake3),
    reason          TEXT NOT NULL,
    at              TEXT NOT NULL,
    refuse_reupload INTEGER NOT NULL DEFAULT 1 CHECK (refuse_reupload IN (0, 1))
);
