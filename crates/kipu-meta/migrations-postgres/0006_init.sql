-- The whole schema as of version 6. The numbers match those of the SQLite migrations, so a number
-- names the same schema on both databases.
--
-- Text compares by code point (COLLATE "C"), as SQLite does, whatever the database's locale is.
-- Times are RFC 3339 text and flags are 0 or 1, so that both databases take the same statements.
CREATE TABLE settings (
    key   TEXT COLLATE "C" PRIMARY KEY NOT NULL,
    value TEXT COLLATE "C" NOT NULL
);
CREATE TABLE namespaces (
    handle   TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (handle <> '' AND handle = lower(handle)),
    kind     TEXT COLLATE "C" NOT NULL CHECK (kind IN ('account', 'org')),
    owner_id TEXT COLLATE "C" NOT NULL
);
CREATE TABLE accounts (
    id            TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 5) = 'acct_'),
    handle        TEXT COLLATE "C" NOT NULL UNIQUE REFERENCES namespaces (handle),
    display_name  TEXT COLLATE "C" NOT NULL,
    email         TEXT COLLATE "C" NOT NULL,
    password_hash TEXT COLLATE "C" NOT NULL,
    totp_secret   TEXT COLLATE "C",
    state         TEXT COLLATE "C" NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'suspended', 'erased')),
    created_at    TEXT COLLATE "C" NOT NULL,
    instance_admin BIGINT NOT NULL DEFAULT 0
    CHECK (instance_admin IN (0, 1)),
    CHECK (handle = lower(handle))
);
CREATE TABLE orgs (
    id                       TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'org_'),
    namespace                TEXT COLLATE "C" NOT NULL UNIQUE REFERENCES namespaces (handle),
    display_name             TEXT COLLATE "C" NOT NULL DEFAULT '',
    display_name_visibility  TEXT COLLATE "C" NOT NULL DEFAULT 'public'
        CHECK (display_name_visibility IN ('public', 'signed_in', 'members')),
    description              TEXT COLLATE "C" NOT NULL DEFAULT '',
    description_visibility   TEXT COLLATE "C" NOT NULL DEFAULT 'public'
        CHECK (description_visibility IN ('public', 'signed_in', 'members')),
    website                  TEXT COLLATE "C" NOT NULL DEFAULT '',
    website_visibility       TEXT COLLATE "C" NOT NULL DEFAULT 'public'
        CHECK (website_visibility IN ('public', 'signed_in', 'members')),
    default_storage          TEXT COLLATE "C" NOT NULL DEFAULT 'local' CHECK (default_storage <> ''),
    allow_member_repo_create BIGINT NOT NULL DEFAULT 0 CHECK (allow_member_repo_create IN (0, 1)),
    created_at               TEXT COLLATE "C" NOT NULL,
    members_visibility TEXT COLLATE "C" NOT NULL DEFAULT 'members'
    CHECK (members_visibility IN ('public', 'signed_in', 'members'))
);
CREATE TABLE memberships (
    org_id     TEXT COLLATE "C" NOT NULL REFERENCES orgs (id),
    account_id TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    role       TEXT COLLATE "C" NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
    PRIMARY KEY (org_id, account_id)
);
CREATE INDEX memberships_by_account ON memberships (account_id);
CREATE TABLE teams (
    id     TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 5) = 'team_'),
    org_id TEXT COLLATE "C" NOT NULL REFERENCES orgs (id),
    name   TEXT COLLATE "C" NOT NULL CHECK (name <> ''),
    UNIQUE (org_id, name)
);
CREATE TABLE team_members (
    team_id    TEXT COLLATE "C" NOT NULL REFERENCES teams (id),
    account_id TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    PRIMARY KEY (team_id, account_id)
);
CREATE INDEX team_members_by_account ON team_members (account_id);
CREATE TABLE repos (
    id              TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 5) = 'repo_'),
    namespace       TEXT COLLATE "C" NOT NULL REFERENCES namespaces (handle),
    name            TEXT COLLATE "C" NOT NULL CHECK (name <> ''),
    visibility      TEXT COLLATE "C" NOT NULL
        CHECK (visibility IN ('public', 'view_only', 'internal', 'gated', 'private')),
    storage_backend TEXT COLLATE "C" NOT NULL CHECK (storage_backend <> ''),
    default_branch  TEXT COLLATE "C" NOT NULL DEFAULT 'main' CHECK (default_branch <> ''),
    state           TEXT COLLATE "C" NOT NULL DEFAULT 'active'
        CHECK (state IN ('active', 'soft_deleted', 'taken_down')),
    deleted_at      TEXT COLLATE "C",
    UNIQUE (namespace, name)
);
CREATE TABLE repo_grants (
    repo_id      TEXT COLLATE "C" NOT NULL REFERENCES repos (id),
    subject_kind TEXT COLLATE "C" NOT NULL CHECK (subject_kind IN ('account', 'team')),
    subject_id   TEXT COLLATE "C" NOT NULL,
    role         TEXT COLLATE "C" NOT NULL CHECK (role IN ('read', 'write', 'admin')),
    PRIMARY KEY (repo_id, subject_kind, subject_id)
);
CREATE INDEX repo_grants_by_subject ON repo_grants (subject_id);
CREATE TABLE redirects (
    old_namespace TEXT COLLATE "C" NOT NULL CHECK (old_namespace = lower(old_namespace)),
    old_name      TEXT COLLATE "C" NOT NULL,
    repo_id       TEXT COLLATE "C" NOT NULL REFERENCES repos (id),
    created_at    TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (old_namespace, old_name)
);
CREATE INDEX redirects_by_repo ON redirects (repo_id);
CREATE TABLE blobs (
    blake3       TEXT COLLATE "C" PRIMARY KEY NOT NULL
        CHECK (length(blake3) = 64 AND blake3 !~ '[^0-9a-f]'),
    sha256       TEXT COLLATE "C" CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 !~ '[^0-9a-f]')),
    size         BIGINT NOT NULL CHECK (size >= 0),
    backend      TEXT COLLATE "C" NOT NULL CHECK (backend <> ''),
    state        TEXT COLLATE "C" NOT NULL DEFAULT 'present' CHECK (state IN ('present', 'purged')),
    purged_at    TEXT COLLATE "C",
    purge_reason TEXT COLLATE "C",
    CHECK ((state = 'purged') = (purged_at IS NOT NULL))
);
CREATE INDEX blobs_by_backend ON blobs (backend, state);
CREATE INDEX blobs_by_sha256 ON blobs (sha256);
CREATE TABLE revisions (
    repo_id        TEXT COLLATE "C" NOT NULL REFERENCES repos (id),
    id             TEXT COLLATE "C" NOT NULL CHECK (substr(id, 1, 7) = 'blake3:' AND length(id) = 71),
    manifest_bytes BYTEA NOT NULL,
    author_id      TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    created_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (repo_id, id)
);
CREATE TABLE revision_entries (
    repo_id     TEXT COLLATE "C" NOT NULL,
    revision_id TEXT COLLATE "C" NOT NULL,
    path        TEXT COLLATE "C" NOT NULL CHECK (path <> ''),
    blake3      TEXT COLLATE "C" NOT NULL REFERENCES blobs (blake3),
    size        BIGINT NOT NULL CHECK (size >= 0),
    mode        TEXT COLLATE "C" NOT NULL CHECK (mode IN ('file', 'exec')),
    PRIMARY KEY (repo_id, revision_id, path),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);
CREATE INDEX revision_entries_by_revision ON revision_entries (revision_id);
CREATE TABLE refs (
    repo_id     TEXT COLLATE "C" NOT NULL REFERENCES repos (id),
    name        TEXT COLLATE "C" NOT NULL CHECK (name LIKE 'refs/heads/%' OR name LIKE 'refs/tags/%'),
    revision_id TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    updated_by  TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    PRIMARY KEY (repo_id, name),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);
CREATE TABLE signing_keys (
    id          TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'key_'),
    owner_kind  TEXT COLLATE "C" NOT NULL CHECK (owner_kind IN ('account', 'org')),
    owner_id    TEXT COLLATE "C" NOT NULL,
    alg         TEXT COLLATE "C" NOT NULL CHECK (alg = 'ed25519'),
    public_key  TEXT COLLATE "C" NOT NULL,
    fingerprint TEXT COLLATE "C" NOT NULL UNIQUE,
    created_at  TEXT COLLATE "C" NOT NULL,
    revoked_at  TEXT COLLATE "C"
);
CREATE TABLE signatures (
    repo_id     TEXT COLLATE "C" NOT NULL,
    revision_id TEXT COLLATE "C" NOT NULL,
    key_id      TEXT COLLATE "C" NOT NULL,
    alg         TEXT COLLATE "C" NOT NULL CHECK (alg = 'ed25519'),
    sig         TEXT COLLATE "C" NOT NULL,
    state       TEXT COLLATE "C" NOT NULL
        CHECK (state IN ('verified', 'unknown_key', 'invalid', 'revoked_key')),
    PRIMARY KEY (repo_id, revision_id, key_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);
CREATE TABLE upload_sessions (
    id         TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 3) = 'up_'),
    repo_id    TEXT COLLATE "C" NOT NULL REFERENCES repos (id),
    account_id TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    blake3     TEXT COLLATE "C" NOT NULL,
    size       BIGINT NOT NULL CHECK (size >= 0),
    backend    TEXT COLLATE "C" NOT NULL,
    state      TEXT COLLATE "C" NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'completed', 'aborted')),
    expires_at TEXT COLLATE "C" NOT NULL,
    sha256 TEXT COLLATE "C"
    CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 !~ '[^0-9a-f]'))
);
CREATE INDEX upload_sessions_by_state_expiry ON upload_sessions (state, expires_at);
CREATE TABLE tokens (
    id           TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'tok_'),
    owner_id     TEXT COLLATE "C" NOT NULL,
    name         TEXT COLLATE "C" NOT NULL CHECK (name <> ''),
    token_hash   TEXT COLLATE "C" NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    scopes       TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    namespaces   TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    expires_at   TEXT COLLATE "C" NOT NULL,
    last_used_at TEXT COLLATE "C",
    created_at TEXT COLLATE "C" NOT NULL DEFAULT '',
    UNIQUE (owner_id, name)
);
CREATE TABLE sessions (
    id         TEXT COLLATE "C" PRIMARY KEY NOT NULL,
    account_id TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    ip         TEXT COLLATE "C",
    user_agent TEXT COLLATE "C",
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX sessions_by_account ON sessions (account_id);
CREATE TABLE audit_events (
    id     BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    at     TEXT COLLATE "C" NOT NULL,
    actor  TEXT COLLATE "C" NOT NULL CHECK (actor <> ''),
    action TEXT COLLATE "C" NOT NULL CHECK (action <> ''),
    target TEXT COLLATE "C" NOT NULL DEFAULT '',
    detail TEXT COLLATE "C" NOT NULL DEFAULT '',
    ip     TEXT COLLATE "C"
);
CREATE INDEX audit_events_by_at ON audit_events (at);
CREATE TABLE tombstones (
    blake3          TEXT COLLATE "C" PRIMARY KEY NOT NULL REFERENCES blobs (blake3),
    reason          TEXT COLLATE "C" NOT NULL,
    at              TEXT COLLATE "C" NOT NULL,
    refuse_reupload BIGINT NOT NULL DEFAULT 1 CHECK (refuse_reupload IN (0, 1))
);
CREATE INDEX upload_sessions_by_blob ON upload_sessions (repo_id, account_id, blake3, state);
CREATE TABLE org_invitations (
    org_id     TEXT COLLATE "C" NOT NULL REFERENCES orgs (id),
    account_id TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    role       TEXT COLLATE "C" NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
    invited_by TEXT COLLATE "C" NOT NULL REFERENCES accounts (id),
    created_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (org_id, account_id)
);
CREATE INDEX org_invitations_by_account ON org_invitations (account_id);
CREATE TABLE blob_locations (
    blake3  TEXT COLLATE "C" NOT NULL REFERENCES blobs (blake3),
    backend TEXT COLLATE "C" NOT NULL CHECK (backend <> ''),
    PRIMARY KEY (blake3, backend)
);
CREATE INDEX blob_locations_by_backend ON blob_locations (backend);
CREATE TABLE revision_parents (
    repo_id     TEXT COLLATE "C" NOT NULL,
    revision_id TEXT COLLATE "C" NOT NULL,
    parent_id   TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (repo_id, revision_id, parent_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);
CREATE INDEX revision_entries_by_blob ON revision_entries (blake3);
CREATE TABLE gc_revision_marks (
    repo_id     TEXT COLLATE "C" NOT NULL,
    revision_id TEXT COLLATE "C" NOT NULL,
    since       TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (repo_id, revision_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);
CREATE TABLE gc_blob_marks (
    backend TEXT COLLATE "C" NOT NULL CHECK (backend <> ''),
    blake3  TEXT COLLATE "C" NOT NULL CHECK (length(blake3) = 64 AND blake3 !~ '[^0-9a-f]'),
    since   TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (backend, blake3)
);
CREATE TABLE jobs (
    id          BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
    kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('gc', 'fsck')),
    state       TEXT COLLATE "C" NOT NULL DEFAULT 'running'
        CHECK (state IN ('running', 'succeeded', 'failed', 'interrupted')),
    options     TEXT COLLATE "C" NOT NULL,
    started_by  TEXT COLLATE "C" NOT NULL CHECK (started_by <> ''),
    started_at  TEXT COLLATE "C" NOT NULL,
    finished_at TEXT COLLATE "C",
    result      TEXT COLLATE "C",
    CHECK ((state = 'running') = (finished_at IS NULL))
);
CREATE UNIQUE INDEX jobs_one_running ON jobs (state) WHERE state = 'running';

CREATE FUNCTION refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% cannot be changed', TG_TABLE_NAME;
END;
$$;
CREATE TRIGGER revisions_no_update BEFORE UPDATE ON revisions
    FOR EACH ROW EXECUTE FUNCTION refuse_change();
CREATE TRIGGER audit_events_no_update BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION refuse_change();
