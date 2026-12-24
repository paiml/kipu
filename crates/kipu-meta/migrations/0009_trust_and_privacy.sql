-- Keys get a name, and are unique for each owner instead of for the whole instance: registering
-- someone else's public key must not keep its real owner from registering it. What a signature is
-- worth is worked out when it is read, so it is no longer stored. Nothing could write to either
-- table before this version, so both are created anew.
DROP TABLE signatures;
DROP TABLE signing_keys;
CREATE TABLE signing_keys (
    id          TEXT PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'key_'),
    owner_kind  TEXT NOT NULL CHECK (owner_kind IN ('account', 'org')),
    owner_id    TEXT NOT NULL,
    name        TEXT NOT NULL,
    alg         TEXT NOT NULL CHECK (alg = 'ed25519'),
    public_key  TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    revoked_at  TEXT,
    UNIQUE (owner_id, fingerprint)
);
-- key_id has no foreign key: a signature by a key that is not registered here is kept too.
CREATE TABLE signatures (
    repo_id     TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    key_id      TEXT NOT NULL,
    alg         TEXT NOT NULL CHECK (alg = 'ed25519'),
    sig         TEXT NOT NULL,
    PRIMARY KEY (repo_id, revision_id, key_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);

-- Whether the default branches and the tags of an organization take only signed revisions.
ALTER TABLE orgs ADD COLUMN require_signatures INTEGER NOT NULL DEFAULT 0
    CHECK (require_signatures IN (0, 1));

-- Audit events can be deleted once their retention has ended, and not before: the store names the
-- end in a setting inside the transaction that deletes them, and removes it again.
DROP TRIGGER audit_events_no_delete;
CREATE TRIGGER audit_events_no_early_delete BEFORE DELETE ON audit_events
WHEN NOT EXISTS (SELECT 1 FROM settings WHERE key = 'audit_delete_before' AND OLD.at < value)
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
