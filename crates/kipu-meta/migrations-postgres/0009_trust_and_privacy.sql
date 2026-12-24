-- Keys get a name, and are unique for each owner instead of for the whole instance: registering
-- someone else's public key must not keep its real owner from registering it. What a signature is
-- worth is worked out when it is read, so it is no longer stored. Nothing could write to either
-- table before this version, so both are created anew.
DROP TABLE signatures;
DROP TABLE signing_keys;
CREATE TABLE signing_keys (
    id          TEXT COLLATE "C" PRIMARY KEY NOT NULL CHECK (substr(id, 1, 4) = 'key_'),
    owner_kind  TEXT COLLATE "C" NOT NULL CHECK (owner_kind IN ('account', 'org')),
    owner_id    TEXT COLLATE "C" NOT NULL,
    name        TEXT COLLATE "C" NOT NULL,
    alg         TEXT COLLATE "C" NOT NULL CHECK (alg = 'ed25519'),
    public_key  TEXT COLLATE "C" NOT NULL,
    fingerprint TEXT COLLATE "C" NOT NULL,
    created_at  TEXT COLLATE "C" NOT NULL,
    revoked_at  TEXT COLLATE "C",
    UNIQUE (owner_id, fingerprint)
);
-- key_id has no foreign key: a signature by a key that is not registered here is kept too.
CREATE TABLE signatures (
    repo_id     TEXT COLLATE "C" NOT NULL,
    revision_id TEXT COLLATE "C" NOT NULL,
    key_id      TEXT COLLATE "C" NOT NULL,
    alg         TEXT COLLATE "C" NOT NULL CHECK (alg = 'ed25519'),
    sig         TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (repo_id, revision_id, key_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);

-- Whether the default branches and the tags of an organization take only signed revisions.
ALTER TABLE orgs ADD COLUMN require_signatures BIGINT NOT NULL DEFAULT 0
    CHECK (require_signatures IN (0, 1));

-- Audit events can be deleted once their retention has ended, and not before: the store names the
-- end in a setting inside the transaction that deletes them, and removes it again.
DROP TRIGGER audit_events_no_update ON audit_events;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION refuse_change();
CREATE FUNCTION refuse_early_audit_delete() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM settings WHERE key = 'audit_delete_before' AND OLD.at < value) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;
CREATE TRIGGER audit_events_no_early_delete BEFORE DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION refuse_early_audit_delete();
