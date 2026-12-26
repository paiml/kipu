-- Accounts of an external sign-in service that open an account here. One identity opens one
-- account, and an account has at most one identity of each issuer.
CREATE TABLE identities (
    issuer       TEXT NOT NULL,
    subject      TEXT NOT NULL,
    account_id   TEXT NOT NULL REFERENCES accounts (id),
    label        TEXT NOT NULL,
    linked_at    TEXT NOT NULL,
    last_used_at TEXT,
    -- When the service last vouched for the person, at a sign-in or a check.
    confirmed_at TEXT NOT NULL,
    PRIMARY KEY (issuer, subject),
    UNIQUE (account_id, issuer)
);

-- The sealed refresh token of an identity, with which the server asks the service whether the
-- person still has access.
CREATE TABLE refresh_grants (
    issuer        TEXT NOT NULL,
    subject       TEXT NOT NULL,
    refresh_grant TEXT NOT NULL,
    PRIMARY KEY (issuer, subject),
    FOREIGN KEY (issuer, subject) REFERENCES identities (issuer, subject) ON DELETE CASCADE
);

-- Memberships that follow the groups of the sign-in service. The others were made by people here
-- and are never changed by a sign-in.
ALTER TABLE memberships ADD COLUMN managed INTEGER NOT NULL DEFAULT 0 CHECK (managed IN (0, 1));
ALTER TABLE team_members ADD COLUMN managed INTEGER NOT NULL DEFAULT 0 CHECK (managed IN (0, 1));

-- Who suspended an account. A sign-in with the service lifts only a suspension of the service.
ALTER TABLE accounts ADD COLUMN suspended_by TEXT
    CHECK (suspended_by IN ('admin', 'service'));
