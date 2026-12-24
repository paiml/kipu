-- Accounts of an external sign-in service that open an account here. One identity opens one
-- account, and an account has at most one identity of each issuer.
CREATE TABLE identities (
    issuer       TEXT NOT NULL,
    subject      TEXT NOT NULL,
    account_id   TEXT NOT NULL REFERENCES accounts (id),
    label        TEXT NOT NULL,
    linked_at    TEXT NOT NULL,
    last_used_at TEXT,
    PRIMARY KEY (issuer, subject),
    UNIQUE (account_id, issuer)
);

-- Memberships that follow the groups of the sign-in service. The others were made by people here
-- and are never changed by a sign-in.
ALTER TABLE memberships ADD COLUMN managed INTEGER NOT NULL DEFAULT 0 CHECK (managed IN (0, 1));
ALTER TABLE team_members ADD COLUMN managed INTEGER NOT NULL DEFAULT 0 CHECK (managed IN (0, 1));
