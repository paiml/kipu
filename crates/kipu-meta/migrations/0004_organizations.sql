-- Organizations: who may read the member list, and invitations waiting for an answer.
ALTER TABLE orgs ADD COLUMN members_visibility TEXT NOT NULL DEFAULT 'members'
    CHECK (members_visibility IN ('public', 'signed_in', 'members'));

-- One open invitation per person and organization. Accepting or declining removes the row.
CREATE TABLE org_invitations (
    org_id     TEXT NOT NULL REFERENCES orgs (id),
    account_id TEXT NOT NULL REFERENCES accounts (id),
    role       TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
    invited_by TEXT NOT NULL REFERENCES accounts (id),
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, account_id)
);
CREATE INDEX org_invitations_by_account ON org_invitations (account_id);
