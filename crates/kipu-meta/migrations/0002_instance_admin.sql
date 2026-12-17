-- The instance-administrator role is held at instance level, apart from organization roles.
ALTER TABLE accounts ADD COLUMN instance_admin INTEGER NOT NULL DEFAULT 0
    CHECK (instance_admin IN (0, 1));

-- The token page shows when each token was created.
ALTER TABLE tokens ADD COLUMN created_at TEXT NOT NULL DEFAULT '';
