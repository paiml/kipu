-- A third kind of job moves a repository to another storage backend, and a running job can say how
-- far it got. SQLite cannot change a CHECK in place, so the table is copied.
CREATE TABLE jobs_next (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL CHECK (kind IN ('gc', 'fsck', 'move')),
    state       TEXT NOT NULL DEFAULT 'running'
        CHECK (state IN ('running', 'succeeded', 'failed', 'interrupted')),
    options     TEXT NOT NULL,
    started_by  TEXT NOT NULL CHECK (started_by <> ''),
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    result      TEXT,
    progress    TEXT,
    CHECK ((state = 'running') = (finished_at IS NULL))
);
INSERT INTO jobs_next (id, kind, state, options, started_by, started_at, finished_at, result)
SELECT id, kind, state, options, started_by, started_at, finished_at, result FROM jobs;
DROP TABLE jobs;
ALTER TABLE jobs_next RENAME TO jobs;
CREATE UNIQUE INDEX jobs_one_running ON jobs (state) WHERE state = 'running';
