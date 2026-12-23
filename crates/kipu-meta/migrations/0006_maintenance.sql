-- The parents of each revision, so that what a reference reaches can be computed here. The
-- manifest stays the source; these rows are copied from it.
CREATE TABLE revision_parents (
    repo_id     TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    parent_id   TEXT NOT NULL,
    PRIMARY KEY (repo_id, revision_id, parent_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);

INSERT INTO revision_parents (repo_id, revision_id, parent_id)
SELECT DISTINCT r.repo_id, r.id, p.value
FROM (
    SELECT repo_id, id,
        CASE WHEN json_valid(CAST(manifest_bytes AS TEXT))
            THEN CAST(manifest_bytes AS TEXT) ELSE '{}' END AS manifest
    FROM revisions
) r, json_each(r.manifest, '$.parents') p
WHERE p.type = 'text';

-- Finding which revisions list a blob.
CREATE INDEX revision_entries_by_blob ON revision_entries (blake3);

-- What garbage collection found unused, and when it first did. A row goes away when the thing is
-- used again. Only what has been here for the whole grace period is removed.
CREATE TABLE gc_revision_marks (
    repo_id     TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    since       TEXT NOT NULL,
    PRIMARY KEY (repo_id, revision_id),
    FOREIGN KEY (repo_id, revision_id) REFERENCES revisions (repo_id, id)
);

-- blake3 has no foreign key: bytes that no blob row describes are marked too.
CREATE TABLE gc_blob_marks (
    backend TEXT NOT NULL CHECK (backend <> ''),
    blake3  TEXT NOT NULL CHECK (length(blake3) = 64 AND blake3 NOT GLOB '*[^0-9a-f]*'),
    since   TEXT NOT NULL,
    PRIMARY KEY (backend, blake3)
);

-- Runs of the maintenance jobs. At most one runs at a time.
CREATE TABLE jobs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL CHECK (kind IN ('gc', 'fsck')),
    state       TEXT NOT NULL DEFAULT 'running'
        CHECK (state IN ('running', 'succeeded', 'failed', 'interrupted')),
    options     TEXT NOT NULL,
    started_by  TEXT NOT NULL CHECK (started_by <> ''),
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    result      TEXT,
    CHECK ((state = 'running') = (finished_at IS NULL))
);
CREATE UNIQUE INDEX jobs_one_running ON jobs (state) WHERE state = 'running';
