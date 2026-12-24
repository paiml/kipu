-- What the list of models searches, filters and sorts by: one row per repository with a pushed
-- default branch, copied from the head revision and its card. It can always be built again, so
-- backups leave it out.
CREATE TABLE repo_search (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id     TEXT NOT NULL UNIQUE REFERENCES repos (id),
    revision_id TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    files       INTEGER NOT NULL CHECK (files >= 0),
    bytes       INTEGER NOT NULL CHECK (bytes >= 0),
    topic       TEXT,
    body        TEXT NOT NULL
);
CREATE INDEX repo_search_by_update ON repo_search (updated_at);

CREATE TABLE repo_facets (
    repo_id TEXT NOT NULL REFERENCES repos (id),
    kind    TEXT NOT NULL CHECK (kind IN ('category', 'library', 'license')),
    value   TEXT NOT NULL CHECK (value <> ''),
    PRIMARY KEY (repo_id, kind, value)
);
CREATE INDEX repo_facets_by_value ON repo_facets (kind, value);

-- The words of the body. The text itself stays in repo_search; the triggers keep both together.
CREATE VIRTUAL TABLE repo_search_words USING fts5 (
    body, content = 'repo_search', content_rowid = 'id',
    tokenize = 'unicode61 remove_diacritics 0'
);
CREATE TRIGGER repo_search_added AFTER INSERT ON repo_search
BEGIN
    INSERT INTO repo_search_words (rowid, body) VALUES (new.id, new.body);
END;
CREATE TRIGGER repo_search_removed AFTER DELETE ON repo_search
BEGIN
    INSERT INTO repo_search_words (repo_search_words, rowid, body)
    VALUES ('delete', old.id, old.body);
END;
CREATE TRIGGER repo_search_changed AFTER UPDATE ON repo_search
BEGIN
    INSERT INTO repo_search_words (repo_search_words, rowid, body)
    VALUES ('delete', old.id, old.body);
    INSERT INTO repo_search_words (rowid, body) VALUES (new.id, new.body);
END;
