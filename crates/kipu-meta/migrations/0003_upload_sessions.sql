-- An upload session receives one blob; the SHA-256 the client declared is checked when it completes.
ALTER TABLE upload_sessions ADD COLUMN sha256 TEXT
    CHECK (sha256 IS NULL OR (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'));

-- Preupload looks for a session to resume before it opens a new one.
CREATE INDEX upload_sessions_by_blob ON upload_sessions (repo_id, account_id, blake3, state);
