-- A blob can be stored on several backends. Each row says that the bytes of one digest are
-- present on one backend. Purging a blob removes all of its rows.
CREATE TABLE blob_locations (
    blake3  TEXT NOT NULL REFERENCES blobs (blake3),
    backend TEXT NOT NULL CHECK (backend <> ''),
    PRIMARY KEY (blake3, backend)
);
CREATE INDEX blob_locations_by_backend ON blob_locations (backend);

-- Every present blob already lives on the backend recorded in its row.
INSERT INTO blob_locations (blake3, backend)
SELECT blake3, backend FROM blobs WHERE state = 'present';
