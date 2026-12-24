-- A third kind of job moves a repository to another storage backend, and a running job can say how
-- far it got.
ALTER TABLE jobs DROP CONSTRAINT jobs_kind_check;
ALTER TABLE jobs ADD CONSTRAINT jobs_kind_check CHECK (kind IN ('gc', 'fsck', 'move'));
ALTER TABLE jobs ADD COLUMN progress TEXT COLLATE "C";
