-- Secrets whose files must be deleted once due_at passes. A row goes only when
-- the files are gone, so it has no foreign key: it may outlive its secret.
CREATE TABLE file_cleanups (
	id     TEXT PRIMARY KEY,
	due_at INTEGER NOT NULL -- unix ms; moved later after a failed try
);
CREATE INDEX file_cleanups_due_at ON file_cleanups (due_at);

-- The sweep's search for expired download tokens.
CREATE INDEX downloads_expires_at ON downloads (expires_at);

-- Files that earlier versions may have left: at once, or after the last download token.
INSERT INTO file_cleanups (id, due_at)
	SELECT id, iif(state = 'opened', COALESCE((SELECT MAX(expires_at) FROM downloads WHERE secret_id = secrets.id), 0), 0)
	FROM secrets WHERE has_file AND state IN ('opened', 'burned', 'expired');
