-- Secrets whose files must be deleted once due_at passes. A row goes only when
-- the files are gone, so it has no foreign key: it may outlive its secret.
CREATE TABLE file_cleanups (
	id          TEXT PRIMARY KEY,
	due_at      INTEGER NOT NULL, -- unix ms; moved later after a failed try
	eligible_at INTEGER NOT NULL  -- unix ms; the first due time, kept across retries, for the metrics
);
CREATE INDEX file_cleanups_due_at ON file_cleanups (due_at);
CREATE INDEX file_cleanups_eligible_at ON file_cleanups (eligible_at);

-- The sweep's search for expired download tokens.
CREATE INDEX downloads_expires_at ON downloads (expires_at);

-- Files that earlier versions may have left: at once, or after the last download token.
-- When the first kind should have gone is unknown, so they count as eligible from now.
INSERT INTO file_cleanups (id, due_at, eligible_at)
	SELECT id, COALESCE(last_token, 0), COALESCE(last_token, unixepoch() * 1000)
	FROM (SELECT id, iif(state = 'opened', (SELECT MAX(expires_at) FROM downloads WHERE secret_id = secrets.id), NULL) AS last_token
		FROM secrets WHERE has_file AND state IN ('opened', 'burned', 'expired'));
