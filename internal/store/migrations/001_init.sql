CREATE TABLE secrets (
	id            TEXT PRIMARY KEY,
	state         TEXT NOT NULL CHECK (state IN ('pending', 'available', 'opened', 'burned', 'expired')),
	meta          BLOB,             -- client ciphertext; NULL once consumed, burned or expired
	verifier_hash BLOB NOT NULL,
	key_verifier_hash BLOB NOT NULL,  -- from K alone; a match with a wrong verifier is a wrong password
	failed_attempts   INTEGER NOT NULL DEFAULT 0, -- wrong passwords; burned at store.MaxFailedAttempts
	status_hash   BLOB NOT NULL,
	upload_hash   BLOB,             -- NULL unless an upload is pending
	one_time      INTEGER NOT NULL,
	has_file      INTEGER NOT NULL,
	file_size     INTEGER NOT NULL DEFAULT 0,
	written       INTEGER NOT NULL DEFAULT 0,
	next_part     INTEGER NOT NULL DEFAULT 0,
	notify_email  TEXT NOT NULL DEFAULT '',
	created_at    INTEGER NOT NULL, -- unix ms
	expires_at    INTEGER NOT NULL,
	opened_at     INTEGER,
	open_count    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX secrets_expires_at ON secrets (expires_at);

CREATE TABLE downloads (
	token_hash BLOB PRIMARY KEY,
	secret_id  TEXT NOT NULL REFERENCES secrets (id) ON DELETE CASCADE,
	expires_at INTEGER NOT NULL
);
CREATE INDEX downloads_secret_id ON downloads (secret_id);
