-- Login sessions. The cookie holds the token; only its SHA-256 is stored.
CREATE TABLE sessions (
	token_hash BLOB PRIMARY KEY,
	email      TEXT NOT NULL,
	created_at INTEGER NOT NULL, -- unix ms
	expires_at INTEGER NOT NULL
);
CREATE INDEX sessions_expires_at ON sessions (expires_at);
