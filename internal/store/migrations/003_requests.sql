-- Secret requests. 'answered' and 'opened' derive from the response secret.
CREATE TABLE requests (
	id          TEXT PRIMARY KEY,
	state       TEXT NOT NULL CHECK (state IN ('open', 'burned', 'expired')),
	label       BLOB,             -- sealed with a key from req_pub; NULL once burned or expired
	proof_hash  BLOB NOT NULL,    -- SHA-256 of the respond proof
	manage_hash BLOB NOT NULL,
	created_at  INTEGER NOT NULL, -- unix ms
	expires_at  INTEGER NOT NULL
);
CREATE INDEX requests_expires_at ON requests (expires_at);

-- A request's answer is a one-time secret with the request's id. eph_pub is
-- set only on answers, which open through the request, never as a plain secret.
ALTER TABLE secrets ADD COLUMN eph_pub BLOB;
