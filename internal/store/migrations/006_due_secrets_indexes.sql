-- The sweep's search for due secrets and stalled uploads (store.dueSecrets).
-- secrets_expires_at stays: it finds the tombstones to delete.
CREATE INDEX secrets_live_expires_at ON secrets (expires_at) WHERE state IN ('available', 'pending');
CREATE INDEX secrets_pending_created_at ON secrets (created_at) WHERE state = 'pending';
