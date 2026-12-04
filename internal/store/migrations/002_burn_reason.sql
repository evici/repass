-- Why a secret was burned: by its creator, or after too many wrong passwords.
ALTER TABLE secrets ADD COLUMN burn_reason TEXT NOT NULL DEFAULT '' CHECK (burn_reason IN ('', 'creator', 'attempts'));
-- Secrets burned before this column existed: 10 wrong passwords (store.MaxFailedAttempts) means the limit burned it.
UPDATE secrets SET burn_reason = CASE WHEN failed_attempts >= 10 THEN 'attempts' ELSE 'creator' END WHERE state = 'burned';
