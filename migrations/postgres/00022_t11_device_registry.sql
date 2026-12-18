-- +goose Up
ALTER TABLE devices ADD COLUMN rotate_secret_pending BOOLEAN NOT NULL DEFAULT false;
CREATE UNIQUE INDEX devices_active_machine_ref_idx ON devices (machine_ref) WHERE revoked_at IS NULL;
ALTER TABLE enrollment_tokens ADD COLUMN created_at TIMESTAMPTZ NOT NULL DEFAULT now();
CREATE UNIQUE INDEX enrollment_tokens_hash_idx ON enrollment_tokens (hash);

-- +goose Down
DROP INDEX IF EXISTS enrollment_tokens_hash_idx;
ALTER TABLE enrollment_tokens DROP COLUMN IF EXISTS created_at;
DROP INDEX IF EXISTS devices_active_machine_ref_idx;
ALTER TABLE devices DROP COLUMN IF EXISTS rotate_secret_pending;
