-- +goose Up
-- Metadata only. rotate_every is 1..2147483647 seconds, not a job.
ALTER TABLE secrets ADD COLUMN expires_at TIMESTAMPTZ;
ALTER TABLE secrets ADD COLUMN rotate_every BIGINT CHECK (rotate_every BETWEEN 1 AND 2147483647);

-- +goose Down
ALTER TABLE secrets DROP COLUMN rotate_every;
ALTER TABLE secrets DROP COLUMN expires_at;
