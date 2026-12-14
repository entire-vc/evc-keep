-- +goose Up
-- State of a user's console second factor (TOTP, RFC 6238). The seed is not
-- here: it is sealed in the organisation's built-in store under
-- identity/<user_id>/totp/{pending,active}. This row holds only what the
-- check needs outside the seed: whether enrollment was confirmed, the last
-- accepted time step (a step is never accepted twice), and the failure count
-- and lockout of the factor.
CREATE TABLE console_totp (
    org_id       UUID NOT NULL,
    user_id      UUID NOT NULL,
    confirmed_at TIMESTAMPTZ,
    last_step    BIGINT CHECK (last_step >= 0),
    failed_count INTEGER NOT NULL DEFAULT 0 CHECK (failed_count BETWEEN 0 AND 5),
    locked_until TIMESTAMPTZ,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES users (org_id, id) ON DELETE CASCADE,
    CHECK (last_step IS NULL OR confirmed_at IS NOT NULL)
);

-- Deleting the state directly, or through the user's foreign-key cascade,
-- must erase every seed version in the same transaction. Only this user's
-- organisation store is covered; other scopes and paths are left alone.
-- +goose StatementBegin
CREATE FUNCTION console_totp_erase_seeds() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE public.keep_envelope
        SET wrapped_dek = NULL, kek_id = NULL, status = 'erased'
        WHERE store_org = OLD.org_id::text
          AND store_workspace = '' AND store_project = '' AND store_user = ''
          AND secret_id IN ('identity/' || OLD.user_id::text || '/totp/pending',
                            'identity/' || OLD.user_id::text || '/totp/active');
    RETURN OLD;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER console_totp_erase_seeds
    BEFORE DELETE ON console_totp
    FOR EACH ROW EXECUTE FUNCTION console_totp_erase_seeds();

-- +goose Down
-- A binary without the second factor cannot read the seeds: crypto-erase every
-- sealed TOTP seed with the state, so none outlives the table that names it.
UPDATE keep_envelope SET wrapped_dek = NULL, kek_id = NULL, status = 'erased'
    WHERE secret_id ~ '^identity/[0-9a-f-]{36}/totp/(pending|active)$'
      AND store_workspace = '' AND store_project = '' AND store_user = '';
DROP TABLE console_totp;
DROP FUNCTION console_totp_erase_seeds();
