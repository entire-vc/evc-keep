-- +goose Up
-- Console second factor, storage side.
--
-- A console session has an assurance level: 1 after the first factor (a user
-- token), 2 after a second one (TOTP or a recovery code). Raising the level
-- replaces the session row, so the old cookie handle stops resolving.
ALTER TABLE console_sessions
    ADD COLUMN aal SMALLINT NOT NULL DEFAULT 1 CHECK (aal IN (1, 2));

-- Recovery codes are stored as SHA-256 only, like token hashes: a database
-- read cannot replay one. A code is single use: used_at is set once and the
-- lookup that redeems it requires it to be NULL. Issuing a new set deletes
-- the previous one.
CREATE TABLE recovery_codes (
    org_id UUID NOT NULL,
    user_id UUID NOT NULL,
    code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    used_at TIMESTAMPTZ,
    PRIMARY KEY (org_id, user_id, code_hash),
    FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE,
    CHECK (used_at IS NULL OR used_at >= created_at)
);

-- Whether the console requires a second factor for every user of the
-- organization. Off by default; changed only by the host command.
ALTER TABLE organizations
    ADD COLUMN console_require_2fa BOOLEAN NOT NULL DEFAULT false;

-- The window in which a user whose second factor was reset by the host
-- administrator may enrol a new one although the organization requires it.
CREATE TABLE console_enroll_windows (
    org_id UUID NOT NULL,
    user_id UUID NOT NULL,
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (org_id, user_id),
    FOREIGN KEY (org_id, user_id) REFERENCES users(org_id, id) ON DELETE CASCADE,
    CHECK (expires_at > opened_at)
);

-- The list is 00075's plus the console actions. NOT VALID: new records are
-- checked; history a later migration's Down kept is not revalidated.
ALTER TABLE audit_records DROP CONSTRAINT audit_records_action_closed;
ALTER TABLE audit_records ADD CONSTRAINT audit_records_action_closed
    CHECK (action IN ('secret.create_ref','secret.input','secret.deploy','secret.disable',
                     'runner.enroll','runner.enroll_token_issue','runner.revoke','runner.renew',
                     'exec.run','kek.purge','org.key_level.requested','org.key_level.changed',
                     'org.key_level.change_denied','org.key_level.change_failed',
                     'identity.token_issue','identity.token_revoke',
                     'intake.link_issued','intake.completed','intake.expired',
                     'deploy.requested','deploy.policy_decision','deploy.result',
                     'approval.requested','approval.decided','carrier.verify','mesh.install',
                     'secret.rotate','mesh.secret.put','mesh.secret.resolve','org.bootstrap','mesh.install.pending',
                     'store.bind_default','deploy.policy_set','mesh.token','mesh.uninstall','mesh.secret.metadata','transfer.imported','carrier.discover',
                     'carrier.adopt.requested','carrier.adopt.policy_decision','carrier.adopt.result','mesh.approvals_channel',
                     'carrier.retire',
                     'identity.session_aal_raised','identity.recovery_codes_issued','identity.recovery_code_used',
                     'org.console_require_2fa.changed')) NOT VALID;

-- +goose Down
-- The journal keeps its history of the new actions (NOT VALID) and refuses
-- new ones. Sessions keep working at the level the older code knows.
ALTER TABLE audit_records DROP CONSTRAINT audit_records_action_closed;
ALTER TABLE audit_records ADD CONSTRAINT audit_records_action_closed
    CHECK (action IN ('secret.create_ref','secret.input','secret.deploy','secret.disable',
                     'runner.enroll','runner.enroll_token_issue','runner.revoke','runner.renew',
                     'exec.run','kek.purge','org.key_level.requested','org.key_level.changed',
                     'org.key_level.change_denied','org.key_level.change_failed',
                     'identity.token_issue','identity.token_revoke',
                     'intake.link_issued','intake.completed','intake.expired',
                     'deploy.requested','deploy.policy_decision','deploy.result',
                     'approval.requested','approval.decided','carrier.verify','mesh.install',
                     'secret.rotate','mesh.secret.put','mesh.secret.resolve','org.bootstrap','mesh.install.pending',
                     'store.bind_default','deploy.policy_set','mesh.token','mesh.uninstall','mesh.secret.metadata','transfer.imported','carrier.discover',
                     'carrier.adopt.requested','carrier.adopt.policy_decision','carrier.adopt.result','mesh.approvals_channel',
                     'carrier.retire')) NOT VALID;
DROP TABLE console_enroll_windows;
ALTER TABLE organizations DROP COLUMN console_require_2fa;
DROP TABLE recovery_codes;
ALTER TABLE console_sessions DROP COLUMN aal;
