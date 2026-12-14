-- +goose Up
-- Public OIDC client settings; tokens remain an explicit host policy.
ALTER TABLE organizations
    ADD COLUMN console_oidc_issuer TEXT,
    ADD COLUMN console_oidc_client_id TEXT,
    ADD COLUMN console_oidc_subject_scheme TEXT NOT NULL DEFAULT 'oidc'
        CHECK (console_oidc_subject_scheme IN ('oidc','mesh')),
    ADD COLUMN console_oidc_enabled BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN console_token_login BOOLEAN NOT NULL DEFAULT true,
    ADD CONSTRAINT organizations_console_oidc_configured CHECK
        (NOT console_oidc_enabled OR (console_oidc_issuer IS NOT NULL AND console_oidc_client_id IS NOT NULL)),
    ADD CONSTRAINT organizations_console_login_available CHECK (console_token_login OR console_oidc_enabled);

ALTER TABLE console_sessions
    ALTER COLUMN token_hash DROP NOT NULL,
    ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'token' CHECK (auth_method IN ('token','oidc')),
    ADD COLUMN oidc_issuer TEXT,
    ADD COLUMN oidc_client_id TEXT,
    ADD COLUMN oidc_subject_scheme TEXT,
    ADD COLUMN oidc_subject_ref TEXT,
    ADD CONSTRAINT console_sessions_login_shape CHECK (
        (auth_method='token' AND token_hash IS NOT NULL AND oidc_issuer IS NULL
         AND oidc_client_id IS NULL AND oidc_subject_scheme IS NULL AND oidc_subject_ref IS NULL)
        OR (auth_method='oidc' AND token_hash IS NULL AND kind='u'
         AND oidc_issuer IS NOT NULL AND oidc_issuer<>'' AND oidc_client_id IS NOT NULL AND oidc_client_id<>''
         AND oidc_subject_scheme IS NOT NULL AND oidc_subject_scheme IN ('oidc','mesh')
         AND oidc_subject_ref IS NOT NULL AND oidc_subject_ref<>''));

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
                     'carrier.adopt.requested','carrier.adopt.policy_decision','carrier.adopt.result','mesh.approvals_channel','carrier.retire',
                     'identity.session_aal_raised','identity.recovery_codes_issued','identity.recovery_code_used',
                     'org.console_require_2fa.changed','identity.totp_enrolled','identity.totp_reset',
                     'org.console_oidc.changed'));

-- +goose Down
-- OIDC sessions are credentials with no token counterpart in the old schema.
DELETE FROM console_sessions WHERE auth_method='oidc';
ALTER TABLE console_sessions
    DROP CONSTRAINT console_sessions_login_shape,
    DROP COLUMN oidc_subject_ref,
    DROP COLUMN oidc_subject_scheme,
    DROP COLUMN oidc_client_id,
    DROP COLUMN oidc_issuer,
    DROP COLUMN auth_method,
    ALTER COLUMN token_hash SET NOT NULL;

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
                     'carrier.adopt.requested','carrier.adopt.policy_decision','carrier.adopt.result','mesh.approvals_channel','carrier.retire',
                     'identity.session_aal_raised','identity.recovery_codes_issued','identity.recovery_code_used',
                     'org.console_require_2fa.changed','identity.totp_enrolled','identity.totp_reset')) NOT VALID;

ALTER TABLE organizations
    DROP CONSTRAINT organizations_console_login_available,
    DROP CONSTRAINT organizations_console_oidc_configured,
    DROP COLUMN console_token_login,
    DROP COLUMN console_oidc_enabled,
    DROP COLUMN console_oidc_subject_scheme,
    DROP COLUMN console_oidc_client_id,
    DROP COLUMN console_oidc_issuer;
