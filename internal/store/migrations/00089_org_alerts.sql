-- +goose Up
-- Destinations and credentials live in keep_envelope. This table only selects
-- the currently enabled version; NULL records an explicitly disabled channel.
CREATE TABLE org_alert_channels (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('webhook', 'telegram')),
    sealed_version BIGINT CHECK (sealed_version > 0),
    PRIMARY KEY (org_id, kind)
);

-- A provider can report an incident before a rotation_runs row exists.
CREATE TABLE rotation_incidents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    run_id UUID NOT NULL,
    secret_id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('no_carriers','deploy_failed','fingerprint_mismatch',
        'unhealthy','verify_failed','revoke_failed','prepare_failed','internal_error',
        'original_key_unknown','rollback_unconfirmed','permission_denied')),
    carrier_ids UUID[] NOT NULL DEFAULT '{}',
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    acknowledged_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    UNIQUE (org_id, run_id, kind)
);
CREATE INDEX rotation_incidents_active ON rotation_incidents(org_id, opened_at DESC, id DESC)
    WHERE closed_at IS NULL;

INSERT INTO rotation_incidents (org_id, run_id, secret_id, kind, carrier_ids, opened_at)
SELECT r.org_id, r.id, r.secret_id, r.error_class, ARRAY(
    SELECT c.id FROM rotation_steps s
    JOIN carriers c ON c.org_id = r.org_id AND c.secret_id = r.secret_id AND c.id::text = s.carrier_id
    WHERE s.run_id = r.id AND (s.deploy_state <> 'ok' OR s.verify_state <> 'ok')
    ORDER BY c.id
), r.updated_at
FROM rotation_runs r
WHERE r.incident_opened AND r.state <> 'done' AND r.error_class IN (
    'no_carriers','deploy_failed','fingerprint_mismatch','unhealthy','verify_failed','revoke_failed',
    'prepare_failed','internal_error','original_key_unknown','rollback_unconfirmed','permission_denied'
);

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
                     'org.console_oidc.changed','agent.provision','agent.grant','agent.revoke','org.membership.changed',
                     'integration.mapping.confirmed','integration.connection.revoked','secret.material_issued',
                     'rotation.incident_acknowledged','rotation.incident_closed')) NOT VALID;


-- +goose Down
DROP TABLE rotation_incidents;
DROP TABLE org_alert_channels;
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
                     'org.console_oidc.changed','agent.provision','agent.grant','agent.revoke','org.membership.changed',
                     'integration.mapping.confirmed','integration.connection.revoked','secret.material_issued')) NOT VALID;
