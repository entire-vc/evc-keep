-- +goose Up
-- The token is the revocation source of truth for its connection and revision.
-- Keep the row after revocation so readers can distinguish a retired
-- connection from a foreign one and reconnects can name an explicit predecessor.
CREATE TABLE integration_connections (
    id UUID PRIMARY KEY,
    org_id UUID NOT NULL REFERENCES organizations(id),
    revision UUID NOT NULL UNIQUE,
    token_id UUID NOT NULL UNIQUE REFERENCES tokens(id),
    sponsor_id UUID NOT NULL,
    scope TEXT NOT NULL,
    sponsor_role TEXT NOT NULL CHECK (sponsor_role IN ('viewer', 'member', 'admin')),
    supersedes_connection_id UUID UNIQUE,
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, sponsor_id) REFERENCES users(org_id, id),
    FOREIGN KEY (org_id, supersedes_connection_id) REFERENCES integration_connections(org_id, id)
);
CREATE INDEX integration_connections_sponsor_idx ON integration_connections (org_id, sponsor_id, scope);

-- A Start hint carries no authority and deliberately does not resolve an
-- existing connection until a human confirms it in the console.
ALTER TABLE device_requests ADD COLUMN reconnect_connection_id UUID;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION keep_device_frozen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.id,NEW.principal_id,NEW.device_hash,NEW.user_hash,NEW.client,NEW.label,NEW.profile,NEW.expires_at,NEW.reconnect_connection_id)
       IS DISTINCT FROM ROW(OLD.id,OLD.principal_id,OLD.device_hash,OLD.user_hash,OLD.client,OLD.label,OLD.profile,OLD.expires_at,OLD.reconnect_connection_id)
       OR (OLD.state<>'pending' AND (
         ROW(NEW.org_id,NEW.sponsor_id,NEW.scope,NEW.sponsor_role,NEW.confirmation_hash)
         IS DISTINCT FROM ROW(OLD.org_id,OLD.sponsor_id,OLD.scope,OLD.sponsor_role,OLD.confirmation_hash)
         OR (NEW.state<>OLD.state AND NOT (OLD.state='approved' AND NEW.state='consumed')))) THEN
        RAISE EXCEPTION 'device request is immutable';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

CREATE TABLE integration_host_mappings (
    org_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    revision UUID NOT NULL,
    host_id TEXT NOT NULL CHECK (char_length(host_id) BETWEEN 1 AND 128),
    runner_id UUID NOT NULL,
    confirmed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (connection_id, revision, host_id),
    FOREIGN KEY (org_id, connection_id) REFERENCES integration_connections(org_id, id),
    FOREIGN KEY (org_id, runner_id) REFERENCES runners(org_id, id)
);

CREATE TABLE integration_mapping_challenges (
    id UUID PRIMARY KEY,
    session_id BYTEA NOT NULL REFERENCES console_sessions(id_hash) ON DELETE CASCADE,
    admin_principal_id UUID NOT NULL,
    org_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    revision UUID NOT NULL,
    host_id TEXT NOT NULL CHECK (char_length(host_id) BETWEEN 1 AND 128),
    runner_id UUID NOT NULL,
    confirmation_hash BYTEA NOT NULL CHECK (octet_length(confirmation_hash)=32),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    FOREIGN KEY (org_id, admin_principal_id) REFERENCES users(org_id, id),
    FOREIGN KEY (org_id, connection_id) REFERENCES integration_connections(org_id, id),
    FOREIGN KEY (org_id, runner_id) REFERENCES runners(org_id, id)
);
CREATE INDEX integration_mapping_challenges_session_idx ON integration_mapping_challenges(session_id);
CREATE INDEX integration_mapping_challenges_admin_idx ON integration_mapping_challenges(org_id, admin_principal_id);

-- Invalidate across a later role restoration or AAL2 raise. The same row
-- locks held by confirmation and issuance serialize these state changes.
-- +goose StatementBegin
CREATE FUNCTION keep_mapping_aal_lost() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM integration_mapping_challenges WHERE session_id=OLD.id_hash;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER mapping_aal_lost AFTER UPDATE OF aal ON console_sessions
    FOR EACH ROW WHEN (OLD.aal=2 AND NEW.aal<>2) EXECUTE FUNCTION keep_mapping_aal_lost();

-- +goose StatementBegin
CREATE FUNCTION keep_integration_membership_changed() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    new_role TEXT;
BEGIN
    IF TG_OP='UPDATE' AND ROW(NEW.org_id,NEW.user_id,NEW.scope)=ROW(OLD.org_id,OLD.user_id,OLD.scope) THEN
        new_role := NEW.role;
        IF new_role=OLD.role THEN
            RETURN NULL;
        END IF;
    END IF;

    IF OLD.role='admin' AND OLD.scope='org:'||OLD.org_id::text THEN
        DELETE FROM integration_mapping_challenges WHERE org_id=OLD.org_id AND admin_principal_id=OLD.user_id;
    END IF;

    UPDATE tokens t SET revoked_at=clock_timestamp()
      FROM integration_connections c
      WHERE t.id=c.token_id AND t.revoked_at IS NULL
        AND c.org_id=OLD.org_id AND c.sponsor_id=OLD.user_id AND c.scope=OLD.scope
        AND (new_role IS NULL OR
            (c.sponsor_role='admin' AND new_role<>'admin') OR
            (c.sponsor_role='member' AND new_role='viewer'));
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE TRIGGER integration_membership_changed AFTER UPDATE OR DELETE ON memberships
    FOR EACH ROW EXECUTE FUNCTION keep_integration_membership_changed();

-- +goose StatementBegin
CREATE FUNCTION keep_integration_user_removed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM integration_mapping_challenges WHERE org_id=OLD.org_id AND admin_principal_id=OLD.id;
    UPDATE tokens t SET revoked_at=clock_timestamp()
      FROM integration_connections c
      WHERE t.id=c.token_id AND t.revoked_at IS NULL AND c.org_id=OLD.org_id AND c.sponsor_id=OLD.id;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER integration_user_removed AFTER UPDATE OF status ON users
    FOR EACH ROW WHEN (OLD.status='active' AND NEW.status<>'active') EXECUTE FUNCTION keep_integration_user_removed();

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
                     'integration.mapping.confirmed','integration.connection.revoked')) NOT VALID;


-- +goose Down
DROP TRIGGER integration_user_removed ON users;
DROP FUNCTION keep_integration_user_removed();
DROP TRIGGER integration_membership_changed ON memberships;
DROP FUNCTION keep_integration_membership_changed();
DROP TRIGGER mapping_aal_lost ON console_sessions;
DROP FUNCTION keep_mapping_aal_lost();
DROP TABLE integration_mapping_challenges;
DROP TABLE integration_host_mappings;
DROP TABLE integration_connections;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION keep_device_frozen() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF ROW(NEW.id,NEW.principal_id,NEW.device_hash,NEW.user_hash,NEW.client,NEW.label,NEW.profile,NEW.expires_at)
       IS DISTINCT FROM ROW(OLD.id,OLD.principal_id,OLD.device_hash,OLD.user_hash,OLD.client,OLD.label,OLD.profile,OLD.expires_at)
       OR (OLD.state<>'pending' AND (
         ROW(NEW.org_id,NEW.sponsor_id,NEW.scope,NEW.sponsor_role,NEW.confirmation_hash)
         IS DISTINCT FROM ROW(OLD.org_id,OLD.sponsor_id,OLD.scope,OLD.sponsor_role,OLD.confirmation_hash)
         OR (NEW.state<>OLD.state AND NOT (OLD.state='approved' AND NEW.state='consumed')))) THEN
        RAISE EXCEPTION 'device request is immutable';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
ALTER TABLE device_requests DROP COLUMN reconnect_connection_id;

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
                     'org.console_oidc.changed','agent.provision','agent.grant','agent.revoke','org.membership.changed')) NOT VALID;
