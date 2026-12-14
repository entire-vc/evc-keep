-- +goose Up
-- A human admin retires a carrier: the place is no longer managed. The row
-- stays, so verify items, discovery observations and adoption receipts keep
-- pointing at it; retired carriers take no part in verify, rotation or
-- deployment. retired_at is set exactly when the state is retired.
ALTER TABLE carriers DROP CONSTRAINT carriers_state_check;
ALTER TABLE carriers ADD CONSTRAINT carriers_state_check
    CHECK (state IN ('registered','stale','unknown','retired'));
ALTER TABLE carriers ADD COLUMN retired_at TIMESTAMPTZ;
ALTER TABLE carriers ADD CONSTRAINT carriers_retired_at
    CHECK ((state = 'retired') = (retired_at IS NOT NULL));

-- An approval is for a deployment request, a rotation, or the retirement of
-- one carrier of a prod secret. A retire approval names the carrier, its
-- secret and the request id the caller retries with; approving retires the
-- carrier in the deciding transaction.
ALTER TABLE approval_requests
    ADD COLUMN retire_carrier_id UUID,
    ADD COLUMN retire_secret_id UUID,
    ADD COLUMN retire_request_id TEXT CHECK (retire_request_id IS NULL OR retire_request_id ~ '^[A-Za-z0-9-]{1,36}$'),
    ADD CONSTRAINT approval_requests_retire_carrier_fk FOREIGN KEY (org_id, retire_carrier_id) REFERENCES carriers(org_id, id),
    ADD CONSTRAINT approval_requests_retire_secret_fk FOREIGN KEY (org_id, retire_secret_id) REFERENCES secrets(org_id, id),
    ADD CONSTRAINT approval_requests_retire_request_unique UNIQUE (org_id, retire_request_id),
    DROP CONSTRAINT approval_requests_subject_one,
    ADD CONSTRAINT approval_requests_subject_one CHECK (
        (deployment_request_id IS NOT NULL AND rotation_secret_id IS NULL AND rotation_run_id IS NULL
            AND retire_carrier_id IS NULL AND retire_secret_id IS NULL AND retire_request_id IS NULL)
     OR (deployment_request_id IS NULL AND rotation_secret_id IS NOT NULL AND rotation_run_id IS NOT NULL
            AND retire_carrier_id IS NULL AND retire_secret_id IS NULL AND retire_request_id IS NULL)
     OR (deployment_request_id IS NULL AND rotation_secret_id IS NULL AND rotation_run_id IS NULL
            AND retire_carrier_id IS NOT NULL AND retire_secret_id IS NOT NULL AND retire_request_id IS NOT NULL));
CREATE INDEX approval_requests_retire_carrier_idx ON approval_requests(org_id, retire_carrier_id)
    WHERE retire_carrier_id IS NOT NULL;

-- The frozen-content trigger covers the new columns too.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION keep_approval_frozen() RETURNS trigger AS $$
BEGIN
    IF ROW(OLD.id,OLD.org_id,OLD.deployment_request_id,OLD.binding_hash,OLD.target_key,OLD.requested_at,
           OLD.requester_type,OLD.requester_id,OLD.requester_sponsor_id,OLD.requester_via,OLD.expires_at,
           OLD.rotation_secret_id,OLD.rotation_run_id,OLD.retire_carrier_id,OLD.retire_secret_id,OLD.retire_request_id)
       IS DISTINCT FROM
       ROW(NEW.id,NEW.org_id,NEW.deployment_request_id,NEW.binding_hash,NEW.target_key,NEW.requested_at,
           NEW.requester_type,NEW.requester_id,NEW.requester_sponsor_id,NEW.requester_via,NEW.expires_at,
           NEW.rotation_secret_id,NEW.rotation_run_id,NEW.retire_carrier_id,NEW.retire_secret_id,NEW.retire_request_id) THEN
        RAISE EXCEPTION 'approval request content is immutable';
    END IF;
    IF OLD.status <> 'requested' THEN
        RAISE EXCEPTION 'approval request already decided';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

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
                     'carrier.retire'));

-- +goose Down
-- Refuse a schema rollback that would put a retired carrier back into
-- rotation and deployment, or drop a retire approval. Roll back binaries
-- independently; the carriers themselves are never deleted here.
-- +goose StatementBegin
DO $$ BEGIN
    IF EXISTS (SELECT 1 FROM carriers WHERE state = 'retired')
       OR EXISTS (SELECT 1 FROM approval_requests WHERE retire_carrier_id IS NOT NULL) THEN
        RAISE EXCEPTION 'retired carriers and retire approvals must be retained';
    END IF;
END $$;
-- +goose StatementEnd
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
                     'carrier.adopt.requested','carrier.adopt.policy_decision','carrier.adopt.result','mesh.approvals_channel')) NOT VALID;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION keep_approval_frozen() RETURNS trigger AS $$
BEGIN
    IF ROW(OLD.id,OLD.org_id,OLD.deployment_request_id,OLD.binding_hash,OLD.target_key,OLD.requested_at,
           OLD.requester_type,OLD.requester_id,OLD.requester_sponsor_id,OLD.requester_via,OLD.expires_at,
           OLD.rotation_secret_id,OLD.rotation_run_id)
       IS DISTINCT FROM
       ROW(NEW.id,NEW.org_id,NEW.deployment_request_id,NEW.binding_hash,NEW.target_key,NEW.requested_at,
           NEW.requester_type,NEW.requester_id,NEW.requester_sponsor_id,NEW.requester_via,NEW.expires_at,
           NEW.rotation_secret_id,NEW.rotation_run_id) THEN
        RAISE EXCEPTION 'approval request content is immutable';
    END IF;
    IF OLD.status <> 'requested' THEN
        RAISE EXCEPTION 'approval request already decided';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
DROP INDEX approval_requests_retire_carrier_idx;
ALTER TABLE approval_requests
    DROP CONSTRAINT approval_requests_subject_one,
    ADD CONSTRAINT approval_requests_subject_one CHECK (
        (deployment_request_id IS NOT NULL AND rotation_secret_id IS NULL AND rotation_run_id IS NULL)
     OR (deployment_request_id IS NULL AND rotation_secret_id IS NOT NULL AND rotation_run_id IS NOT NULL)),
    DROP CONSTRAINT approval_requests_retire_request_unique,
    DROP CONSTRAINT approval_requests_retire_secret_fk,
    DROP CONSTRAINT approval_requests_retire_carrier_fk,
    DROP COLUMN retire_request_id,
    DROP COLUMN retire_secret_id,
    DROP COLUMN retire_carrier_id;
ALTER TABLE carriers DROP CONSTRAINT carriers_retired_at;
ALTER TABLE carriers DROP COLUMN retired_at;
ALTER TABLE carriers DROP CONSTRAINT carriers_state_check;
ALTER TABLE carriers ADD CONSTRAINT carriers_state_check
    CHECK (state IN ('registered','stale','unknown'));
