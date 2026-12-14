-- +goose Up
ALTER TABLE agents ADD COLUMN integration_profile TEXT NOT NULL DEFAULT ''
    CHECK (integration_profile IN ('', 'bb-plugin'));
ALTER TABLE tokens ADD COLUMN integration_profile TEXT NOT NULL DEFAULT ''
    CHECK (integration_profile IN ('', 'bb-plugin'));
ALTER TABLE tokens ADD CONSTRAINT tokens_integration_agent
    CHECK (integration_profile = '' OR kind = 'a');
ALTER TABLE audit_records DROP CONSTRAINT audit_records_actor_via_closed;
ALTER TABLE audit_records ADD CONSTRAINT audit_records_actor_via_closed
    CHECK (actor_via IN ('', 'api', 'cli', 'mcp', 'mesh-plugin', 'console', 'bb-plugin')) NOT VALID;

ALTER TABLE approval_requests DROP CONSTRAINT approval_requests_requester_via_check;
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_requester_via_check
    CHECK (requester_via IN ('', 'api', 'cli', 'mcp', 'mesh-plugin', 'console', 'bb-plugin')) NOT VALID;

-- +goose Down
-- A downgrade must not turn a restricted credential into a legacy credential.
UPDATE tokens SET revoked_at = COALESCE(revoked_at, now())
    WHERE integration_profile <> '' OR (kind = 'a' AND principal_id IN
        (SELECT id FROM agents WHERE integration_profile <> ''));
ALTER TABLE tokens DROP CONSTRAINT tokens_integration_agent;
ALTER TABLE tokens DROP COLUMN integration_profile;
ALTER TABLE agents DROP COLUMN integration_profile;
ALTER TABLE audit_records DROP CONSTRAINT audit_records_actor_via_closed;
ALTER TABLE audit_records ADD CONSTRAINT audit_records_actor_via_closed
    CHECK (actor_via IN ('', 'api', 'cli', 'mcp', 'mesh-plugin', 'console')) NOT VALID;
ALTER TABLE approval_requests DROP CONSTRAINT approval_requests_requester_via_check;
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_requester_via_check
    CHECK (requester_via IN ('', 'api', 'cli', 'mcp', 'mesh-plugin', 'console')) NOT VALID;
