-- +goose Up
ALTER TABLE approval_requests DROP CONSTRAINT approval_requests_requester_via_check;
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_requester_via_check
    CHECK (requester_via IN ('','api','cli','mcp','mesh-plugin','console','bb-plugin'));

-- Client-asserted correlation only; never an identity or decision input.
ALTER TABLE approval_requests ADD COLUMN requester_session_ref TEXT NOT NULL DEFAULT ''
    CHECK (char_length(requester_session_ref) <= 128);
CREATE INDEX approval_requests_session_ref_idx ON approval_requests(org_id,requester_session_ref)
    WHERE requester_session_ref <> '';
-- +goose StatementBegin
CREATE FUNCTION keep_approval_session_ref_frozen() RETURNS trigger AS $$
BEGIN
    IF OLD.requester_session_ref IS DISTINCT FROM NEW.requester_session_ref THEN
        RAISE EXCEPTION 'approval requester metadata is immutable';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd
CREATE TRIGGER approval_requests_session_ref_frozen BEFORE UPDATE ON approval_requests
    FOR EACH ROW EXECUTE FUNCTION keep_approval_session_ref_frozen();

-- +goose Down
-- Refuse downgrade while any immutable BB approval remains: old code must
-- never silently reinterpret a console-only request as an ordinary approval.
-- Correlation metadata must not be silently discarded either.
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_session_ref_downgrade_check
    CHECK (requester_session_ref = '');
ALTER TABLE approval_requests DROP CONSTRAINT approval_requests_requester_via_check;
ALTER TABLE approval_requests ADD CONSTRAINT approval_requests_requester_via_check
    CHECK (requester_via IN ('','api','cli','mcp','mesh-plugin','console'));
DROP TRIGGER approval_requests_session_ref_frozen ON approval_requests;
DROP FUNCTION keep_approval_session_ref_frozen();
ALTER TABLE approval_requests DROP COLUMN requester_session_ref;
