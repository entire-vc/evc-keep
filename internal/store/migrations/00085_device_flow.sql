-- +goose Up
CREATE TABLE device_requests (
    id UUID PRIMARY KEY,
    principal_id UUID NOT NULL UNIQUE,
    device_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(device_hash)=32),
    user_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(user_hash)=32),
    client TEXT NOT NULL CHECK (client='bb-plugin'),
    label TEXT NOT NULL,
    profile TEXT NOT NULL CHECK (profile='bb-plugin'),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','denied','consumed')),
    expires_at TIMESTAMPTZ NOT NULL,
    next_poll_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    poll_interval INTEGER NOT NULL DEFAULT 5 CHECK (poll_interval>=5),
    org_id UUID REFERENCES organizations(id),
    sponsor_id UUID,
    scope TEXT,
    sponsor_role TEXT,
    confirmation_hash BYTEA CHECK (octet_length(confirmation_hash)=32),
    FOREIGN KEY (org_id,sponsor_id) REFERENCES users(org_id,id),
    CHECK ((state='pending') = (confirmation_hash IS NULL)),
    CHECK (state='pending' OR (org_id IS NOT NULL AND sponsor_id IS NOT NULL AND scope IS NOT NULL AND sponsor_role IS NOT NULL))
);
-- A decision freezes the confirmed snapshot even for direct SQL writers.
-- +goose StatementBegin
CREATE FUNCTION keep_device_frozen() RETURNS trigger LANGUAGE plpgsql AS $$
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
CREATE TRIGGER device_frozen BEFORE UPDATE ON device_requests FOR EACH ROW EXECUTE FUNCTION keep_device_frozen();

-- +goose Down
DROP TABLE device_requests;
DROP FUNCTION keep_device_frozen();
