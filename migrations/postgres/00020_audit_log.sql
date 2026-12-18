-- +goose Up
-- Append-only (spec): SELECT and INSERT policies only, and the app
-- role receives no UPDATE/DELETE grant, so audit rows cannot be
-- edited or removed through nightjar_app (or the owner, via FORCE).
CREATE TABLE audit_log (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type TEXT,
    actor_id TEXT,
    action TEXT,
    target TEXT,
    before_json JSONB,
    after_json JSONB,
    ip INET,
    user_agent TEXT,
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_log_select ON audit_log
    FOR SELECT TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY audit_log_insert ON audit_log
    FOR INSERT TO nightjar_app
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT ON audit_log TO nightjar_app;

-- +goose Down
DROP TABLE audit_log;
