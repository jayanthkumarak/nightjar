-- +goose Up
CREATE TABLE suppressions (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    scope TEXT CHECK (scope IN ('device', 'group', 'agent', 'user')),
    match_json JSONB,
    reason TEXT,
    expires_at TIMESTAMPTZ,
    created_by TEXT,
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE suppressions ENABLE ROW LEVEL SECURITY;
ALTER TABLE suppressions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON suppressions
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON suppressions TO nightjar_app;

-- +goose Down
DROP TABLE suppressions;
