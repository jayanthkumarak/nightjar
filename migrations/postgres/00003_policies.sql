-- +goose Up
CREATE TABLE policies (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    version INTEGER NOT NULL,
    "json" JSONB,
    updated_by TEXT REFERENCES users(id),
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, version)
);

ALTER TABLE policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON policies
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON policies TO nightjar_app;

-- +goose Down
DROP TABLE policies;
