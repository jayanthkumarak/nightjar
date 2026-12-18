-- +goose Up
CREATE TABLE connectors (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    type TEXT,
    config_json JSONB,
    secret_ref TEXT,
    mapping_json JSONB,
    status TEXT,
    last_error TEXT,
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE connectors ENABLE ROW LEVEL SECURITY;
ALTER TABLE connectors FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON connectors
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON connectors TO nightjar_app;

-- +goose Down
DROP TABLE connectors;
