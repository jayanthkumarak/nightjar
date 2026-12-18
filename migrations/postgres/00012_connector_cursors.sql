-- +goose Up
-- tenant_id added by decision (ADR 0007), see 00009 header note.
CREATE TABLE connector_cursors (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    connector_id TEXT NOT NULL,
    query_hash TEXT NOT NULL,
    cursor_json JSONB,
    updated_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, connector_id, query_hash),
    FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors(tenant_id, id)
);

ALTER TABLE connector_cursors ENABLE ROW LEVEL SECURITY;
ALTER TABLE connector_cursors FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON connector_cursors
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON connector_cursors TO nightjar_app;

-- +goose Down
DROP TABLE connector_cursors;
