-- +goose Up
-- "window" is a reserved word in PostgreSQL and must stay quoted.
CREATE TABLE batch_jobs (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    connector_id TEXT,
    query TEXT,
    "window" JSONB,
    schedule TEXT,
    task_profile TEXT,
    packing JSONB,
    reduction JSONB,
    mode TEXT,
    budget JSONB,
    status TEXT,
    stats_json JSONB,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, connector_id) REFERENCES connectors(tenant_id, id)
);

ALTER TABLE batch_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE batch_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON batch_jobs
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON batch_jobs TO nightjar_app;

-- +goose Down
DROP TABLE batch_jobs;
