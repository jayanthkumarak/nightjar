-- +goose Up
-- tenant_id added by decision (ADR 0007), see 00009 header note.
-- "window" is a reserved word in PostgreSQL and must stay quoted.
CREATE TABLE batch_chunks (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    "window" JSONB,
    status TEXT,
    rows_read BIGINT,
    rows_judged BIGINT,
    tokens BIGINT,
    object_key TEXT,
    attempts INTEGER,
    error TEXT,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, job_id) REFERENCES batch_jobs(tenant_id, id)
);

ALTER TABLE batch_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE batch_chunks FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON batch_chunks
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON batch_chunks TO nightjar_app;

-- +goose Down
DROP TABLE batch_chunks;
