-- +goose Up
CREATE TABLE devices (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    group_id TEXT,
    hostname TEXT,
    os TEXT,
    arch TEXT,
    machine_ref TEXT,
    mode TEXT CHECK (mode IN ('full', 'lite')),
    secret_hash TEXT,
    secret_rotated_at TIMESTAMPTZ,
    agent_version TEXT,
    numbat_version TEXT,
    last_seen_at TIMESTAMPTZ,
    health TEXT CHECK (health IN ('ok', 'degraded', 'stale', 'offline')),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, group_id) REFERENCES device_groups(tenant_id, id)
);

ALTER TABLE devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE devices FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON devices
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON devices TO nightjar_app;

-- +goose Down
DROP TABLE devices;
