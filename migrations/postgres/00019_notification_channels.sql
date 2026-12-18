-- +goose Up
CREATE TABLE notification_channels (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    type TEXT,
    config_json JSONB,
    secret_ref TEXT,
    min_severity TEXT,
    PRIMARY KEY (tenant_id, id)
);

ALTER TABLE notification_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_channels FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON notification_channels
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON notification_channels TO nightjar_app;

-- +goose Down
DROP TABLE notification_channels;
