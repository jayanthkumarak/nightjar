-- +goose Up
-- tenant_id added by decision (ADR 0007): spec core-column list for
-- this table omits it, but every row carries tenant_id (spec line 576).
CREATE TABLE device_users (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    device_id TEXT NOT NULL,
    user_ref TEXT NOT NULL,
    display_name TEXT,
    agents TEXT[],
    PRIMARY KEY (tenant_id, device_id, user_ref),
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, id)
);

ALTER TABLE device_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE device_users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON device_users
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON device_users TO nightjar_app;

-- +goose Down
DROP TABLE device_users;
