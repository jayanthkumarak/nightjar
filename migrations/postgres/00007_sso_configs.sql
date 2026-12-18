-- +goose Up
CREATE TABLE sso_configs (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    protocol TEXT NOT NULL CHECK (protocol IN ('OIDC', 'SAML')),
    issuer TEXT,
    client_id TEXT,
    secret_ref TEXT,
    domain_allowlist TEXT[],
    PRIMARY KEY (tenant_id, protocol)
);

ALTER TABLE sso_configs ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_configs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sso_configs
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON sso_configs TO nightjar_app;

-- +goose Down
DROP TABLE sso_configs;
