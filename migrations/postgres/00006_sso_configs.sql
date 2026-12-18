-- +goose Up
CREATE TABLE sso_configs (
    protocol TEXT NOT NULL CHECK (protocol IN ('OIDC', 'SAML')),
    issuer TEXT,
    client_id TEXT,
    secret_ref TEXT,
    domain_allowlist TEXT[],
    PRIMARY KEY (protocol)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON sso_configs TO nightjar_app;

-- +goose Down
DROP TABLE sso_configs;
