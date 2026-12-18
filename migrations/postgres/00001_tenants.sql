-- +goose Up
-- Roles are cluster-wide (not per-database), so creation is idempotent
-- and Down intentionally does not drop them. Passwords are local-dev
-- only; production credentials are injected outside migrations.
-- See docs/adr/0007-database-migrations-and-rls.md.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nightjar_app') THEN
        CREATE ROLE nightjar_app LOGIN PASSWORD 'nightjar-app-dev';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nightjar_bypass') THEN
        CREATE ROLE nightjar_bypass LOGIN BYPASSRLS PASSWORD 'nightjar-bypass-dev';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE tenants (
    id TEXT PRIMARY KEY,
    name TEXT,
    plan TEXT,
    region TEXT,
    status TEXT,
    zero_retention BOOLEAN NOT NULL DEFAULT false,
    retention_days INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

GRANT SELECT ON tenants TO nightjar_app;

-- +goose Down
DROP TABLE tenants;
