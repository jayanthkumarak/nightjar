-- +goose Up
-- Roles are cluster-wide (not per-database), so creation is idempotent
-- and Down intentionally does not drop them. Passwords are local-dev
-- only; production credentials are injected outside migrations.
-- See docs/adr/0013-remove-tenancy-completely.md.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nightjar_app') THEN
        CREATE ROLE nightjar_app LOGIN PASSWORD 'nightjar-app-dev';
    END IF;
END $$;
-- +goose StatementEnd

CREATE TABLE deployment_settings (
    id TEXT PRIMARY KEY CHECK (id = 'default'),
    org_name TEXT,
    zero_retention BOOLEAN NOT NULL DEFAULT false,
    retention_days INTEGER,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE ON deployment_settings TO nightjar_app;

-- +goose Down
DROP TABLE deployment_settings;
