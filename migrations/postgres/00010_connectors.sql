-- +goose Up
CREATE TABLE connectors (
    id TEXT NOT NULL,
    type TEXT,
    config_json JSONB,
    secret_ref TEXT,
    mapping_json JSONB,
    status TEXT,
    last_error TEXT,
    PRIMARY KEY (id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON connectors TO nightjar_app;

-- +goose Down
DROP TABLE connectors;
