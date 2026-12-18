-- +goose Up
CREATE TABLE api_keys (
    id TEXT NOT NULL,
    name TEXT,
    hash TEXT,
    scopes TEXT[],
    expires_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    PRIMARY KEY (id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON api_keys TO nightjar_app;

-- +goose Down
DROP TABLE api_keys;
