-- +goose Up
CREATE TABLE suppressions (
    id TEXT NOT NULL,
    scope TEXT CHECK (scope IN ('device', 'group', 'agent', 'user')),
    match_json JSONB,
    reason TEXT,
    expires_at TIMESTAMPTZ,
    created_by TEXT,
    PRIMARY KEY (id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON suppressions TO nightjar_app;

-- +goose Down
DROP TABLE suppressions;
