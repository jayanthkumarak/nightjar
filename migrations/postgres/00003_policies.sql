-- +goose Up
CREATE TABLE policies (
    id TEXT NOT NULL,
    version INTEGER NOT NULL,
    "json" JSONB,
    updated_by TEXT REFERENCES users(id),
    PRIMARY KEY (id),
    UNIQUE (version)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON policies TO nightjar_app;

-- +goose Down
DROP TABLE policies;
