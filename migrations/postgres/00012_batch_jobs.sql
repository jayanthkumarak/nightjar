-- +goose Up
-- "window" is a reserved word in PostgreSQL and must stay quoted.
CREATE TABLE batch_jobs (
    id TEXT NOT NULL,
    connector_id TEXT,
    query TEXT,
    "window" JSONB,
    schedule TEXT,
    task_profile TEXT,
    packing JSONB,
    reduction JSONB,
    mode TEXT,
    budget JSONB,
    status TEXT,
    stats_json JSONB,
    PRIMARY KEY (id),
    FOREIGN KEY (connector_id) REFERENCES connectors(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON batch_jobs TO nightjar_app;

-- +goose Down
DROP TABLE batch_jobs;
