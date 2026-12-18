-- +goose Up
-- "window" is a reserved word in PostgreSQL and must stay quoted.
CREATE TABLE batch_chunks (
    id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    "window" JSONB,
    status TEXT,
    rows_read BIGINT,
    rows_judged BIGINT,
    tokens BIGINT,
    object_key TEXT,
    attempts INTEGER,
    error TEXT,
    PRIMARY KEY (id),
    FOREIGN KEY (job_id) REFERENCES batch_jobs(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON batch_chunks TO nightjar_app;

-- +goose Down
DROP TABLE batch_chunks;
