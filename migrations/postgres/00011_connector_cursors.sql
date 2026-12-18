-- +goose Up
CREATE TABLE connector_cursors (
    connector_id TEXT NOT NULL,
    query_hash TEXT NOT NULL,
    cursor_json JSONB,
    updated_at TIMESTAMPTZ,
    PRIMARY KEY (connector_id, query_hash),
    FOREIGN KEY (connector_id) REFERENCES connectors(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON connector_cursors TO nightjar_app;

-- +goose Down
DROP TABLE connector_cursors;
