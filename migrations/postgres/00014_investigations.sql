-- +goose Up
CREATE TABLE investigations (
    id TEXT NOT NULL,
    session_key TEXT,
    device_id TEXT,
    user_ref TEXT,
    origin TEXT CHECK (origin IN ('stream', 'batch')),
    trigger_event_ids TEXT[],
    answers_json JSONB,
    verdict TEXT,
    status TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (id),
    FOREIGN KEY (device_id) REFERENCES devices(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON investigations TO nightjar_app;

-- +goose Down
DROP TABLE investigations;
