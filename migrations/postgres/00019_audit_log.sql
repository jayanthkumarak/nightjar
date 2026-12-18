-- +goose Up
-- Append-only: the app role receives SELECT and INSERT grants only,
-- so audit rows cannot be edited or removed through nightjar_app.
CREATE TABLE audit_log (
    id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_type TEXT,
    actor_id TEXT,
    action TEXT,
    target TEXT,
    before_json JSONB,
    after_json JSONB,
    ip INET,
    user_agent TEXT,
    PRIMARY KEY (id)
);

GRANT SELECT, INSERT ON audit_log TO nightjar_app;

-- +goose Down
DROP TABLE audit_log;
