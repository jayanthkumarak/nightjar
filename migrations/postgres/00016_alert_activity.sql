-- +goose Up
-- Surrogate id added by decision (ADR 0007): (alert_id, at, actor) is
-- not a safe natural key for activity rows.
CREATE TABLE alert_activity (
    id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT,
    type TEXT CHECK (type IN ('status', 'comment', 'assign', 're-investigate', 'ticket')),
    body TEXT,
    PRIMARY KEY (id),
    FOREIGN KEY (alert_id) REFERENCES alerts(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON alert_activity TO nightjar_app;

-- +goose Down
DROP TABLE alert_activity;
