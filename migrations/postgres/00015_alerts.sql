-- +goose Up
CREATE TABLE alerts (
    id TEXT NOT NULL,
    investigation_id TEXT,
    title TEXT,
    severity TEXT,
    verdict TEXT,
    confidence DOUBLE PRECISION,
    tactic TEXT,
    status TEXT CHECK (status IN ('new', 'acknowledged', 'in_progress', 'resolved', 'suppressed')),
    disposition TEXT CHECK (disposition IN ('true_positive', 'false_positive', 'benign_expected', 'duplicate')),
    assignee_id TEXT REFERENCES users(id),
    rationale TEXT,
    first_event_at TIMESTAMPTZ,
    last_event_at TIMESTAMPTZ,
    dedupe_key TEXT,
    PRIMARY KEY (id),
    UNIQUE (dedupe_key),
    FOREIGN KEY (investigation_id) REFERENCES investigations(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON alerts TO nightjar_app;

-- +goose Down
DROP TABLE alerts;
