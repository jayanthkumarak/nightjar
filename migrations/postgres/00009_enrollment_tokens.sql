-- +goose Up
CREATE TABLE enrollment_tokens (
    id TEXT NOT NULL,
    group_id TEXT,
    hash TEXT,
    max_uses INTEGER,
    uses INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (id),
    FOREIGN KEY (group_id) REFERENCES device_groups(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON enrollment_tokens TO nightjar_app;

-- +goose Down
DROP TABLE enrollment_tokens;
