-- +goose Up
CREATE TABLE devices (
    id TEXT NOT NULL,
    group_id TEXT,
    hostname TEXT,
    os TEXT,
    arch TEXT,
    machine_ref TEXT,
    mode TEXT CHECK (mode IN ('full', 'lite')),
    secret_hash TEXT,
    secret_rotated_at TIMESTAMPTZ,
    agent_version TEXT,
    numbat_version TEXT,
    last_seen_at TIMESTAMPTZ,
    health TEXT CHECK (health IN ('ok', 'degraded', 'stale', 'offline')),
    revoked_at TIMESTAMPTZ,
    PRIMARY KEY (id),
    FOREIGN KEY (group_id) REFERENCES device_groups(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON devices TO nightjar_app;

-- +goose Down
DROP TABLE devices;
