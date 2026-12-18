-- +goose Up
CREATE TABLE notification_channels (
    id TEXT NOT NULL,
    type TEXT,
    config_json JSONB,
    secret_ref TEXT,
    min_severity TEXT,
    PRIMARY KEY (id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON notification_channels TO nightjar_app;

-- +goose Down
DROP TABLE notification_channels;
