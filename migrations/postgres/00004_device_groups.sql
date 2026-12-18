-- +goose Up
CREATE TABLE device_groups (
    id TEXT NOT NULL,
    name TEXT,
    policy_id TEXT,
    release_channel TEXT,
    PRIMARY KEY (id),
    FOREIGN KEY (policy_id) REFERENCES policies(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON device_groups TO nightjar_app;

-- +goose Down
DROP TABLE device_groups;
