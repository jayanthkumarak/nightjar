-- +goose Up
CREATE TABLE device_users (
    device_id TEXT NOT NULL,
    user_ref TEXT NOT NULL,
    display_name TEXT,
    agents TEXT[],
    PRIMARY KEY (device_id, user_ref),
    FOREIGN KEY (device_id) REFERENCES devices(id)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON device_users TO nightjar_app;

-- +goose Down
DROP TABLE device_users;
