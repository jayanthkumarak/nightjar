-- +goose Up
CREATE TABLE users (
    id TEXT PRIMARY KEY,
    email TEXT,
    name TEXT,
    idp_subject TEXT,
    last_login_at TIMESTAMPTZ
);

GRANT SELECT, INSERT, UPDATE ON users TO nightjar_app;

-- +goose Down
DROP TABLE users;
