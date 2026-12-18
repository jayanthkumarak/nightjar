-- +goose Up
CREATE TABLE releases (
    version TEXT NOT NULL,
    channel TEXT NOT NULL,
    platform TEXT NOT NULL,
    arch TEXT NOT NULL,
    url TEXT,
    sha256 TEXT,
    signature TEXT,
    rollout_percent INTEGER,
    PRIMARY KEY (version, channel, platform, arch)
);

GRANT SELECT ON releases TO nightjar_app;

-- +goose Down
DROP TABLE releases;
