-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE IF NOT EXISTS nightjar.device_health (
    device_id String,
    ts DateTime64(3, 'UTC'),
    payload String,
    ship_lag_bytes Int64,
    hook_status String
) ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (device_id, ts)
TTL ts + INTERVAL 30 DAY;

-- +goose Down
DROP TABLE IF EXISTS nightjar.device_health;
