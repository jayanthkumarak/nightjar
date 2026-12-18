-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE IF NOT EXISTS nightjar.indicators (
    tenant_id String,
    type LowCardinality(String),
    value String,
    count UInt64,
    first_seen DateTime64(3, 'UTC'),
    last_seen DateTime64(3, 'UTC'),
    sample_event_id String
) ENGINE = ReplacingMergeTree(count)
ORDER BY (tenant_id, type, value)
TTL last_seen + INTERVAL 365 DAY;

-- +goose Down
DROP TABLE IF EXISTS nightjar.indicators;
