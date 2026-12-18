-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE IF NOT EXISTS nightjar.signals (
    tenant_id String,
    session_key String,
    ts DateTime64(3, 'UTC'),
    signal_id String,
    event_id String,
    source LowCardinality(String),
    score Float64,
    category LowCardinality(String),
    severity LowCardinality(String)
) ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (tenant_id, session_key, ts)
TTL ts + INTERVAL 180 DAY;

-- +goose Down
DROP TABLE IF EXISTS nightjar.signals;
