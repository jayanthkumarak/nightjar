-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE IF NOT EXISTS nightjar.decider_scores (
    ts DateTime64(3, 'UTC'),
    event_id String,
    origin LowCardinality(String),
    tier LowCardinality(String),
    model String,
    answers JSON,
    screen_score Float64,
    inferred UInt8,
    input_tokens UInt64,
    output_tokens UInt64
) ENGINE = MergeTree
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, event_id)
TTL ts + INTERVAL 180 DAY;

-- +goose Down
DROP TABLE IF EXISTS nightjar.decider_scores;
