-- +goose NO TRANSACTION
-- +goose Up
CREATE TABLE IF NOT EXISTS nightjar.agent_events (
    tenant_id String,
    device_id String,
    user_ref String,
    session_key String,
    session_id String,
    session_tree_id String,
    parent_session_id String,
    run_id String,
    ts DateTime64(3, 'UTC'),
    received_at DateTime64(3, 'UTC'),
    event_id String,
    agent LowCardinality(String),
    capture LowCardinality(String),
    kind LowCardinality(String),
    actor String,
    target String,
    mcp_server String,
    mcp_tool String,
    decision LowCardinality(String),
    approval_status String,
    approval_actor String,
    exit_code Int64,
    model String,
    model_provider String,
    project_path String,
    text String,
    tool_input String,
    tool_result String,
    numbat_rule_id String,
    severity LowCardinality(String),
    expire_at DateTime64(3, 'UTC'),
    raw String CODEC(ZSTD(1))
) ENGINE = ReplacingMergeTree(received_at)
PARTITION BY toYYYYMM(ts)
ORDER BY (tenant_id, device_id, session_key, ts, event_id)
TTL expire_at;

-- +goose Down
DROP TABLE IF EXISTS nightjar.agent_events;
