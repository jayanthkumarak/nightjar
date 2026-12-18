-- +goose Up
CREATE TABLE usage_daily (
    day DATE NOT NULL,
    events BIGINT,
    screen_requests BIGINT,
    investigate_requests BIGINT,
    input_tokens BIGINT,
    output_tokens BIGINT,
    batch_rows BIGINT,
    PRIMARY KEY (day)
);

GRANT SELECT, INSERT, UPDATE, DELETE ON usage_daily TO nightjar_app;

-- +goose Down
DROP TABLE usage_daily;
