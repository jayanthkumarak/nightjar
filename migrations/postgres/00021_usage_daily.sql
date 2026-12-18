-- +goose Up
CREATE TABLE usage_daily (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    day DATE NOT NULL,
    events BIGINT,
    screen_requests BIGINT,
    investigate_requests BIGINT,
    input_tokens BIGINT,
    output_tokens BIGINT,
    batch_rows BIGINT,
    PRIMARY KEY (tenant_id, day)
);

ALTER TABLE usage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON usage_daily
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON usage_daily TO nightjar_app;

-- +goose Down
DROP TABLE usage_daily;
