-- +goose Up
-- tenant_id and surrogate id added by decision (ADR 0007): the spec
-- core-column list has neither, and (alert_id, at, actor) is not a
-- safe natural key for activity rows.
CREATE TABLE alert_activity (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT,
    type TEXT CHECK (type IN ('status', 'comment', 'assign', 're-investigate', 'ticket')),
    body TEXT,
    PRIMARY KEY (tenant_id, id),
    FOREIGN KEY (tenant_id, alert_id) REFERENCES alerts(tenant_id, id)
);

ALTER TABLE alert_activity ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_activity FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON alert_activity
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON alert_activity TO nightjar_app;

-- +goose Down
DROP TABLE alert_activity;
