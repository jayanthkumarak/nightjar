-- +goose Up
CREATE TABLE alerts (
    tenant_id TEXT NOT NULL REFERENCES tenants(id),
    id TEXT NOT NULL,
    investigation_id TEXT,
    title TEXT,
    severity TEXT,
    verdict TEXT,
    confidence DOUBLE PRECISION,
    tactic TEXT,
    status TEXT CHECK (status IN ('new', 'acknowledged', 'in_progress', 'resolved', 'suppressed')),
    disposition TEXT CHECK (disposition IN ('true_positive', 'false_positive', 'benign_expected', 'duplicate')),
    assignee_id TEXT REFERENCES users(id),
    rationale TEXT,
    first_event_at TIMESTAMPTZ,
    last_event_at TIMESTAMPTZ,
    dedupe_key TEXT,
    PRIMARY KEY (tenant_id, id),
    UNIQUE (tenant_id, dedupe_key),
    FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations(tenant_id, id)
);

ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON alerts
    FOR ALL TO nightjar_app
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, UPDATE, DELETE ON alerts TO nightjar_app;

-- +goose Down
DROP TABLE alerts;
