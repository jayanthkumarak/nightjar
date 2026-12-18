package scaffold_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// T0.4 Accept: migrations with goose for PostgreSQL and versioned SQL
// for ClickHouse, covering every table in Data model; migrate up and
// down cleanly; RLS policies present on every tenant table.
// Decisions (ADR 0007): child tables carry tenant_id + RLS (19 tenant
// tables); ClickHouse uses the goose driver (NO TRANSACTION); the
// spec's ClickHouse `usage` table is deferred (no detail anywhere).

var pgTables = []string{
	"tenants", "users", "policies", "device_groups", "memberships",
	"api_keys", "sso_configs", "devices", "device_users",
	"enrollment_tokens", "connectors", "connector_cursors",
	"batch_jobs", "batch_chunks", "investigations", "alerts",
	"alert_activity", "suppressions", "notification_channels",
	"audit_log", "usage_daily", "releases",
}

// Tenant-owned tables: RLS required. Includes the four child tables
// (device_users, connector_cursors, batch_chunks, alert_activity)
// which gained a tenant_id column by decision (ADR 0007).
var tenantTables = []string{
	"memberships", "api_keys", "sso_configs", "device_groups",
	"enrollment_tokens", "devices", "device_users", "policies",
	"connectors", "connector_cursors", "batch_jobs", "batch_chunks",
	"investigations", "alerts", "alert_activity", "suppressions",
	"notification_channels", "audit_log", "usage_daily",
}

var chTables = []string{
	"agent_events", "decider_scores", "signals", "device_health", "indicators",
}

func migrationFile(t *testing.T, dir, table string) (name, content string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), "_"+table+".sql") {
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			return e.Name(), string(b)
		}
	}
	t.Fatalf("no migration file for table %s in %s", table, dir)
	return "", ""
}

var seqRe = regexp.MustCompile(`^\d{5}_[a-z_]+\.sql$`)

func TestPostgresMigrationsCoverEveryTable(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "migrations/postgres")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(pgTables) {
		t.Errorf("expected %d postgres migration files, got %d", len(pgTables), len(entries))
	}
	for _, e := range entries {
		if !seqRe.MatchString(e.Name()) {
			t.Errorf("migration %q is not sequentially numbered", e.Name())
		}
	}

	for _, table := range pgTables {
		name, content := migrationFile(t, dir, table)
		if !strings.Contains(content, "-- +goose Up") {
			t.Errorf("%s: missing goose Up section", name)
		}
		if !strings.Contains(content, "-- +goose Down") {
			t.Errorf("%s: missing goose Down section", name)
		}
		if !strings.Contains(content, "CREATE TABLE "+table) && !strings.Contains(content, "CREATE TABLE public."+table) {
			t.Errorf("%s: does not create table %s", name, table)
		}
		if !strings.Contains(content, "DROP TABLE "+table) && !strings.Contains(content, "DROP TABLE IF EXISTS "+table) {
			t.Errorf("%s: Down does not drop table %s", name, table)
		}
	}
}

func TestRLSOnEveryTenantTable(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "migrations/postgres")
	isTenant := map[string]bool{}
	for _, table := range tenantTables {
		isTenant[table] = true
	}

	for _, table := range pgTables {
		_, content := migrationFile(t, dir, table)
		if isTenant[table] {
			for _, want := range []string{
				"ENABLE ROW LEVEL SECURITY",
				"FORCE ROW LEVEL SECURITY",
				"CREATE POLICY",
				"current_setting('app.tenant_id', true)",
				"WITH CHECK",
			} {
				if !strings.Contains(content, want) {
					t.Errorf("%s: tenant table missing %q", table, want)
				}
			}
		} else if strings.Contains(content, "CREATE POLICY") {
			t.Errorf("%s: global table should not carry a tenant RLS policy", table)
		}
	}

	// audit_log is append-only: SELECT/INSERT policies only, no FOR ALL.
	_, audit := migrationFile(t, dir, "audit_log")
	if !strings.Contains(audit, "FOR SELECT") || !strings.Contains(audit, "FOR INSERT") {
		t.Error("audit_log: expected FOR SELECT and FOR INSERT policies (append-only)")
	}
	if strings.Contains(audit, "FOR ALL") {
		t.Error("audit_log: FOR ALL policy would allow UPDATE/DELETE")
	}

	// Child tables gained tenant_id as first column (decision, ADR 0007).
	for _, table := range []string{"device_users", "connector_cursors", "batch_chunks", "alert_activity"} {
		_, content := migrationFile(t, dir, table)
		if !strings.Contains(content, "tenant_id TEXT NOT NULL") {
			t.Errorf("%s: expected tenant_id TEXT NOT NULL column", table)
		}
	}
}

func TestClickHouseMigrations(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "migrations/clickhouse")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(chTables) {
		t.Errorf("expected %d clickhouse migration files, got %d", len(chTables), len(entries))
	}
	for _, table := range chTables {
		name, content := migrationFile(t, dir, table)
		if !strings.HasPrefix(content, "-- +goose NO TRANSACTION") {
			t.Errorf("%s: first line must be the goose NO TRANSACTION marker (dialect-clickhouse.md)", name)
		}
		if !strings.Contains(content, "CREATE TABLE IF NOT EXISTS nightjar."+table) {
			t.Errorf("%s: does not create nightjar.%s idempotently", name, table)
		}
		if !strings.Contains(content, "DROP TABLE IF EXISTS nightjar."+table) {
			t.Errorf("%s: Down does not drop nightjar.%s", name, table)
		}
	}
}

func TestGoosePinnedAndCIMigrationJob(t *testing.T) {
	root := repoRoot(t)

	versions := readFile(t, root, "versions.yaml")
	if !strings.Contains(versions, "goose: v3.30.2") {
		t.Error("versions.yaml must pin goose v3.30.2")
	}

	wf := readFile(t, root, ".github/workflows/ci.yml")
	for _, want := range []string{
		"migrations:",
		"goose@v3.30.2",
		"GOTOOLCHAIN: auto",
		"down-to 0",
		"nightjar_app",
		"migrations/clickhouse",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("ci.yml migrations job missing %q", want)
		}
	}
}
