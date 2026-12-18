package scaffold_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// T0.4 Accept: migrations with goose for PostgreSQL and versioned SQL
// for ClickHouse, covering every table in Data model; migrate up and
// down cleanly; nightjar_app least-privilege grants applied.
// Tenancy was removed completely after T0.4 (ADR 0013): no
// tenant_id columns, no RLS; append-only audit_log is enforced by
// grants (SELECT/INSERT only), verified here and live in CI.

var pgTables = []string{
	"deployment_settings", "users", "policies", "device_groups",
	"api_keys", "sso_configs", "devices", "device_users",
	"enrollment_tokens", "connectors", "connector_cursors",
	"batch_jobs", "batch_chunks", "investigations", "alerts",
	"alert_activity", "suppressions", "notification_channels",
	"audit_log", "usage_daily", "releases",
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

var seqRe = regexp.MustCompile(`^\d{5}_[a-z0-9_]+\.sql$`)

func TestPostgresMigrationsCoverEveryTable(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "migrations/postgres")

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) < len(pgTables) {
		t.Errorf("expected at least %d postgres migration files, got %d", len(pgTables), len(entries))
	}
	for i, e := range entries {
		if !seqRe.MatchString(e.Name()) {
			t.Errorf("migration %q is not sequentially numbered", e.Name())
		}
		wantPrefix := fmt.Sprintf("%05d_", i+1)
		if !strings.HasPrefix(e.Name(), wantPrefix) {
			t.Errorf("migration %q does not have expected sequential prefix %q", e.Name(), wantPrefix)
		}
		b, readErr := os.ReadFile(filepath.Join(dir, e.Name()))
		if readErr != nil {
			t.Fatal(readErr)
		}
		content := string(b)
		if !strings.Contains(content, "-- +goose Up") {
			t.Errorf("%s: missing goose Up section", e.Name())
		}
		if !strings.Contains(content, "-- +goose Down") {
			t.Errorf("%s: missing goose Down section", e.Name())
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

func TestNightjarAppGrantsAndNoRLS(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "migrations/postgres")

	for _, table := range pgTables {
		_, content := migrationFile(t, dir, table)
		if !strings.Contains(content, "TO nightjar_app") {
			t.Errorf("%s: missing nightjar_app grant", table)
		}
		for _, banned := range []string{
			"tenant_id", "ROW LEVEL SECURITY", "CREATE POLICY",
			"current_setting('app.tenant_id'",
		} {
			if strings.Contains(content, banned) {
				t.Errorf("%s: tenancy/RLS remnant %q found (ADR 0013)", table, banned)
			}
		}
	}

	// audit_log stays append-only through grants alone: SELECT/INSERT
	// only for nightjar_app, never UPDATE/DELETE.
	_, audit := migrationFile(t, dir, "audit_log")
	if !strings.Contains(audit, "GRANT SELECT, INSERT ON audit_log TO nightjar_app") {
		t.Error("audit_log: expected SELECT/INSERT-only grant to nightjar_app")
	}
	if strings.Contains(audit, "UPDATE") && strings.Contains(audit, "GRANT") && strings.Contains(audit, "INSERT, UPDATE") {
		t.Error("audit_log: UPDATE grant would break append-only immutability")
	}

	// deployment_settings is the singleton row; nightjar_app may
	// insert/update it (PATCH /settings) but never delete it.
	_, settings := migrationFile(t, dir, "deployment_settings")
	if !strings.Contains(settings, "CHECK (id = 'default')") {
		t.Error("deployment_settings: expected singleton CHECK (id = 'default')")
	}
	if !strings.Contains(settings, "GRANT SELECT, INSERT, UPDATE ON deployment_settings TO nightjar_app") {
		t.Error("deployment_settings: expected SELECT/INSERT/UPDATE grant")
	}
	if strings.Contains(settings, "DELETE ON deployment_settings") {
		t.Error("deployment_settings: DELETE grant must not be granted")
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
		"zero RLS tables",
		"deployment_settings",
		"migrations/clickhouse",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("ci.yml migrations job missing %q", want)
		}
	}
}
