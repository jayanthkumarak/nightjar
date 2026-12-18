package scaffold_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repoRoot walks up from the package directory to the repository root,
// identified by the presence of both Makefile and go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "Makefile")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repository root (Makefile + go.mod) not found")
		}
		dir = parent
	}
}

func readFile(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// T0.1 Accept: layout in the Appendix of docs/PRODUCT_SPEC.md exists.
func TestScaffoldLayoutExists(t *testing.T) {
	root := repoRoot(t)
	dirs := []string{
		"docs", "docs/adr", "docs/runbooks",
		"api", "api/events",
		"cmd/njagent", "cmd/ingest-gateway", "cmd/normalizer",
		"cmd/decider-gateway", "cmd/screen-worker", "cmd/correlator",
		"cmd/investigation-worker", "cmd/sentinel-connector",
		"cmd/batch-scheduler", "cmd/notifier", "cmd/api-server",
		"internal/auth", "internal/hmac", "internal/tenancy",
		"internal/kafka", "internal/pg", "internal/ch", "internal/s3",
		"internal/schema", "internal/verdict", "internal/redact",
		"internal/telemetry", "internal/scaffold",
		"migrations/postgres", "migrations/clickhouse",
		"policy/.gleaner/screen", "policy/.gleaner/investigate", "policy/rules",
		"console/src/routes", "console/src/components", "console/src/api",
		"deploy/compose", "deploy/helm/nightjar", "deploy/terraform",
		"deploy/sentinel", "deploy/rmm", "deploy/lite",
		"packaging",
		"tools/mock-decider", "tools/eval", "tools/loadgen",
		"testdata/numbat", "testdata/sentinel",
		"eval/sets", "eval/reports",
	}
	for _, d := range dirs {
		fi, err := os.Stat(filepath.Join(root, d))
		if err != nil || !fi.IsDir() {
			t.Errorf("missing directory %s", d)
		}
	}
}

// T0.1 Accept: Makefile targets build, test, lint, up, down, e2e exist.
// up/down/e2e are stubs until T0.3/T0.5 (ADR 0002) and must say so.
func TestMakefileTargets(t *testing.T) {
	root := repoRoot(t)
	mk := readFile(t, root, "Makefile")
	for _, target := range []string{"build:", "test:", "lint:", "up:", "down:", "e2e:"} {
		if !strings.Contains(mk, "\n"+target) && !strings.HasPrefix(mk, target) {
			t.Errorf("Makefile missing target %s", target)
		}
	}
	if !strings.Contains(mk, "not yet implemented") {
		t.Error("Makefile stubs must state they are not yet implemented")
	}
	for _, dep := range []string{"T0.3", "T0.5"} {
		if !strings.Contains(mk, dep) {
			t.Errorf("Makefile stubs must reference %s", dep)
		}
	}
}

// T0.1 Accept: Go workspace and pnpm workspace for console/.
func TestWorkspaces(t *testing.T) {
	root := repoRoot(t)
	if gm := readFile(t, root, "go.mod"); !strings.Contains(gm, "go 1.26") {
		t.Error("go.mod must require Go 1.26 (floor raised from 1.23 by ADR 0010 for oapi-codegen v2.9)")
	}
	gw := readFile(t, root, "go.work")
	if !strings.Contains(gw, "go 1.26") || !strings.Contains(gw, "use .") {
		t.Errorf("go.work must declare go 1.26 and use .: got %q", gw)
	}
	pw := readFile(t, root, "pnpm-workspace.yaml")
	if !strings.Contains(pw, "console") {
		t.Error("pnpm-workspace.yaml must include console/")
	}
}

// Spec Conventions: pin Numbat, Gleaner, Guardian model ID and tokenizer
// in one versions.yaml.
func TestVersionsFile(t *testing.T) {
	root := repoRoot(t)
	v := readFile(t, root, "versions.yaml")
	for _, key := range []string{"numbat:", "gleaner:", "guardian:", "tokenizer:"} {
		if !strings.Contains(v, key) {
			t.Errorf("versions.yaml missing key %s", key)
		}
	}
}

// The spec is copied unchanged into the repo as docs/PRODUCT_SPEC.md.
func TestProductSpecPresent(t *testing.T) {
	root := repoRoot(t)
	spec := readFile(t, root, "docs/PRODUCT_SPEC.md")
	if len(spec) < 10000 {
		t.Fatalf("docs/PRODUCT_SPEC.md suspiciously small: %d bytes", len(spec))
	}
	for _, marker := range []string{"NIGHTJAR", "T0.1"} {
		if !strings.Contains(spec, marker) {
			t.Errorf("docs/PRODUCT_SPEC.md missing marker %q", marker)
		}
	}
}

// Hard rule: never commit secrets. .gitignore must keep env files out.
func TestGitignoreProtectsSecrets(t *testing.T) {
	root := repoRoot(t)
	gi := readFile(t, root, ".gitignore")
	if !strings.Contains(gi, ".env") {
		t.Error(".gitignore must exclude .env files")
	}
}
