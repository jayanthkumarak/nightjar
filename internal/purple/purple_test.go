package purple

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/schema"

	"gopkg.in/yaml.v3"
)

func repoRootFromHere(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("could not find repo root containing go.mod")
		}
		dir = parent
	}
}

// TestFixtureCorpusValidatesAgainstVendoredSchemas preserves the T0.6 schema
// contract across every record in testdata/numbat/.
func TestFixtureCorpusValidatesAgainstVendoredSchemas(t *testing.T) {
	root := repoRootFromHere(t)
	v := schema.NewValidator()
	files, err := filepath.Glob(filepath.Join(root, "testdata", "numbat", "*", "*.ndjson"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixture ndjson files found under %s", root)
	}
	total := 0
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Bytes()
			if len(line) == 0 {
				continue
			}
			total++
			if res := v.ValidateLine(line); res.Outcome != schema.OutcomeValid {
				_ = fh.Close()
				t.Fatalf("%s:%d failed schema validation: %s (%s)", f, lineNo, res.Outcome, res.Reason)
			}
		}
		_ = fh.Close()
		if err := sc.Err(); err != nil {
			t.Fatalf("scan %s: %v", f, err)
		}
	}
	if total < 500 {
		t.Fatalf("expected full fixture corpus (>500 records), validated only %d", total)
	}
}

func assertSuite(t *testing.T, res SuiteResult) {
	t.Helper()
	t.Logf("[%s] %s (%dms)", res.Name, res.Summary, res.DurationMS)
	if !res.Passed {
		for _, f := range res.Failures {
			t.Errorf("FAILURE: %s", f)
		}
	}
}

func TestPurpleCorpusBenchmark(t *testing.T) {
	assertSuite(t, RunCorpusBenchmark(context.Background(), repoRootFromHere(t)))
}

func TestPurpleEvasionAndTamper(t *testing.T) {
	assertSuite(t, RunEvasionAndTamperSuite(context.Background(), repoRootFromHere(t)))
}

func TestPurplePromptInjectionAndHijack(t *testing.T) {
	assertSuite(t, RunPromptInjectionAndHijackSuite(context.Background(), repoRootFromHere(t)))
}

func TestPurpleCanaryRedactionAndIgnorePaths(t *testing.T) {
	assertSuite(t, RunCanaryRedactionSuite(context.Background(), repoRootFromHere(t)))
}

func TestPurpleFloodBudgetAndCrashRecovery(t *testing.T) {
	assertSuite(t, RunFloodBudgetAndCrashRecoverySuite(context.Background(), repoRootFromHere(t)))
}

// TestEmbeddedNumbatFixtures guards the embedded copy of the corpus: with no
// checkout fixtures present, labels must parse and the corpus list must be
// non-empty (this is what lets a standalone binary run purple).
func TestEmbeddedNumbatFixtures(t *testing.T) {
	empty := t.TempDir()
	raw, err := loadLabels(empty)
	if err != nil {
		t.Fatalf("loadLabels from embedded fixtures: %v", err)
	}
	var lf labelFile
	if err := yaml.Unmarshal(raw, &lf); err != nil {
		t.Fatalf("parse embedded labels.yaml: %v", err)
	}
	if len(lf.Sessions) == 0 {
		t.Fatal("embedded labels.yaml has no sessions")
	}
	files, cleanup, err := corpusFiles(empty)
	defer cleanup()
	if err != nil {
		t.Fatalf("corpusFiles from embedded fixtures: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("embedded corpus file list is empty")
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("embedded corpus file %s: %v", f, err)
		}
	}
}
