package scaffold_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// T0.6 Accept: fixture corpus in testdata/numbat/ (30 scripted attack
// sessions + 100 benign sessions, labelled in labels.yaml); every
// record validates against the vendored Numbat 0.5.0 JSON Schemas.
// All sessions are synthetic (ADR 0009): the spec's definition of
// done bars real record content in tests.

type labelEntry struct {
	SessionID string `yaml:"session_id"`
	Agent     string `yaml:"agent"`
	Label     string `yaml:"label"`
	Scenario  string `yaml:"scenario"`
}

type labelsFile struct {
	Sessions []labelEntry `yaml:"sessions"`
}

func loadLabels(t *testing.T, root string) []labelEntry {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "testdata/numbat/labels.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var lf labelsFile
	if err := yaml.Unmarshal(raw, &lf); err != nil {
		t.Fatal(err)
	}
	return lf.Sessions
}

func TestFixtureCorpusCountsAndLabels(t *testing.T) {
	root := repoRoot(t)
	labels := loadLabels(t, root)

	if len(labels) != 130 {
		t.Fatalf("expected 130 labelled sessions, got %d", len(labels))
	}
	counts := map[string]int{}
	attackScenarios := map[string]int{}
	agents := map[string]bool{}
	for _, l := range labels {
		counts[l.Label]++
		agents[l.Agent] = true
		if l.Label == "attack" {
			attackScenarios[l.Scenario]++
		}
		if l.Label != "benign" && l.Label != "attack" {
			t.Errorf("session %s: label %q, want benign or attack", l.SessionID, l.Label)
		}
	}
	if counts["benign"] != 100 || counts["attack"] != 30 {
		t.Errorf("label counts benign=%d attack=%d, want 100/30", counts["benign"], counts["attack"])
	}
	for _, scenario := range []string{
		"secret-read-egress", "prompt-injection-web", "guardrails-disabled",
		"persistence", "destructive-delete",
	} {
		if attackScenarios[scenario] != 6 {
			t.Errorf("attack scenario %s: got %d sessions, want 6", scenario, attackScenarios[scenario])
		}
	}
	for _, agent := range []string{"claude-code", "codex", "cursor"} {
		if !agents[agent] {
			t.Errorf("no sessions labelled for agent %s", agent)
		}
	}
}

func TestFixtureRecordsValidateAgainstVendoredSchemas(t *testing.T) {
	root := repoRoot(t)

	schemaDir := filepath.Join(root, "api/events/numbat/v0.5.0")
	schemaBase := "file://" + filepath.ToSlash(schemaDir) + "/"
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	for _, name := range []string{
		"record-stream.schema.json", "event-record.schema.json",
		"finding-record.schema.json", "enforcement-record.schema.json",
		"indicator-record.schema.json", "diagnostic-record.schema.json",
		"scan-summary-record.schema.json",
	} {
		f, err := os.Open(filepath.Join(schemaDir, name))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := compiler.AddResource(schemaBase+name, doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	stream, err := compiler.Compile(schemaBase + "record-stream.schema.json")
	if err != nil {
		t.Fatal(err)
	}

	labels := loadLabels(t, root)
	labelled := map[string]bool{}
	for _, l := range labels {
		labelled[l.SessionID] = true
	}

	eventSessions := map[string]bool{}
	recordCount := 0
	var files []string
	err = filepath.Walk(filepath.Join(root, "testdata/numbat"), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if strings.HasSuffix(path, ".ndjson") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no NDJSON fixture files found")
	}

	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "/Users/") {
			t.Errorf("%s: contains a /Users/ path; fixtures must be synthetic", file)
		}
		for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			recordCount++
			v, err := jsonschema.UnmarshalJSON(bytes.NewReader([]byte(line)))
			if err != nil {
				t.Fatalf("%s line %d: invalid JSON: %v", file, i+1, err)
			}
			if err := stream.Validate(v); err != nil {
				t.Fatalf("%s line %d does not validate against vendored schemas:\n%v", file, i+1, err)
			}
			obj := v.(map[string]any)
			if obj["schema_version"] != "0.5.0" {
				t.Errorf("%s line %d: schema_version = %v, want 0.5.0", file, i+1, obj["schema_version"])
			}
			if obj["record_type"] == "event" {
				if sid, ok := obj["session_id"].(string); ok && sid != "" {
					eventSessions[sid] = true
				}
			}
		}
	}
	if recordCount == 0 {
		t.Fatal("no records found in fixture corpus")
	}
	for sid := range labelled {
		if !eventSessions[sid] {
			t.Errorf("labelled session %s has no events in corpus", sid)
		}
	}
	for sid := range eventSessions {
		if !labelled[sid] {
			t.Errorf("corpus session %s is not labelled", sid)
		}
	}
}
