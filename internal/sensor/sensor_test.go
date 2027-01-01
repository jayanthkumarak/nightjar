package sensor

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

var testReceivedAt = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

type stubAdapter struct {
	kind string
}

func (s stubAdapter) Kind() string { return s.kind }

func (s stubAdapter) ParseLine(line []byte, defaultDeviceID string, receivedAt time.Time) (normalize.Envelope, error) {
	return normalize.Envelope{}, nil
}

func TestNewDefaultRegistryKinds(t *testing.T) {
	r := NewDefaultRegistry()
	got := r.Kinds()
	want := []string{KindDefenseClaw, KindNumbat, KindSanta}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Kinds() = %v, want %v", got, want)
	}
}

func TestRegistryGet(t *testing.T) {
	r := NewDefaultRegistry()
	for _, kind := range []string{KindNumbat, KindDefenseClaw, KindSanta} {
		a, ok := r.Get(kind)
		if !ok {
			t.Fatalf("Get(%q) missing adapter", kind)
		}
		if a.Kind() != kind {
			t.Fatalf("Get(%q).Kind() = %q", kind, a.Kind())
		}
	}
	if _, ok := r.Get("does-not-exist"); ok {
		t.Fatal("Get(unknown) returned an adapter")
	}
}

func TestRegistryRegisterCustom(t *testing.T) {
	r := NewDefaultRegistry()
	r.Register(stubAdapter{kind: "custom"})
	if _, ok := r.Get("custom"); !ok {
		t.Fatal("custom adapter not registered")
	}
	if ks := r.Kinds(); len(ks) != 4 {
		t.Fatalf("Kinds() = %v, want 4 entries", ks)
	}
}

func TestRegistryParseUnknownKind(t *testing.T) {
	r := NewDefaultRegistry()
	if _, err := r.Parse("nope", []byte(`{}`), "dev", testReceivedAt); err == nil {
		t.Fatal("Parse with unknown kind should error")
	}
}

func TestNumbatAdapterPassthrough(t *testing.T) {
	line := []byte(`{"schema_version":"numbat.v1","record_type":"event","event_id":"evt-42","endpoint":{"device_id":"dev-alpha","username":"kim","hostname":"host-a"}}`)
	env, err := NumbatAdapter{}.ParseLine(line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.EnvelopeVersion != 1 {
		t.Fatalf("EnvelopeVersion = %d, want 1", env.EnvelopeVersion)
	}
	if env.Source != KindNumbat {
		t.Fatalf("Source = %q, want %q", env.Source, KindNumbat)
	}
	if env.DeviceID != "dev-alpha" {
		t.Fatalf("DeviceID = %q, want dev-alpha", env.DeviceID)
	}
	if env.UserRef != "kim" {
		t.Fatalf("UserRef = %q, want kim", env.UserRef)
	}
	if env.SchemaVersion != "numbat.v1" || env.RecordType != "event" {
		t.Fatalf("SchemaVersion/RecordType = %q/%q", env.SchemaVersion, env.RecordType)
	}
	if env.DedupeKey != "dev-alpha:event:evt-42" {
		t.Fatalf("DedupeKey = %q, want dev-alpha:event:evt-42", env.DedupeKey)
	}
	if !env.ReceivedAt.Equal(testReceivedAt) {
		t.Fatalf("ReceivedAt = %v, want %v", env.ReceivedAt, testReceivedAt)
	}
	if string(env.Record) != string(line) {
		t.Fatalf("Record not passed through verbatim: %s", env.Record)
	}

	// Registry dispatch must be equivalent to the direct adapter call.
	r := NewDefaultRegistry()
	env2, err := r.Parse(KindNumbat, line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("Registry.Parse: %v", err)
	}
	if env2.DedupeKey != env.DedupeKey {
		t.Fatalf("registry dedupe key %q != direct %q", env2.DedupeKey, env.DedupeKey)
	}

	// Malformed input must error, never panic.
	if _, err := (NumbatAdapter{}).ParseLine([]byte("not json"), "dev", testReceivedAt); err == nil {
		t.Fatal("malformed numbat line should error")
	}
}

func TestDefenseClawAllowToolCall(t *testing.T) {
	line := []byte(`{"timestamp":"2027-01-01T10:00:00Z","event_id":"dc-1","session_id":"sess-9","agent":"claude-code","event_type":"tool_call","decision":"allow","rule_id":"R-ALLOW-1","tool_name":"Bash","command":"ls -la","reason":"trusted tool","hostname":"macbook-pro","device_id":"device-7","user":"kim"}`)
	env, err := DefenseClawAdapter{}.ParseLine(line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.EnvelopeVersion != 1 {
		t.Fatalf("EnvelopeVersion = %d, want 1", env.EnvelopeVersion)
	}
	if env.Source != KindDefenseClaw {
		t.Fatalf("Source = %q, want %q", env.Source, KindDefenseClaw)
	}
	if env.SchemaVersion != "defenseclaw.v1" {
		t.Fatalf("SchemaVersion = %q", env.SchemaVersion)
	}
	if env.RecordType != "defenseclaw.tool_call" {
		t.Fatalf("RecordType = %q, want defenseclaw.tool_call", env.RecordType)
	}
	if env.DeviceID != "device-7" {
		t.Fatalf("DeviceID = %q, want device-7", env.DeviceID)
	}
	if env.UserRef != "kim" {
		t.Fatalf("UserRef = %q, want kim", env.UserRef)
	}
	if !env.ReceivedAt.Equal(testReceivedAt) {
		t.Fatalf("ReceivedAt = %v, want %v", env.ReceivedAt, testReceivedAt)
	}
	if len(env.DedupeKey) != 64 {
		t.Fatalf("DedupeKey %q is not a sha256 hex string", env.DedupeKey)
	}
	if !json.Valid(env.Record) {
		t.Fatalf("Record is not valid JSON: %s", env.Record)
	}
	// The canonical record must preserve the structured fields.
	var rec DefenseClawRecord
	if err := json.Unmarshal(env.Record, &rec); err != nil {
		t.Fatalf("record not unmarshalable into DefenseClawRecord: %v", err)
	}
	if rec.Agent != "claude-code" || rec.Decision != "allow" || rec.ToolName != "Bash" {
		t.Fatalf("canonical record lost fields: %+v", rec)
	}

	summary, err := ParseDefenseClawSummary(line)
	if err != nil {
		t.Fatalf("ParseDefenseClawSummary: %v", err)
	}
	if summary.EventID != "dc-1" || summary.SessionID != "sess-9" || summary.Agent != "claude-code" {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.EventType != "tool_call" || summary.Decision != "allow" {
		t.Fatalf("summary event/decision = %q/%q", summary.EventType, summary.Decision)
	}
	if summary.Command != "ls -la" || summary.RuleID != "R-ALLOW-1" {
		t.Fatalf("summary command/rule = %q/%q", summary.Command, summary.RuleID)
	}
	if summary.DeviceID != "device-7" || summary.Hostname != "macbook-pro" || summary.User != "kim" {
		t.Fatalf("summary device/host/user = %+v", summary)
	}
	wantTS := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	if !summary.Timestamp.Equal(wantTS) {
		t.Fatalf("summary timestamp = %v, want %v", summary.Timestamp, wantTS)
	}
}

func TestDefenseClawBlockWithFieldAliases(t *testing.T) {
	// ts (epoch seconds), id, type, action, rules, and target aliases.
	line := []byte(`{"ts":1735732800,"id":"dc-2","type":"decision","action":"block","agent":"cursor","rules":"R-BLOCK-9","target":"rm -rf /tmp/x","reason":"destructive command","hostname":"host-b","user":"sam"}`)
	env, err := DefenseClawAdapter{}.ParseLine(line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.RecordType != "defenseclaw.decision" {
		t.Fatalf("RecordType = %q, want defenseclaw.decision", env.RecordType)
	}
	// No device_id in the record: fall back to the caller-provided default.
	if env.DeviceID != "fallback-dev" {
		t.Fatalf("DeviceID = %q, want fallback-dev", env.DeviceID)
	}
	if env.UserRef != "sam" {
		t.Fatalf("UserRef = %q, want sam", env.UserRef)
	}
	summary, err := ParseDefenseClawSummary(line)
	if err != nil {
		t.Fatalf("ParseDefenseClawSummary: %v", err)
	}
	if summary.EventID != "dc-2" || summary.EventType != "decision" || summary.Decision != "block" {
		t.Fatalf("summary = %+v", summary)
	}
	if summary.RuleID != "R-BLOCK-9" || summary.Command != "rm -rf /tmp/x" {
		t.Fatalf("summary rule/command = %q/%q", summary.RuleID, summary.Command)
	}
	wantTS := time.Unix(1735732800, 0).UTC()
	if !summary.Timestamp.Equal(wantTS) {
		t.Fatalf("summary timestamp = %v, want %v", summary.Timestamp, wantTS)
	}
}

func TestDefenseClawMCPScan(t *testing.T) {
	line := []byte(`{"timestamp":"2027-01-01T11:30:00Z","event_id":"dc-3","agent":"codex","event_type":"mcp_scan","decision":"warn","reason":"unknown MCP server","user":"dev"}`)
	env, err := DefenseClawAdapter{}.ParseLine(line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.RecordType != "defenseclaw.mcp_scan" {
		t.Fatalf("RecordType = %q, want defenseclaw.mcp_scan", env.RecordType)
	}
	summary, err := ParseDefenseClawSummary(line)
	if err != nil {
		t.Fatalf("ParseDefenseClawSummary: %v", err)
	}
	if summary.Agent != "codex" || summary.EventType != "mcp_scan" || summary.Decision != "warn" {
		t.Fatalf("summary = %+v", summary)
	}
}

func TestDefenseClawMalformedAndEmpty(t *testing.T) {
	adapter := DefenseClawAdapter{}
	for _, line := range []string{
		"",
		"   ",
		"not json at all",
		`{"event_id": "dc-x",`,
		`[1, 2, 3]`,
		`"just a string"`,
		`null`,
	} {
		if _, err := adapter.ParseLine([]byte(line), "dev", testReceivedAt); err == nil {
			t.Fatalf("ParseLine(%q) should error", line)
		}
		if _, err := ParseDefenseClawSummary([]byte(line)); err == nil {
			t.Fatalf("ParseDefenseClawSummary(%q) should error", line)
		}
	}
	// Numeric event ids must be accepted.
	summary, err := ParseDefenseClawSummary([]byte(`{"event_id": 12345, "event_type":"prompt","decision":"allow"}`))
	if err != nil {
		t.Fatalf("numeric event_id: %v", err)
	}
	if summary.EventID != "12345" {
		t.Fatalf("EventID = %q, want 12345", summary.EventID)
	}
}

func TestDefenseClawDedupeDeterministic(t *testing.T) {
	adapter := DefenseClawAdapter{}
	lineA := []byte(`{"event_id":"dc-dup","event_type":"tool_call","decision":"block","device_id":"dev-1"}`)
	lineB := []byte(`{"event_id":"dc-dup","event_type":"tool_call","decision":"block","device_id":"dev-1"}`)
	lineC := []byte(`{"event_id":"dc-other","event_type":"tool_call","decision":"block","device_id":"dev-1"}`)

	envA, err := adapter.ParseLine(lineA, "dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine A: %v", err)
	}
	envA2, err := adapter.ParseLine(lineB, "dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine B: %v", err)
	}
	envC, err := adapter.ParseLine(lineC, "dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine C: %v", err)
	}
	if envA.DedupeKey != envA2.DedupeKey {
		t.Fatalf("identical records produced different dedupe keys: %q vs %q", envA.DedupeKey, envA2.DedupeKey)
	}
	if envA.DedupeKey == envC.DedupeKey {
		t.Fatal("different event ids produced the same dedupe key")
	}

	// Records without an event id must still dedupe deterministically on the
	// verbatim line.
	noID1 := []byte(`{"event_type":"prompt","decision":"allow","device_id":"dev-1"}`)
	noID2 := []byte(`{"event_type":"prompt","decision":"allow","device_id":"dev-1"}`)
	e1, err := adapter.ParseLine(noID1, "dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine noID1: %v", err)
	}
	e2, err := adapter.ParseLine(noID2, "dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine noID2: %v", err)
	}
	if e1.DedupeKey != e2.DedupeKey {
		t.Fatalf("event-id-less records produced different dedupe keys: %q vs %q", e1.DedupeKey, e2.DedupeKey)
	}
	if e1.DedupeKey == envA.DedupeKey {
		t.Fatal("event-id-less record collided with event-id record")
	}
}

const santaFAADenyLine = `{"timestamp":"2027-01-01T12:00:00Z","event_type":"FILE_ACCESS","decision":"DENY","rule_name":"block-sensitive-files","process_path":"/bin/cat","target_path":"/Users/kim/.ssh/id_ed25519","signing_id":"com.apple.cat","team_id":"TEAM1234","sha256":"abc123def","pid":4242,"ppid":101,"user":"kim","hostname":"macbook-pro.local","device_id":"dev-santa-1"}`

func TestSantaFAADenyEnvelopeAndTamper(t *testing.T) {
	env, err := SantaAdapter{}.ParseLine([]byte(santaFAADenyLine), "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.EnvelopeVersion != 1 {
		t.Fatalf("EnvelopeVersion = %d, want 1", env.EnvelopeVersion)
	}
	if env.Source != KindSanta {
		t.Fatalf("Source = %q, want %q", env.Source, KindSanta)
	}
	if env.SchemaVersion != "santa.v1" {
		t.Fatalf("SchemaVersion = %q", env.SchemaVersion)
	}
	if env.RecordType != "file_access" {
		t.Fatalf("RecordType = %q, want file_access", env.RecordType)
	}
	if env.DeviceID != "dev-santa-1" {
		t.Fatalf("DeviceID = %q, want dev-santa-1", env.DeviceID)
	}
	if env.UserRef != "kim" {
		t.Fatalf("UserRef = %q, want kim", env.UserRef)
	}
	if len(env.DedupeKey) != 64 {
		t.Fatalf("DedupeKey %q is not sha256 hex", env.DedupeKey)
	}
	if !json.Valid(env.Record) {
		t.Fatalf("Record is not valid JSON: %s", env.Record)
	}

	// Deterministic dedupe across reparses.
	env2, err := SantaAdapter{}.ParseLine([]byte(santaFAADenyLine), "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine again: %v", err)
	}
	if env.DedupeKey != env2.DedupeKey {
		t.Fatalf("dedupe keys differ: %q vs %q", env.DedupeKey, env2.DedupeKey)
	}

	ev, ok, err := ParseSantaTamperEvent([]byte(santaFAADenyLine), testReceivedAt)
	if err != nil {
		t.Fatalf("ParseSantaTamperEvent: %v", err)
	}
	if !ok {
		t.Fatal("FAA DENY should produce a tamper event")
	}
	if ev.Kind != SantaTamperFAADeny {
		t.Fatalf("Kind = %q, want %q", ev.Kind, SantaTamperFAADeny)
	}
	if ev.Target != "/Users/kim/.ssh/id_ed25519" {
		t.Fatalf("Target = %q", ev.Target)
	}
	if !strings.Contains(ev.Detail, "DENY") || !strings.Contains(ev.Detail, "block-sensitive-files") {
		t.Fatalf("Detail = %q", ev.Detail)
	}
	if !ev.CreatedAt.Equal(testReceivedAt) {
		t.Fatalf("CreatedAt = %v, want %v", ev.CreatedAt, testReceivedAt)
	}
}

func TestSantaFAAAuditOnlyAlias(t *testing.T) {
	// "FAA" event type alias and "AUDIT_ONLY" decision.
	line := []byte(`{"event_type":"FAA","decision":"AUDIT_ONLY","process_path":"/bin/zsh","target_path":"/etc/sudoers","pid":77,"user":"kim","device_id":"dev-santa-1"}`)
	ev, ok, err := ParseSantaTamperEvent(line, testReceivedAt)
	if err != nil {
		t.Fatalf("ParseSantaTamperEvent: %v", err)
	}
	if !ok {
		t.Fatal("FAA AUDIT_ONLY should produce a tamper event")
	}
	if ev.Kind != SantaTamperFAAAudit {
		t.Fatalf("Kind = %q, want %q", ev.Kind, SantaTamperFAAAudit)
	}
	if ev.Target != "/etc/sudoers" {
		t.Fatalf("Target = %q", ev.Target)
	}
	if !ev.CreatedAt.Equal(testReceivedAt) {
		t.Fatalf("CreatedAt = %v, want %v", ev.CreatedAt, testReceivedAt)
	}

	// The same line must also normalize through the envelope path.
	env, err := SantaAdapter{}.ParseLine(line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.RecordType != "file_access" {
		t.Fatalf("RecordType = %q, want file_access", env.RecordType)
	}
}

func TestSantaExecutionDeny(t *testing.T) {
	line := []byte(`{"timestamp":"2027-01-01T13:00:00Z","event_type":"EXECUTION","decision":"DENY","rule_name":"quarantine","process_path":"/tmp/malware","signing_id":"bad.signer","sha256":"feedface","pid":9,"ppid":1,"user":"sam","hostname":"host-c","device_id":"dev-santa-2"}`)
	env, err := SantaAdapter{}.ParseLine(line, "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.RecordType != "execution" {
		t.Fatalf("RecordType = %q, want execution", env.RecordType)
	}
	if env.DeviceID != "dev-santa-2" {
		t.Fatalf("DeviceID = %q", env.DeviceID)
	}

	ev, ok, err := ParseSantaTamperEvent(line, testReceivedAt)
	if err != nil {
		t.Fatalf("ParseSantaTamperEvent: %v", err)
	}
	if !ok {
		t.Fatal("EXECUTION DENY should produce a tamper event")
	}
	if ev.Kind != SantaTamperExecDeny {
		t.Fatalf("Kind = %q, want %q", ev.Kind, SantaTamperExecDeny)
	}
	// Execution denials target the denied binary itself.
	if ev.Target != "/tmp/malware" {
		t.Fatalf("Target = %q, want /tmp/malware", ev.Target)
	}
	if !strings.Contains(ev.Detail, "/tmp/malware") {
		t.Fatalf("Detail = %q", ev.Detail)
	}
}

func TestSantaAllowIsNotTamper(t *testing.T) {
	for _, line := range []string{
		`{"event_type":"FILE_ACCESS","decision":"ALLOW","process_path":"/bin/cat","target_path":"/Users/kim/notes.txt","pid":5,"user":"kim"}`,
		`{"event_type":"EXECUTION","decision":"ALLOW","process_path":"/bin/ls","pid":6,"user":"kim"}`,
	} {
		ev, ok, err := ParseSantaTamperEvent([]byte(line), testReceivedAt)
		if err != nil {
			t.Fatalf("ParseSantaTamperEvent(%s): %v", line, err)
		}
		if ok {
			t.Fatalf("ALLOW decision produced a tamper event: %+v", ev)
		}
		if ev != (store.TamperEvent{}) {
			t.Fatalf("ALLOW should return a zero TamperEvent, got %+v", ev)
		}
	}
	// ALLOW still parses into a normal envelope.
	env, err := SantaAdapter{}.ParseLine([]byte(`{"event_type":"EXECUTION","decision":"ALLOW","process_path":"/bin/ls","pid":6,"user":"kim"}`), "fallback-dev", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	if env.RecordType != "execution" {
		t.Fatalf("RecordType = %q, want execution", env.RecordType)
	}
}

func TestSantaMalformedAndEmpty(t *testing.T) {
	adapter := SantaAdapter{}
	for _, line := range []string{
		"",
		"  ",
		"{oops",
		`{"decision":`,
		`[1,2]`,
		`42`,
		`null`,
	} {
		if _, err := adapter.ParseLine([]byte(line), "dev", testReceivedAt); err == nil {
			t.Fatalf("ParseLine(%q) should error", line)
		}
		if _, _, err := ParseSantaTamperEvent([]byte(line), testReceivedAt); err == nil {
			t.Fatalf("ParseSantaTamperEvent(%q) should error", line)
		}
	}
}

func TestSantaDefaultsAndZeroReceivedAt(t *testing.T) {
	line := []byte(`{"event_type":"FILE_ACCESS","decision":"DENY","process_path":"/bin/cat","target_path":"/etc/hosts","user":"kim","hostname":"host-d"}`)
	env, err := SantaAdapter{}.ParseLine(line, "", time.Time{})
	if err != nil {
		t.Fatalf("ParseLine: %v", err)
	}
	// No device_id, no default: sanitized hostname becomes the device id.
	if env.DeviceID != "host-d" {
		t.Fatalf("DeviceID = %q, want host-d", env.DeviceID)
	}
	if env.ReceivedAt.IsZero() {
		t.Fatal("zero receivedAt should default to now")
	}
	// Surrounding whitespace is trimmed before parsing.
	env2, err := SantaAdapter{}.ParseLine([]byte("  "+string(line)+"  "), "", testReceivedAt)
	if err != nil {
		t.Fatalf("ParseLine padded: %v", err)
	}
	if env2.DeviceID != "host-d" {
		t.Fatalf("padded DeviceID = %q", env2.DeviceID)
	}
}

func TestHostProbeDetectSensors(t *testing.T) {
	onPath := map[string]string{
		"numbat":   "/opt/numbat/bin/numbat",
		"osqueryd": "/usr/bin/osqueryd",
		"pipelock": "/usr/local/bin/pipelock",
	}
	probe := HostProbe{
		LookPath: func(name string) (string, error) {
			if path, ok := onPath[name]; ok {
				return path, nil
			}
			return "", &os.PathError{Op: "lookpath", Path: name, Err: os.ErrNotExist}
		},
		Stat: func(path string) (os.FileInfo, error) {
			if path == "/Applications/Santa.app" {
				return fakeFileInfo{}, nil
			}
			return nil, &os.PathError{Op: "stat", Path: path, Err: os.ErrNotExist}
		},
	}
	statuses := probe.DetectSensors()
	if len(statuses) != 7 {
		t.Fatalf("DetectSensors returned %d statuses, want 7: %+v", len(statuses), statuses)
	}

	wantKinds := []string{KindDefenseClaw, KindMAKI, KindNumbat, KindOSQuery, KindPipelock, KindSanta, KindSRT}
	for i, s := range statuses {
		if s.Kind != wantKinds[i] {
			t.Fatalf("statuses[%d].Kind = %q, want %q (slice not sorted)", i, s.Kind, wantKinds[i])
		}
	}

	byKind := make(map[string]fleetSensor, len(statuses))
	for _, s := range statuses {
		byKind[s.Kind] = fleetSensor{s.Installed, s.Active, s.Detail}
	}

	for _, kind := range []string{KindNumbat, KindOSQuery, KindPipelock, KindSanta} {
		v, ok := byKind[kind]
		if !ok || !v.installed || v.active {
			t.Fatalf("%s should be installed=true, active=false (presence probe only), got %+v", kind, v)
		}
	}
	for _, kind := range []string{KindDefenseClaw, KindMAKI, KindSRT} {
		v := byKind[kind]
		if v.installed || v.active {
			t.Fatalf("%s should not be installed, got %+v", kind, v)
		}
	}
	// Santa must be detected via the /Applications/Santa.app stat probe.
	if !strings.Contains(byKind[KindSanta].detail, "/Applications/Santa.app") {
		t.Fatalf("santa detail = %q, want mention of /Applications/Santa.app", byKind[KindSanta].detail)
	}
	// osquery must be detected through the osqueryd alias.
	if !strings.Contains(byKind[KindOSQuery].detail, "osqueryd") {
		t.Fatalf("osquery detail = %q, want mention of osqueryd", byKind[KindOSQuery].detail)
	}
	// numbat must point at its resolved path.
	if !strings.Contains(byKind[KindNumbat].detail, "/opt/numbat/bin/numbat") {
		t.Fatalf("numbat detail = %q", byKind[KindNumbat].detail)
	}
}

func TestHostProbeDefaultsWithoutInjection(t *testing.T) {
	// A zero-valued HostProbe falls back to the real exec.LookPath/os.Stat
	// and still returns a full, deterministically sorted 7-entry report
	// without executing any discovered binary.
	statuses := HostProbe{}.DetectSensors()
	if len(statuses) != 7 {
		t.Fatalf("default HostProbe returned %d statuses, want 7", len(statuses))
	}
	for i := 1; i < len(statuses); i++ {
		if statuses[i-1].Kind >= statuses[i].Kind {
			t.Fatalf("statuses not sorted by kind: %+v", statuses)
		}
	}
}

func TestFractionalUnixTimestampsPreserved(t *testing.T) {
	// G3: Both DefenseClaw and Santa fractional Unix timestamps must preserve sub-second precision.
	dcRaw := []byte(`{"timestamp":1767225600.5,"decision":"deny","action":"exec","tool_name":"bash"}`)
	dcEnv, err := DefenseClawAdapter{}.ParseLine(dcRaw, "dev-1", testReceivedAt)
	if err != nil {
		t.Fatalf("DefenseClaw ParseLine fractional ts: %v", err)
	}
	var dcRec map[string]any
	if err := json.Unmarshal(dcEnv.Record, &dcRec); err != nil {
		t.Fatalf("unmarshal DefenseClaw record: %v", err)
	}
	if ts, _ := dcRec["timestamp"].(string); !strings.Contains(ts, ".5") {
		t.Fatalf("DefenseClaw fractional timestamp lost precision: got %q", ts)
	}

	saRaw := []byte(`{"timestamp":1767225600.25,"event_type":"file_access","decision":"DENY","path":"/etc/nightjar/policy.json"}`)
	saEnv, err := SantaAdapter{}.ParseLine(saRaw, "dev-1", testReceivedAt)
	if err != nil {
		t.Fatalf("Santa ParseLine fractional ts: %v", err)
	}
	var saRec map[string]any
	if err := json.Unmarshal(saEnv.Record, &saRec); err != nil {
		t.Fatalf("unmarshal Santa record: %v", err)
	}
	if ts, _ := saRec["timestamp"].(string); !strings.Contains(ts, ".25") {
		t.Fatalf("Santa fractional timestamp lost precision: got %q", ts)
	}
}

type fleetSensor struct {
	installed bool
	active    bool
	detail    string
}

type fakeFileInfo struct{}

func (fakeFileInfo) Name() string       { return "Santa.app" }
func (fakeFileInfo) Size() int64        { return 0 }
func (fakeFileInfo) Mode() os.FileMode  { return 0o755 }
func (fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fakeFileInfo) IsDir() bool        { return true }
func (fakeFileInfo) Sys() interface{}   { return nil }
