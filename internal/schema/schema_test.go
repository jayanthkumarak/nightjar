package schema

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func endpointJSON() string {
	return `"endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"}`
}

func fixtureFor(version, recordType string) string {
	ep := endpointJSON()
	base := `"schema_version":"` + version + `","record_type":"` + recordType + `","run_id":"run1",` + ep
	switch recordType {
	case "event":
		return `{` + base + `,"event_id":"evt_01","source_agent":"claude-code","source_type":"hook","event_type":"command.exec","confidence":"high","evidence":{"artifact_type":"a"}}`
	case "finding":
		return `{` + base + `,"finding_id":"fnd_01","detected_at":"2026-12-17T18:04:11.231Z","rule_id":"r1","rule_version":"1","severity":"high","source_agent":"claude-code","source_type":"hook","title":"t","evidence_refs":[{"artifact_type":"a"}],"cited_event_ids":["evt_01"],"redacted":false,"confidence":"high"}`
	case "enforcement":
		return `{` + base + `,"decision_id":"enf-0123456789abcdef01234567","timestamp":"2026-12-17T18:04:11.231Z","decision":"deny","mode":"enforce","reason":"enforce_rule_match","source_agent":"claude-code","source_type":"hook","action_event_ids":["evt_01"],"rule_ids":["r1"],"deny_rule_id":"r1","deny_rule_version":"1"}`
	case "indicator":
		return `{` + base + `,"type":"domain","value":"example.com","count":2}`
	case "diagnostic":
		return `{` + base + `,"timestamp":"2026-12-17T18:04:11.231Z","level":"info","message":"ok"}`
	case "scan_summary":
		return `{` + base + `,"status":"complete","artifacts_scanned":1,"events_emitted":2,"findings_emitted":0,"indicators_emitted":0,"diagnostics":0}`
	default:
		return ""
	}
}

func TestValidateLineValidAllTypesBothVersions(t *testing.T) {
	for _, version := range SupportedVersions {
		for _, rt := range SupportedRecordTypes {
			line := fixtureFor(version, rt)
			if line == "" {
				t.Fatalf("no fixture for %s", rt)
			}
			got := ValidateLine([]byte(line))
			if got.Outcome != OutcomeValid {
				t.Fatalf("version=%s type=%s outcome=%s reason=%s", version, rt, got.Outcome, got.Reason)
			}
			if got.SchemaVersion != version || got.RecordType != rt {
				t.Fatalf("version=%s type=%s got %+v", version, rt, got)
			}
			if got.DedupeKey == "" {
				t.Fatalf("version=%s type=%s empty dedupe key", version, rt)
			}
			if got.Reason != "" {
				t.Fatalf("valid result must have empty reason, got %q", got.Reason)
			}
		}
	}
}

func TestValidateLineMalformed(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{"empty", ``},
		{"whitespace", "   \n"},
		{"invalid json", `{not-json`},
		{"array", `[]`},
		{"number", `42`},
		{"string", `"hello"`},
		{"missing version", `{"record_type":"event"}`},
		{"missing type", `{"schema_version":"0.5.0"}`},
		{"nonstring version", `{"schema_version":5,"record_type":"event"}`},
		{"nonstring type", `{"schema_version":"0.5.0","record_type":5}`},
		{"empty version", `{"schema_version":"","record_type":"event"}`},
	}
	for _, tc := range cases {
		got := ValidateLine([]byte(tc.line))
		if got.Outcome != OutcomeMalformed {
			t.Fatalf("%s: outcome=%s want malformed", tc.name, got.Outcome)
		}
		if got.Reason == "" {
			t.Fatalf("%s: empty reason", tc.name)
		}
	}
}

func TestValidateLineUnknownVersion(t *testing.T) {
	line := `{"schema_version":"0.3.0","record_type":"event","run_id":"r","endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"},"event_id":"e"}`
	got := ValidateLine([]byte(line))
	if got.Outcome != OutcomeUnknownVersion {
		t.Fatalf("outcome=%s want unknown_version", got.Outcome)
	}
	if got.SchemaVersion != "0.3.0" || got.RecordType != "event" {
		t.Fatalf("got %+v", got)
	}
}

func TestValidateLineSchemaInvalid(t *testing.T) {
	// Missing required event_id.
	line := `{"schema_version":"0.5.0","record_type":"event","run_id":"r","endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"},"source_agent":"claude-code","source_type":"hook","event_type":"command.exec","confidence":"high","evidence":{"artifact_type":"a"}}`
	got := ValidateLine([]byte(line))
	if got.Outcome != OutcomeSchemaInvalid {
		t.Fatalf("outcome=%s want schema_invalid", got.Outcome)
	}
	// Unknown record_type with a known version.
	other := `{"schema_version":"0.5.0","record_type":"nope","run_id":"r"}`
	got2 := ValidateLine([]byte(other))
	if got2.Outcome != OutcomeSchemaInvalid {
		t.Fatalf("unknown type outcome=%s want schema_invalid", got2.Outcome)
	}
	// Wrong const: 0.4.0 line validated against nothing else; use 0.5.0
	// record_type value mismatch via tampered const.
	tampered := strings.Replace(fixtureFor("0.5.0", "event"), `"event_id":"evt_01"`, `"event_id":""`, 1)
	got3 := ValidateLine([]byte(tampered))
	if got3.Outcome != OutcomeSchemaInvalid {
		t.Fatalf("tampered outcome=%s want schema_invalid", got3.Outcome)
	}
}

func TestReasonNeverContainsContent(t *testing.T) {
	secret := "SECRET-" + strings.Repeat("x", 64)
	lines := []string{
		``,
		`{bad`,
		`[]`,
		`{"record_type":"event"}`,
		`{"schema_version":"9.9.9","record_type":"event","event_id":"` + secret + `"}`,
		`{"schema_version":"0.5.0","record_type":"event","secret":"` + secret + `"}`,
	}
	for i, line := range lines {
		got := ValidateLine([]byte(line))
		if strings.Contains(got.Reason, secret) || strings.Contains(got.Reason, "x") && strings.Contains(line, secret) && strings.Contains(got.Reason, line) {
			t.Fatalf("case %d reason leaks content: %q", i, got.Reason)
		}
		if strings.Contains(got.Reason, line) && line != "" && len(line) < 200 {
			// Reasons must be static; they must never echo the line.
			t.Fatalf("case %d reason echoes line: %q", i, got.Reason)
		}
	}
}

func TestDeriveDedupeKeyAllTypes(t *testing.T) {
	mustObj := func(s string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	line := fixtureFor("0.5.0", "event")
	key, err := DeriveDedupeKey("d_1", "event", mustObj(line), []byte(line))
	if err != nil || key != "d_1:event:evt_01" {
		t.Fatalf("event key=%q err=%v", key, err)
	}
	line = fixtureFor("0.5.0", "finding")
	key, err = DeriveDedupeKey("d_1", "finding", mustObj(line), []byte(line))
	if err != nil || key != "d_1:finding:fnd_01" {
		t.Fatalf("finding key=%q err=%v", key, err)
	}
	line = fixtureFor("0.5.0", "enforcement")
	key, err = DeriveDedupeKey("d_1", "enforcement", mustObj(line), []byte(line))
	if err != nil || key != "d_1:enforcement:enf-0123456789abcdef01234567" {
		t.Fatalf("enforcement key=%q err=%v", key, err)
	}
	line = fixtureFor("0.5.0", "indicator")
	key, err = DeriveDedupeKey("d_1", "indicator", mustObj(line), []byte(line))
	if err != nil || key != "d_1:indicator:run1:domain:example.com" {
		t.Fatalf("indicator key=%q err=%v", key, err)
	}
	for _, rt := range []string{"diagnostic", "scan_summary"} {
		line := fixtureFor("0.5.0", rt)
		key, err := DeriveDedupeKey("d_9", rt, mustObj(line), []byte(line))
		sum := sha256.Sum256([]byte(line))
		want := "d_9:" + rt + ":sha256:" + hex.EncodeToString(sum[:])
		if err != nil || key != want {
			t.Fatalf("%s key=%q want=%q err=%v", rt, key, want, err)
		}
	}
}

func TestDeriveDedupeKeyErrors(t *testing.T) {
	if _, err := DeriveDedupeKey("d", "event", map[string]any{}, []byte(`{}`)); err == nil {
		t.Fatal("want error for missing event_id")
	}
	if _, err := DeriveDedupeKey("d", "finding", map[string]any{"finding_id": 42}, []byte(`{}`)); err == nil {
		t.Fatal("want error for non-string finding_id")
	}
	if _, err := DeriveDedupeKey("d", "enforcement", map[string]any{}, []byte(`{}`)); err == nil {
		t.Fatal("want error for missing decision_id")
	}
	if _, err := DeriveDedupeKey("d", "indicator", map[string]any{"run_id": "r"}, []byte(`{}`)); err == nil {
		t.Fatal("want error for missing type/value")
	}
	if _, err := DeriveDedupeKey("d", "bogus", map[string]any{}, []byte(`{}`)); err == nil {
		t.Fatal("want error for unknown record type")
	}
}
