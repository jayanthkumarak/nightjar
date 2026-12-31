package gleaner

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/redact"
)

const sanitizeTestSecret = "supersecret123"

func decodeSanitizedObject(t *testing.T, out []byte) map[string]any {
	t.Helper()
	if !json.Valid(out) {
		t.Fatalf("sanitized output is not valid JSON: %s", out)
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		t.Fatalf("decode sanitized output: %v", err)
	}
	return obj
}

func TestSanitizeRecordJSONRedactsSecretsPreservesEscapesAndNumbers(t *testing.T) {
	scrubber := redact.NewScrubber(nil)
	raw := []byte(`{"record_type":"event","event_id":"ev-1","text":"password=supersecret123\" line one\nline \"two\" \\ slash \/ \u0041","big":9007199254740993,"exp":1.2300e10}`)

	out, disp, err := sanitizeRecordJSON(raw, scrubber, true)
	if err != nil {
		t.Fatalf("sanitizeRecordJSON: %v", err)
	}
	if disp != recordKeep {
		t.Fatalf("disposition = %v, want recordKeep", disp)
	}
	if strings.Contains(string(out), sanitizeTestSecret) {
		t.Fatalf("secret leaked into sanitized output: %s", out)
	}
	if !strings.Contains(string(out), "[REDACTED:") {
		t.Fatalf("expected redaction alias in output: %s", out)
	}

	obj := decodeSanitizedObject(t, out)

	// Escaped quotes, backslashes, \/ and \u0041 must survive the
	// decode -> scrub -> marshal round trip as the same characters.
	text, ok := obj["text"].(string)
	if !ok {
		t.Fatalf("text field is %T, want string", obj["text"])
	}
	for _, want := range []string{"\n", `"two"`, `\`, "/ A", "line one"} {
		if !strings.Contains(text, want) {
			t.Fatalf("sanitized text %q missing %q", text, want)
		}
	}
	if strings.Contains(text, sanitizeTestSecret) {
		t.Fatalf("secret leaked into sanitized text: %q", text)
	}

	// Numbers keep their literal precision (no float64 rounding).
	big, ok := obj["big"].(json.Number)
	if !ok {
		t.Fatalf("big field is %T, want json.Number", obj["big"])
	}
	if big.String() != "9007199254740993" {
		t.Fatalf("big = %s, want 9007199254740993", big.String())
	}
	if !strings.Contains(string(out), "9007199254740993") {
		t.Fatalf("big literal not preserved in output: %s", out)
	}
	exp, ok := obj["exp"].(json.Number)
	if !ok {
		t.Fatalf("exp field is %T, want json.Number", obj["exp"])
	}
	if exp.String() != "1.2300e10" {
		t.Fatalf("exp = %s, want 1.2300e10", exp.String())
	}
}

func TestSanitizeRecordJSONAuditAcceptsAnyJSONType(t *testing.T) {
	scrubber := redact.NewScrubber(nil)
	for _, raw := range []string{
		`9007199254740993`,
		`"hello"`,
		`true`,
		`null`,
		`[1,"x",false]`,
		`{"no_event_id":true}`,
	} {
		out, disp, err := sanitizeRecordJSON([]byte(raw), scrubber, false)
		if err != nil {
			t.Fatalf("audit sanitize %s: %v", raw, err)
		}
		if disp != recordKeep {
			t.Fatalf("audit sanitize %s: disposition = %v, want recordKeep", raw, disp)
		}
		if !json.Valid(out) {
			t.Fatalf("audit sanitize %s: invalid JSON output %s", raw, out)
		}
	}

	out, _, err := sanitizeRecordJSON([]byte(`9007199254740993`), scrubber, false)
	if err != nil {
		t.Fatalf("audit sanitize big number: %v", err)
	}
	if string(out) != "9007199254740993" {
		t.Fatalf("big number output = %s, want literal preserved", out)
	}
}

func TestSanitizeRecordJSONDropsIgnoredPathStringsAndKeys(t *testing.T) {
	ignore := []string{"/Users/alice/private-vault"}
	cases := map[string]string{
		// \/ escapes decode to a plain path that must still be caught.
		"escaped slash value":   `{"path":"\/Users\/alice\/private-vault\/secrets.env"}`,
		"unicode escaped value": `{"path":"/Users/alice/private-\u0076ault/secrets.env"}`,
		"nested in array":       `{"paths":["/Users/alice/work/ok","/Users/alice/private-vault/x"]}`,
		"ignored key":           `{"/Users/alice/private-vault/secrets.env":1}`,
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			scrubber := redact.NewScrubber(ignore)
			out, disp, err := sanitizeRecordJSON([]byte(raw), scrubber, false)
			if err != nil {
				t.Fatalf("sanitizeRecordJSON: %v", err)
			}
			if disp != recordSkipIgnored {
				t.Fatalf("disposition = %v, want recordSkipIgnored", disp)
			}
			if len(out) != 0 {
				t.Fatalf("ignored record emitted bytes: %s", out)
			}
		})
	}
}

func TestSanitizeRecordJSONDropsNestedEmbeddedJSONIgnoredPath(t *testing.T) {
	scrubber := redact.NewScrubber([]string{"/Users/alice/private-vault"})
	// The inner path is \/ escaped at the embedded level, so only a
	// recursive decode of the embedded JSON string can expose it.
	raw := []byte(`{"tool_input":"{\"file_path\":\"\\/Users\\/alice\\/private-vault\\/secrets.env\"}"}`)

	out, disp, err := sanitizeRecordJSON(raw, scrubber, false)
	if err != nil {
		t.Fatalf("sanitizeRecordJSON: %v", err)
	}
	if disp != recordSkipIgnored {
		t.Fatalf("disposition = %v, want recordSkipIgnored", disp)
	}
	if len(out) != 0 {
		t.Fatalf("ignored record emitted bytes: %s", out)
	}
}

func TestSanitizeRecordJSONScrubsEmbeddedJSONSecrets(t *testing.T) {
	scrubber := redact.NewScrubber(nil)
	raw := []byte(`{"tool_input":"{\"cmd\":\"password=supersecret123\"}"}`)

	out, disp, err := sanitizeRecordJSON(raw, scrubber, false)
	if err != nil {
		t.Fatalf("sanitizeRecordJSON: %v", err)
	}
	if disp != recordKeep {
		t.Fatalf("disposition = %v, want recordKeep", disp)
	}
	if strings.Contains(string(out), sanitizeTestSecret) {
		t.Fatalf("secret leaked into sanitized output: %s", out)
	}

	obj := decodeSanitizedObject(t, out)
	toolInput, ok := obj["tool_input"].(string)
	if !ok {
		t.Fatalf("tool_input is %T, want string", obj["tool_input"])
	}
	var inner map[string]any
	if err := json.Unmarshal([]byte(toolInput), &inner); err != nil {
		t.Fatalf("embedded tool_input is not valid JSON after sanitize: %v (%q)", err, toolInput)
	}
	cmd, _ := inner["cmd"].(string)
	if !strings.Contains(cmd, "[REDACTED:") || strings.Contains(cmd, sanitizeTestSecret) {
		t.Fatalf("embedded cmd not scrubbed: %q", cmd)
	}
}

func TestSanitizeRecordJSONEventOnlyValidation(t *testing.T) {
	t.Run("event missing event_id errors", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		out, _, err := sanitizeRecordJSON([]byte(`{"record_type":"event","text":"hi"}`), scrubber, true)
		if err == nil {
			t.Fatalf("expected error for event without event_id, got output %s", out)
		}
		if len(out) != 0 {
			t.Fatalf("error case emitted bytes: %s", out)
		}
	})

	t.Run("event empty event_id errors", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		if _, _, err := sanitizeRecordJSON([]byte(`{"record_type":"event","event_id":""}`), scrubber, true); err == nil {
			t.Fatal("expected error for event with empty event_id")
		}
	})

	t.Run("event non-string event_id errors", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		if _, _, err := sanitizeRecordJSON([]byte(`{"record_type":"event","event_id":7}`), scrubber, true); err == nil {
			t.Fatal("expected error for event with non-string event_id")
		}
	})

	t.Run("non-event record is skipped", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		out, disp, err := sanitizeRecordJSON([]byte(`{"record_type":"session","event_id":"ev-1"}`), scrubber, true)
		if err != nil {
			t.Fatalf("sanitizeRecordJSON: %v", err)
		}
		if disp != recordSkipNonEvent {
			t.Fatalf("disposition = %v, want recordSkipNonEvent", disp)
		}
		if len(out) != 0 {
			t.Fatalf("non-event record emitted bytes: %s", out)
		}
	})

	t.Run("missing record_type errors", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		if _, _, err := sanitizeRecordJSON([]byte(`{"event_id":"ev-1"}`), scrubber, true); err == nil {
			t.Fatal("expected error for missing record_type in tune mode")
		}
	})

	t.Run("non-object tune record errors", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		if _, _, err := sanitizeRecordJSON([]byte(`["event"]`), scrubber, true); err == nil {
			t.Fatal("expected error for non-object record in tune mode")
		}
	})

	t.Run("audit does not require event_id", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		out, disp, err := sanitizeRecordJSON([]byte(`{"record_type":"event","text":"hi"}`), scrubber, false)
		if err != nil {
			t.Fatalf("sanitizeRecordJSON: %v", err)
		}
		if disp != recordKeep || !json.Valid(out) {
			t.Fatalf("disposition = %v, out = %s, want keep with valid JSON", disp, out)
		}
	})
}

func TestSanitizeRecordJSONRejectsMalformedAndTrailing(t *testing.T) {
	cases := map[string]string{
		"malformed":        `{"text":"supersecret123"`,
		"trailing value":   `{"text":"ok"} {"text":"supersecret123"}`,
		"trailing garbage": `{"text":"ok"} supersecret123`,
		"empty":            ``,
		"whitespace only":  "  \n ",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			scrubber := redact.NewScrubber(nil)
			out, _, err := sanitizeRecordJSON([]byte(raw), scrubber, false)
			if err == nil {
				t.Fatalf("expected error, got output %s", out)
			}
			if len(out) != 0 {
				t.Fatalf("error case emitted bytes: %s", out)
			}
			if strings.Contains(err.Error(), sanitizeTestSecret) {
				t.Fatalf("error echoes raw record content: %v", err)
			}
		})
	}
}

func TestSanitizeRecordJSONDuplicateAndCollidingKeysFailClosed(t *testing.T) {
	t.Run("duplicate keys", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		out, _, err := sanitizeRecordJSON([]byte(`{"a":1,"a":2}`), scrubber, false)
		if err == nil {
			t.Fatalf("expected error for duplicate keys, got output %s", out)
		}
		if len(out) != 0 {
			t.Fatalf("error case emitted bytes: %s", out)
		}
	})

	t.Run("keys colliding after redaction", func(t *testing.T) {
		// The first key scrubs to password=[REDACTED:GENERIC_SECRET_1],
		// which is exactly the second key; one must not silently
		// overwrite the other.
		scrubber := redact.NewScrubber(nil)
		raw := []byte(`{"password=supersecret123":1,"password=[REDACTED:GENERIC_SECRET_1]":2}`)
		out, _, err := sanitizeRecordJSON(raw, scrubber, false)
		if err == nil {
			t.Fatalf("expected error for redacted key collision, got output %s", out)
		}
		if len(out) != 0 {
			t.Fatalf("error case emitted bytes: %s", out)
		}
		if strings.Contains(err.Error(), sanitizeTestSecret) {
			t.Fatalf("error echoes raw record content: %v", err)
		}
	})

	t.Run("duplicate keys inside embedded JSON", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		raw := []byte(`{"tool_input":"{\"a\":1,\"a\":2}"}`)
		out, _, err := sanitizeRecordJSON(raw, scrubber, false)
		if err == nil {
			t.Fatalf("expected error for duplicate embedded keys, got output %s", out)
		}
		if len(out) != 0 {
			t.Fatalf("error case emitted bytes: %s", out)
		}
	})
}

func TestSanitizeRecordJSONExcessiveDepthFailsClosed(t *testing.T) {
	t.Run("deep structural nesting", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		raw := strings.Repeat("[", 150) + strings.Repeat("]", 150)
		out, _, err := sanitizeRecordJSON([]byte(raw), scrubber, false)
		if err == nil {
			t.Fatalf("expected error for excessive depth, got output %s", out)
		}
		if len(out) != 0 {
			t.Fatalf("error case emitted bytes: %s", out)
		}
	})

	t.Run("deep embedded JSON nesting", func(t *testing.T) {
		scrubber := redact.NewScrubber(nil)
		// Each wrap adds one embedded JSON level; 12 levels exceed the
		// embedded-depth bound of 10. Keep the count small: escape
		// doubling makes the encoded size grow exponentially per level.
		inner := `{"a":1}`
		for i := range 12 {
			encoded, err := json.Marshal(inner)
			if err != nil {
				t.Fatalf("marshal level %d: %v", i, err)
			}
			inner = `{"x":` + string(encoded) + `}`
		}
		out, _, err := sanitizeRecordJSON([]byte(inner), scrubber, false)
		if err == nil {
			t.Fatalf("expected error for excessive embedded depth, got output %s", out)
		}
		if len(out) != 0 {
			t.Fatalf("error case emitted bytes: %s", out)
		}
	})
}
