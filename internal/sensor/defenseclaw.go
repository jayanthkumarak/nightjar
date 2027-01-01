package sensor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// DefenseClawAdapter parses Cisco DefenseClaw JSONL audit/decision records
// into canonical envelopes.
type DefenseClawAdapter struct{}

// Kind implements Adapter.
func (DefenseClawAdapter) Kind() string { return KindDefenseClaw }

// ParseLine implements Adapter. It rejects empty or malformed lines with a
// descriptive error and never panics.
func (DefenseClawAdapter) ParseLine(line []byte, defaultDeviceID string, receivedAt time.Time) (normalize.Envelope, error) {
	rec, err := ParseDefenseClawSummary(line)
	if err != nil {
		return normalize.Envelope{}, err
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	record, err := rec.canonicalJSON()
	if err != nil {
		return normalize.Envelope{}, fmt.Errorf("defenseclaw: canonicalize record: %w", err)
	}
	env := normalize.Envelope{
		EnvelopeVersion: 1,
		DeviceID:        sanitizeDeviceID(firstNonEmpty(rec.DeviceID, defaultDeviceID, rec.Hostname, "local")),
		UserRef:         rec.User,
		ReceivedAt:      receivedAt.UTC(),
		Source:          KindDefenseClaw,
		SchemaVersion:   "defenseclaw.v1",
		RecordType:      "defenseclaw." + firstNonEmpty(rec.EventType, "event"),
		DedupeKey:       rec.dedupeKey(line),
		Record:          record,
	}
	return env, nil
}

// DefenseClawRecord is the structured, field-extracted view of one Cisco
// DefenseClaw JSONL audit/decision record. Callers use ParseDefenseClawSummary
// to inspect decision/block fields without building a full envelope.
type DefenseClawRecord struct {
	Timestamp time.Time `json:"timestamp"`
	EventID   string    `json:"event_id,omitempty"`
	SessionID string    `json:"session_id,omitempty"`
	Agent     string    `json:"agent,omitempty"`      // claude-code | cursor | codex | copilot-cli | opencode
	EventType string    `json:"event_type,omitempty"` // tool_call | prompt | skill_scan | mcp_scan | decision
	Decision  string    `json:"decision,omitempty"`   // allow | block | warn
	RuleID    string    `json:"rule_id,omitempty"`
	ToolName  string    `json:"tool_name,omitempty"`
	Command   string    `json:"command,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	DeviceID  string    `json:"device_id,omitempty"`
	User      string    `json:"user,omitempty"`
}

// ParseDefenseClawSummary decodes one DefenseClaw JSONL line into its
// structured fields, accepting the common field aliases (timestamp/ts,
// event_id/id, event_type/type, decision/action, rule_id/rules,
// command/target). It returns a descriptive error for empty, non-object, or
// malformed JSON input; it never panics.
func ParseDefenseClawSummary(line []byte) (DefenseClawRecord, error) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return DefenseClawRecord{}, fmt.Errorf("defenseclaw: empty line")
	}
	if trimmed[0] != '{' {
		return DefenseClawRecord{}, fmt.Errorf("defenseclaw: line is not a JSON object: %.32q", trimmed)
	}
	var raw struct {
		Timestamp json.RawMessage `json:"timestamp"`
		TS        json.RawMessage `json:"ts"`
		EventID   json.RawMessage `json:"event_id"`
		ID        json.RawMessage `json:"id"`
		SessionID string          `json:"session_id"`
		Agent     string          `json:"agent"`
		EventType string          `json:"event_type"`
		Type      string          `json:"type"`
		Decision  string          `json:"decision"`
		Action    string          `json:"action"`
		RuleID    string          `json:"rule_id"`
		Rules     string          `json:"rules"`
		ToolName  string          `json:"tool_name"`
		Command   string          `json:"command"`
		Target    string          `json:"target"`
		Reason    string          `json:"reason"`
		Hostname  string          `json:"hostname"`
		DeviceID  string          `json:"device_id"`
		User      string          `json:"user"`
	}
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return DefenseClawRecord{}, fmt.Errorf("defenseclaw: parse JSON line: %w", err)
	}
	rec := DefenseClawRecord{
		EventID:   flexString(firstRaw(raw.EventID, raw.ID)),
		SessionID: strings.TrimSpace(raw.SessionID),
		Agent:     strings.TrimSpace(raw.Agent),
		EventType: strings.ToLower(strings.TrimSpace(firstNonEmpty(raw.EventType, raw.Type))),
		Decision:  strings.ToLower(strings.TrimSpace(firstNonEmpty(raw.Decision, raw.Action))),
		RuleID:    strings.TrimSpace(firstNonEmpty(raw.RuleID, raw.Rules)),
		ToolName:  strings.TrimSpace(raw.ToolName),
		Command:   strings.TrimSpace(firstNonEmpty(raw.Command, raw.Target)),
		Reason:    strings.TrimSpace(raw.Reason),
		Hostname:  strings.TrimSpace(raw.Hostname),
		DeviceID:  strings.TrimSpace(raw.DeviceID),
		User:      strings.TrimSpace(raw.User),
	}
	if ts, ok := parseFlexTime(firstRaw(raw.Timestamp, raw.TS)); ok {
		rec.Timestamp = ts
	}
	return rec, nil
}

// canonicalJSON renders the record as deterministic normalized JSON.
func (r DefenseClawRecord) canonicalJSON() (json.RawMessage, error) {
	aux := struct {
		Timestamp string `json:"timestamp,omitempty"`
		EventID   string `json:"event_id,omitempty"`
		SessionID string `json:"session_id,omitempty"`
		Agent     string `json:"agent,omitempty"`
		EventType string `json:"event_type,omitempty"`
		Decision  string `json:"decision,omitempty"`
		RuleID    string `json:"rule_id,omitempty"`
		ToolName  string `json:"tool_name,omitempty"`
		Command   string `json:"command,omitempty"`
		Reason    string `json:"reason,omitempty"`
		Hostname  string `json:"hostname,omitempty"`
		DeviceID  string `json:"device_id,omitempty"`
		User      string `json:"user,omitempty"`
	}{
		EventID:   r.EventID,
		SessionID: r.SessionID,
		Agent:     r.Agent,
		EventType: r.EventType,
		Decision:  r.Decision,
		RuleID:    r.RuleID,
		ToolName:  r.ToolName,
		Command:   r.Command,
		Reason:    r.Reason,
		Hostname:  r.Hostname,
		DeviceID:  r.DeviceID,
		User:      r.User,
	}
	if !r.Timestamp.IsZero() {
		aux.Timestamp = r.Timestamp.UTC().Format(time.RFC3339Nano)
	}
	data, err := json.Marshal(aux)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// dedupeKey derives the deterministic sha256 hex key of source plus the
// record's event_id (or the verbatim line when no event id exists).
func (r DefenseClawRecord) dedupeKey(line []byte) string {
	basis := r.EventID
	if basis == "" {
		basis = string(line)
	}
	sum := sha256.Sum256([]byte(KindDefenseClaw + "\x00" + basis))
	return hex.EncodeToString(sum[:])
}

// firstRaw returns the first non-empty raw JSON value.
func firstRaw(vals ...json.RawMessage) json.RawMessage {
	for _, v := range vals {
		if len(v) > 0 && string(v) != "null" {
			return v
		}
	}
	return nil
}

// flexString decodes a raw JSON value that may be a string or a number into
// its string form.
func flexString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err == nil {
		return n.String()
	}
	return ""
}

// parseFlexTime decodes a raw JSON value that may be an RFC3339 string, a
// unix timestamp in seconds, or a unix timestamp in milliseconds.
func parseFlexTime(raw json.RawMessage) (time.Time, bool) {
	if len(raw) == 0 {
		return time.Time{}, false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		s = strings.TrimSpace(s)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), true
			}
		}
		return time.Time{}, false
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
		var t time.Time
		if n >= 1e12 {
			msWhole, msFrac := math.Modf(n)
			t = time.UnixMilli(int64(msWhole)).Add(time.Duration(math.Round(msFrac * 1e6)))
		} else {
			secWhole, secFrac := math.Modf(n)
			t = time.Unix(int64(secWhole), int64(math.Round(secFrac*1e9)))
		}
		return t.UTC(), true
	}
	return time.Time{}, false
}
