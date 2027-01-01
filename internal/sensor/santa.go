package sensor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

// Tamper event kinds emitted for Santa denials.
const (
	SantaTamperFAADeny   = "santa_faa_deny"
	SantaTamperFAAAudit  = "santa_faa_audit"
	SantaTamperExecDeny  = "santa_exec_deny"
	santaEventExecution  = "execution"
	santaEventFileAccess = "file_access"
)

// SantaAdapter parses North Pole Security Santa JSON events (Binary
// Execution and File-Access Authorization) into canonical envelopes.
type SantaAdapter struct{}

// Kind implements Adapter.
func (SantaAdapter) Kind() string { return KindSanta }

// ParseLine implements Adapter. It rejects empty or malformed lines with a
// descriptive error and never panics.
func (SantaAdapter) ParseLine(line []byte, defaultDeviceID string, receivedAt time.Time) (normalize.Envelope, error) {
	rec, err := parseSantaRecord(line)
	if err != nil {
		return normalize.Envelope{}, err
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	record, err := rec.canonicalJSON()
	if err != nil {
		return normalize.Envelope{}, fmt.Errorf("santa: canonicalize record: %w", err)
	}
	sum := sha256.Sum256(append([]byte(KindSanta+"\x00"), record...))
	env := normalize.Envelope{
		EnvelopeVersion: 1,
		DeviceID:        sanitizeDeviceID(firstNonEmpty(rec.DeviceID, defaultDeviceID, rec.Hostname, "local")),
		UserRef:         rec.User,
		ReceivedAt:      receivedAt.UTC(),
		Source:          KindSanta,
		SchemaVersion:   "santa.v1",
		RecordType:      firstNonEmpty(rec.EventType, "event"),
		DedupeKey:       hex.EncodeToString(sum[:]),
		Record:          record,
	}
	return env, nil
}

// SantaRecord is the structured, field-extracted view of one Santa event.
type SantaRecord struct {
	Timestamp    time.Time
	EventType    string // execution | file_access
	RawEventType string // verbatim event_type/kind from the source line
	Decision     string // DENY | ALLOW | AUDIT_ONLY (normalized uppercase)
	RawDecision  string // verbatim decision from the source line
	RuleName     string
	ProcessPath  string
	TargetPath   string
	SigningID    string
	TeamID       string
	SHA256       string
	PID          int64
	PPID         int64
	User         string
	Hostname     string
	DeviceID     string
}

// parseSantaRecord decodes one Santa JSON line, accepting the common field
// aliases (event_type/kind, process_path/path). It returns a descriptive
// error for empty, non-object, or malformed JSON input; it never panics.
func parseSantaRecord(line []byte) (SantaRecord, error) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" {
		return SantaRecord{}, fmt.Errorf("santa: empty line")
	}
	if trimmed[0] != '{' {
		return SantaRecord{}, fmt.Errorf("santa: line is not a JSON object: %.32q", trimmed)
	}
	var raw struct {
		Timestamp   json.RawMessage `json:"timestamp"`
		EventType   string          `json:"event_type"`
		Kind        string          `json:"kind"`
		Decision    string          `json:"decision"`
		RuleName    string          `json:"rule_name"`
		ProcessPath string          `json:"process_path"`
		Path        string          `json:"path"`
		TargetPath  string          `json:"target_path"`
		SigningID   string          `json:"signing_id"`
		TeamID      string          `json:"team_id"`
		SHA256      string          `json:"sha256"`
		PID         *int64          `json:"pid"`
		PPID        *int64          `json:"ppid"`
		User        string          `json:"user"`
		Hostname    string          `json:"hostname"`
		DeviceID    string          `json:"device_id"`
	}
	if err := json.Unmarshal([]byte(trimmed), &raw); err != nil {
		return SantaRecord{}, fmt.Errorf("santa: parse JSON line: %w", err)
	}
	rec := SantaRecord{
		RawEventType: strings.TrimSpace(firstNonEmpty(raw.EventType, raw.Kind)),
		RawDecision:  strings.TrimSpace(raw.Decision),
		RuleName:     strings.TrimSpace(raw.RuleName),
		ProcessPath:  strings.TrimSpace(firstNonEmpty(raw.ProcessPath, raw.Path)),
		TargetPath:   strings.TrimSpace(raw.TargetPath),
		SigningID:    strings.TrimSpace(raw.SigningID),
		TeamID:       strings.TrimSpace(raw.TeamID),
		SHA256:       strings.TrimSpace(raw.SHA256),
		User:         strings.TrimSpace(raw.User),
		Hostname:     strings.TrimSpace(raw.Hostname),
		DeviceID:     strings.TrimSpace(raw.DeviceID),
	}
	if raw.PID != nil {
		rec.PID = *raw.PID
	}
	if raw.PPID != nil {
		rec.PPID = *raw.PPID
	}
	rec.EventType = normalizeSantaEventType(rec.RawEventType)
	rec.Decision = normalizeSantaDecision(rec.RawDecision)
	if ts, ok := parseFlexTime(raw.Timestamp); ok {
		rec.Timestamp = ts
	}
	return rec, nil
}

// normalizeSantaEventType maps EXECUTION and FILE_ACCESS/FAA event types onto
// the canonical lowercase names.
func normalizeSantaEventType(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "EXECUTION":
		return santaEventExecution
	case "FILE_ACCESS", "FAA":
		return santaEventFileAccess
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// normalizeSantaDecision uppercases and folds AUDIT onto AUDIT_ONLY.
func normalizeSantaDecision(raw string) string {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "AUDIT" {
		return "AUDIT_ONLY"
	}
	return upper
}

// canonicalJSON renders the record as deterministic normalized JSON.
func (r SantaRecord) canonicalJSON() (json.RawMessage, error) {
	aux := struct {
		Timestamp   string `json:"timestamp,omitempty"`
		EventType   string `json:"event_type,omitempty"`
		Decision    string `json:"decision,omitempty"`
		RuleName    string `json:"rule_name,omitempty"`
		ProcessPath string `json:"process_path,omitempty"`
		TargetPath  string `json:"target_path,omitempty"`
		SigningID   string `json:"signing_id,omitempty"`
		TeamID      string `json:"team_id,omitempty"`
		SHA256      string `json:"sha256,omitempty"`
		PID         int64  `json:"pid,omitempty"`
		PPID        int64  `json:"ppid,omitempty"`
		User        string `json:"user,omitempty"`
		Hostname    string `json:"hostname,omitempty"`
		DeviceID    string `json:"device_id,omitempty"`
	}{
		EventType:   r.EventType,
		Decision:    r.Decision,
		RuleName:    r.RuleName,
		ProcessPath: r.ProcessPath,
		TargetPath:  r.TargetPath,
		SigningID:   r.SigningID,
		TeamID:      r.TeamID,
		SHA256:      r.SHA256,
		PID:         r.PID,
		PPID:        r.PPID,
		User:        r.User,
		Hostname:    r.Hostname,
		DeviceID:    r.DeviceID,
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

// ParseSantaTamperEvent converts one Santa JSON line into a store.TamperEvent.
// It returns ok=true whenever Santa reports a DENY or AUDIT_ONLY
// File-Access Authorization (FILE_ACCESS / FAA) violation or a denied binary
// execution (EXECUTION), so macOS kernel ESF denials flow straight into the
// Nightjar Fleet Tamper console. ALLOW decisions (and any event that is not
// a denial) return ok=false with a nil error. Malformed JSON returns an
// error; this function never panics.
func ParseSantaTamperEvent(line []byte, now time.Time) (store.TamperEvent, bool, error) {
	rec, err := parseSantaRecord(line)
	if err != nil {
		return store.TamperEvent{}, false, err
	}

	kind := ""
	switch rec.EventType {
	case santaEventFileAccess:
		switch rec.Decision {
		case "DENY":
			kind = SantaTamperFAADeny
		case "AUDIT_ONLY":
			kind = SantaTamperFAAAudit
		}
	case santaEventExecution:
		if rec.Decision == "DENY" {
			kind = SantaTamperExecDeny
		}
	}
	if kind == "" {
		return store.TamperEvent{}, false, nil
	}

	target := firstNonEmpty(rec.TargetPath, rec.ProcessPath)
	detail := fmt.Sprintf("santa %s decision=%s rule=%q process=%q target=%q signing_id=%q team_id=%q sha256=%s pid=%d user=%s",
		strings.ToUpper(firstNonEmpty(rec.RawEventType, rec.EventType)),
		firstNonEmpty(rec.RawDecision, rec.Decision),
		rec.RuleName,
		rec.ProcessPath,
		firstNonEmpty(rec.TargetPath, rec.ProcessPath),
		rec.SigningID,
		rec.TeamID,
		rec.SHA256,
		rec.PID,
		rec.User,
	)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ev := store.TamperEvent{
		Kind:      kind,
		Target:    target,
		Detail:    detail,
		CreatedAt: now.UTC(),
	}
	return ev, true, nil
}
