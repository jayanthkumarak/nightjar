// Package normalize maps raw ingest envelopes to AgentEvent rows and
// related outputs. Mapping, routing and the dedupe decision are pure;
// network access sits behind interfaces in this package.
package normalize

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"
)

const (
	TopicEventsNormalized = "events.normalized"
	TopicSignals          = "signals"
	TopicDLQNormalize     = "dlq.normalize"

	DefaultRetentionDays = 90
	MaxToolFieldBytes    = 8192
)

// record is the parsed view of a Numbat record. Unknown fields stay in Raw.
type record struct {
	SchemaVersion string `json:"schema_version"`
	RecordType    string `json:"record_type"`
	RunID         string `json:"run_id"`

	EventID    string `json:"event_id"`
	FindingID  string `json:"finding_id"`
	DecisionID string `json:"decision_id"`

	Timestamp  string `json:"timestamp"`
	DetectedAt string `json:"detected_at"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`

	SourceAgent string `json:"source_agent"`
	SourceType  string `json:"source_type"`
	SessionID   string `json:"session_id"`
	SessionTree string `json:"session_tree_id"`
	ParentSes   string `json:"parent_session_id"`
	Actor       string `json:"actor"`
	EventType   string `json:"event_type"`

	Command  string `json:"command"`
	FilePath string `json:"file_path"`
	URL      string `json:"url"`
	ToolName string `json:"tool_name"`
	MCPSrv   string `json:"mcp_server"`
	MCPTool  string `json:"mcp_tool"`
	Decision string `json:"decision"`

	ApprovalStatus string `json:"approval_status"`
	ApprovalActor  string `json:"approval_actor"`
	// approval_decision is the field name used by Numbat event records.
	ApprovalDecision string `json:"approval_decision"`

	ExitCode *int64 `json:"exit_code"`

	Model         string `json:"model"`
	ModelProvider string `json:"model_provider"`
	ProjectPath   string `json:"project_path"`

	ContentPreview string `json:"content_preview"`
	Content        string `json:"content"`
	ToolInput      string `json:"tool_input"`
	ToolResult     string `json:"tool_result"`

	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Category string `json:"category"`
	Title    string `json:"title"`

	// Finding observed_* fields describe the matched event.
	ObservedEventType   string `json:"observed_event_type"`
	ObservedActor       string `json:"observed_actor"`
	ObservedCommand     string `json:"observed_command"`
	ObservedFilePath    string `json:"observed_file_path"`
	ObservedURL         string `json:"observed_url"`
	ObservedMCPServer   string `json:"observed_mcp_server"`
	ObservedMCPTool     string `json:"observed_mcp_tool"`
	ObservedContentPrev string `json:"observed_content_preview"`

	// Indicator fields.
	Type          string  `json:"type"`
	Value         string  `json:"value"`
	Count         *uint64 `json:"count"`
	SampleEventID string  `json:"sample_event_id"`

	// Diagnostic and scan_summary health fields.
	ShipLagBytes *int64 `json:"ship_lag_bytes"`
	HookStatus   string `json:"hook_status"`
}

// AgentEvent is one row for nightjar.agent_events plus enrichment fields
// that are only published to events.normalized.
type AgentEvent struct {
	DeviceID        string    `json:"device_id"`
	UserRef         string    `json:"user_ref"`
	SessionKey      string    `json:"session_key"`
	SessionID       string    `json:"session_id"`
	SessionTreeID   string    `json:"session_tree_id"`
	ParentSessionID string    `json:"parent_session_id"`
	RunID           string    `json:"run_id"`
	TS              time.Time `json:"ts"`
	ReceivedAt      time.Time `json:"received_at"`
	EventID         string    `json:"event_id"`
	Agent           string    `json:"agent"`
	Capture         string    `json:"capture"`
	Kind            string    `json:"kind"`
	Actor           string    `json:"actor"`
	Target          string    `json:"target"`
	MCPServer       string    `json:"mcp_server"`
	MCPTool         string    `json:"mcp_tool"`
	Decision        string    `json:"decision"`
	ApprovalStatus  string    `json:"approval_status"`
	ApprovalActor   string    `json:"approval_actor"`
	ExitCode        int64     `json:"exit_code"`
	Model           string    `json:"model"`
	ModelProvider   string    `json:"model_provider"`
	ProjectPath     string    `json:"project_path,omitempty"`
	Text            string    `json:"text"`
	ToolInput       string    `json:"tool_input"`
	ToolResult      string    `json:"tool_result"`
	NumbatRuleID    string    `json:"numbat_rule_id"`
	Severity        string    `json:"severity"`
	ExpireAt        time.Time `json:"expire_at"`
	Raw             string    `json:"raw"`
	DedupeKey       string    `json:"dedupe_key"`

	// Enrichment, published only. Not ClickHouse agent_events columns.
	Hostname          string `json:"hostname,omitempty"`
	DeviceGroupID     string `json:"device_group_id,omitempty"`
	OSUserDisplayName string `json:"os_user_display_name,omitempty"`
	PolicyVersion     int    `json:"policy_version,omitempty"`
}

// Signal is one row for nightjar.signals.
type Signal struct {
	SessionKey string    `json:"session_key"`
	TS         time.Time `json:"ts"`
	SignalID   string    `json:"signal_id"`
	EventID    string    `json:"event_id"`
	Source     string    `json:"source"`
	Score      float64   `json:"score"`
	Category   string    `json:"category"`
	Severity   string    `json:"severity"`
}

// Indicator is one row for nightjar.indicators.
type Indicator struct {
	Type          string    `json:"type"`
	Value         string    `json:"value"`
	Count         uint64    `json:"count"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	SampleEventID string    `json:"sample_event_id"`
}

// DeviceHealth is one row for nightjar.device_health.
type DeviceHealth struct {
	DeviceID     string    `json:"device_id"`
	TS           time.Time `json:"ts"`
	Payload      string    `json:"payload"`
	ShipLagBytes int64     `json:"ship_lag_bytes"`
	HookStatus   string    `json:"hook_status"`
}

// Batch aggregates every output produced from one or more envelopes.
type Batch struct {
	Events     []AgentEvent   `json:"events,omitempty"`
	Signals    []Signal       `json:"signals,omitempty"`
	Indicators []Indicator    `json:"indicators,omitempty"`
	Health     []DeviceHealth `json:"health,omitempty"`
}

// Rows returns the total ClickHouse row count in the batch.
func (b *Batch) Rows() int {
	if b == nil {
		return 0
	}
	return len(b.Events) + len(b.Signals) + len(b.Indicators) + len(b.Health)
}

func parseTime(s string, fallback time.Time) time.Time {
	if s == "" {
		return fallback
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	return fallback
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// sanitizeDeviceID keeps only [A-Za-z0-9._-], replacing others with '_',
// truncates to 64 chars, and falls back to "local" when empty.
func sanitizeDeviceID(id string) string {
	buf := make([]byte, 0, len(id))
	for i := range id {
		c := id[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			buf = append(buf, c)
		} else {
			buf = append(buf, '_')
		}
	}
	if len(buf) > 64 {
		buf = buf[:64]
	}
	if len(buf) == 0 {
		return "local"
	}
	return string(buf)
}

// SessionKey is device_id:session_id, or device_id:run_id with no session.
func SessionKey(deviceID, sessionID, runID string) string {
	deviceID = sanitizeDeviceID(deviceID)
	if sessionID != "" {
		return deviceID + ":" + sessionID
	}
	return deviceID + ":" + runID
}

// DedupeKey returns the envelope dedupe key, computing the fallback
// defined by the T1.2 contract when the envelope carries none.
func DedupeKey(env Envelope) (string, error) {
	if env.DedupeKey != "" {
		return env.DedupeKey, nil
	}
	var rec record
	if len(env.Record) > 0 {
		if err := json.Unmarshal(env.Record, &rec); err != nil {
			return "", fmt.Errorf("parse record for dedupe key: %w", err)
		}
	}
	rt := firstNonEmpty(env.RecordType, rec.RecordType)
	switch rt {
	case "event":
		return env.DeviceID + ":event:" + rec.EventID, nil
	case "finding":
		return env.DeviceID + ":finding:" + rec.FindingID, nil
	case "enforcement":
		return env.DeviceID + ":enforcement:" + rec.DecisionID, nil
	case "indicator":
		return fmt.Sprintf("%s:indicator:%s:%s:%s", env.DeviceID, rec.RunID, rec.Type, rec.Value), nil
	case "diagnostic", "scan_summary":
		sum := sha256.Sum256(env.Record)
		return fmt.Sprintf("%s:%s:sha256:%s", env.DeviceID, rt, hex.EncodeToString(sum[:])), nil
	default:
		return "", fmt.Errorf("cannot compute dedupe key for record_type %q", rt)
	}
}

// Map converts one envelope to its routed outputs. A record type that
// produces no AgentEvent (indicator, diagnostic, scan_summary) leaves
// Events empty and fills its own slice instead.
func Map(env Envelope, enr Enrichment) (Batch, error) {
	if env.DeviceID == "" {
		return Batch{}, fmt.Errorf("envelope missing device_id")
	}
	env.DeviceID = sanitizeDeviceID(env.DeviceID)
	if len(env.Record) == 0 {
		return Batch{}, fmt.Errorf("envelope missing record")
	}
	var rec record
	if err := json.Unmarshal(env.Record, &rec); err != nil {
		return Batch{}, fmt.Errorf("parse record: %w", err)
	}
	rt := firstNonEmpty(env.RecordType, rec.RecordType)
	if rt == "" {
		return Batch{}, fmt.Errorf("envelope missing record_type")
	}
	dedupe, err := DedupeKey(env)
	if err != nil {
		// A mapping can still proceed for known types without an id;
		// the caller treats a dedupe error on known types as DLQ only
		// when Map itself fails, so surface it here.
		return Batch{}, err
	}
	received := env.ReceivedAt.UTC()
	ts := parseTime(rec.Timestamp, received)
	if rt == "finding" && rec.Timestamp == "" {
		ts = parseTime(rec.DetectedAt, received)
	}
	// Clamp future timestamps beyond now+24h to now (NJ-RT-15).
	// AgentEvent has no flag/annotation field for this, so clamp silently.
	if now := time.Now().UTC(); ts.After(now.Add(24 * time.Hour)) {
		ts = now
	}
	retention := enr.RetentionDays
	if retention <= 0 {
		retention = DefaultRetentionDays
	}

	switch rt {
	case "indicator":
		count := uint64(1)
		if rec.Count != nil {
			count = *rec.Count
		}
		return Batch{Indicators: []Indicator{{
			Type: rec.Type, Value: rec.Value, Count: count,
			FirstSeen: parseTime(rec.FirstSeen, ts), LastSeen: parseTime(rec.LastSeen, ts),
			SampleEventID: rec.SampleEventID,
		}}}, nil
	case "diagnostic", "scan_summary":
		var lag int64
		if rec.ShipLagBytes != nil {
			lag = *rec.ShipLagBytes
		}
		return Batch{Health: []DeviceHealth{{
			DeviceID: env.DeviceID, TS: ts, Payload: string(env.Record),
			ShipLagBytes: lag, HookStatus: rec.HookStatus,
		}}}, nil
	case "event", "finding", "enforcement":
		ev := mapEvent(env, rec, rt, dedupe, ts, received, retention, enr)
		out := Batch{Events: []AgentEvent{ev}}
		if rt == "finding" {
			out.Signals = []Signal{{
				SessionKey: ev.SessionKey, TS: ev.TS,
				SignalID: ev.EventID, EventID: ev.EventID,
				Source: "numbat_rule", Score: 1.0,
				Category: firstNonEmpty(rec.Category, rec.RuleID), Severity: rec.Severity,
			}}
		}
		return out, nil
	default:
		return Batch{}, fmt.Errorf("unknown record_type %q", rt)
	}
}

func mapEvent(env Envelope, rec record, rt, dedupe string, ts, received time.Time, retention int, enr Enrichment) AgentEvent {
	eventID := firstNonEmpty(rec.EventID, rec.FindingID, rec.DecisionID, dedupe)
	agent := rec.SourceAgent
	if agent == "" {
		agent = "unknown"
	}
	projectPath := ""
	if enr.AllowProjectPath {
		projectPath = rec.ProjectPath
	}
	displayName := ""
	if enr.AllowDisplayName {
		displayName = enr.DisplayName
	}
	approvalStatus := firstNonEmpty(rec.ApprovalStatus, rec.ApprovalDecision)

	kind := rec.EventType
	target := firstNonEmpty(rec.Command, rec.FilePath, rec.URL, rec.ToolName)
	text := firstNonEmpty(rec.ContentPreview, rec.Content)
	mcpSrv, mcpTool := rec.MCPSrv, rec.MCPTool
	actor := rec.Actor
	ruleID, severity := "", ""
	if rt == "finding" {
		kind = firstNonEmpty(rec.ObservedEventType, kind)
		target = firstNonEmpty(rec.ObservedCommand, rec.ObservedFilePath, rec.ObservedURL, target)
		text = firstNonEmpty(rec.ObservedContentPrev, text)
		mcpSrv = firstNonEmpty(rec.ObservedMCPServer, mcpSrv)
		mcpTool = firstNonEmpty(rec.ObservedMCPTool, mcpTool)
		actor = firstNonEmpty(rec.ObservedActor, actor)
		ruleID, severity = rec.RuleID, rec.Severity
	}
	if rt == "enforcement" && kind == "" {
		kind = "enforcement"
		target = firstNonEmpty(target, rec.ToolName)
	}
	var exit int64
	if rec.ExitCode != nil {
		exit = *rec.ExitCode
	}
	sessionID := rec.SessionID
	ev := AgentEvent{
		DeviceID: env.DeviceID, UserRef: env.UserRef,
		SessionKey:      SessionKey(env.DeviceID, sessionID, rec.RunID),
		SessionID:       sessionID,
		SessionTreeID:   rec.SessionTree,
		ParentSessionID: rec.ParentSes,
		RunID:           rec.RunID,
		TS:              ts, ReceivedAt: received, EventID: eventID,
		Agent: agent, Capture: rec.SourceType, Kind: kind, Actor: actor,
		Target: target, MCPServer: mcpSrv, MCPTool: mcpTool,
		Decision: rec.Decision, ApprovalStatus: approvalStatus,
		ApprovalActor: rec.ApprovalActor, ExitCode: exit,
		Model: rec.Model, ModelProvider: rec.ModelProvider,
		ProjectPath: projectPath, Text: text,
		ToolInput:    truncate(rec.ToolInput, MaxToolFieldBytes),
		ToolResult:   truncate(rec.ToolResult, MaxToolFieldBytes),
		NumbatRuleID: ruleID, Severity: severity,
		ExpireAt: received.Add(time.Duration(retention) * 24 * time.Hour),
		Raw:      string(env.Record), DedupeKey: dedupe,
		Hostname: enr.Hostname, DeviceGroupID: enr.DeviceGroupID,
		OSUserDisplayName: displayName, PolicyVersion: enr.PolicyVersion,
	}
	if rt == "finding" && ev.Text == "" && rec.Title != "" {
		ev.Text = truncate(rec.Title, MaxToolFieldBytes)
	}
	if ev.ReceivedAt.IsZero() {
		ev.ExpireAt = ts.Add(time.Duration(retention) * 24 * time.Hour)
	}
	return ev
}
