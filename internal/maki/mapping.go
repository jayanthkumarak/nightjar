// Package maki maps MAKI (https://maki.sh) tool calls and session logs
// to Nightjar agent events. Upstream Numbat 0.3.0 has no MAKI agent, so
// Nightjar ingests MAKI natively: the live Lua bridge and the at-rest
// session tailer both produce MappedEvents via this package, which are
// turned into normalize.AgentEvent rows without touching Numbat's
// records file or its closed source_agent enum.
package maki

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

const (
	// AgentID is the source_agent value stamped on every MAKI event.
	AgentID = "maki"
	// AgentDisplayName is the human-facing MAKI label.
	AgentDisplayName = "Maki"
)

// DefaultSpoolPath returns the NDJSON spool the live Lua bridge appends to.
func DefaultSpoolPath(homeDir string) string {
	return filepath.Join(homeDir, ".nightjar", "maki-events.ndjson")
}

// DefaultSessionRoots returns MAKI session-log roots to scan, deduplicated
// and sorted: XDG defaults under homeDir plus $XDG_STATE_HOME and
// $XDG_DATA_HOME variants when set.
func DefaultSessionRoots(homeDir string) []string {
	var roots []string
	add := func(p string) {
		if p != "" {
			roots = append(roots, filepath.Clean(p))
		}
	}
	if homeDir != "" {
		add(filepath.Join(homeDir, ".local", "state", "maki", "sessions"))
		add(filepath.Join(homeDir, ".local", "share", "maki", "sessions"))
	}
	if v := os.Getenv("XDG_STATE_HOME"); v != "" {
		add(filepath.Join(v, "maki", "sessions"))
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		add(filepath.Join(v, "maki", "sessions"))
	}
	sort.Strings(roots)
	out := make([]string, 0, len(roots))
	for i, r := range roots {
		if i == 0 || r != roots[i-1] {
			out = append(out, r)
		}
	}
	return out
}

// MappedEvent is the harness-neutral event produced by the MAKI Lua
// bridge reader and the session-log parser.
type MappedEvent struct {
	EventID         string
	SessionID       string
	ParentSessionID string
	SessionTreeID   string
	Kind            string
	Target          string
	ToolInput       string
	ToolResult      string
	Text            string
	Model           string
	ModelProvider   string
	ProjectPath     string
	Actor           string
	MCPServer       string
	MCPTool         string
	TS              time.Time
	ExitCode        int64
	IsError         bool
}

// NormalizePromptText trims surrounding whitespace and truncates UTF-8-safely
// to normalize.MaxToolFieldBytes (8192 bytes). Both live spool and at-rest
// parser MUST apply this exact normalization before hashing/display.
func NormalizePromptText(s string) string {
	s = strings.TrimSpace(s)
	return truncateUTF8(s, normalize.MaxToolFieldBytes)
}

// DeterministicPromptEventID returns the shared prompt event ID both the
// Lua bridge and the session tailer compute for a human prompt in a
// session: "maki_prompt_" + hex(sha256(sessionID|normalizedText))[:16].
// It is content-addressed: promptIndex is ignored so resumed sessions and
// Lua /reload counter resets never create duplicate prompt rows, and
// events.dedupe_key deduplicates identical normalized prompts within a
// session. Identical inputs yield identical IDs, so bridge and tailer
// deduplicate.
func DeterministicPromptEventID(sessionID, text string, promptIndex int) string {
	_ = promptIndex
	norm := NormalizePromptText(text)
	sum := sha256.Sum256([]byte(sessionID + "|" + norm))
	return "maki_prompt_" + hex.EncodeToString(sum[:8])
}

// MapToolCall classifies a MAKI tool call into a Nightjar kind and target.
// mcpServer/mcpTool are set for MCP tools. toolInputJSON is the JSON input
// truncated to normalize.MaxToolFieldBytes on a UTF-8 boundary.
func MapToolCall(toolName string, input map[string]any) (kind, target, mcpServer, mcpTool, toolInputJSON string) {
	if input == nil {
		input = map[string]any{}
	}
	t := strings.ToLower(strings.TrimSpace(toolName))
	toolInputJSON = marshalToolInput(input)
	str := func(key string) string {
		if v, ok := input[key].(string); ok {
			return v
		}
		return ""
	}
	pathVal := func() string { return firstNonEmpty(str("path"), str("file_path")) }

	if strings.HasPrefix(t, "mcp__") {
		parts := strings.SplitN(t, "__", 3)
		if len(parts) == 3 && parts[1] != "" && parts[2] != "" {
			mcpServer, mcpTool = parts[1], parts[2]
			return "tool.call", mcpServer + ":" + mcpTool, mcpServer, mcpTool, toolInputJSON
		}
	}
	if strings.HasPrefix(t, "mcp_") && len(t) > len("mcp_") {
		mcpServer = str("server")
		mcpTool = t
		target = mcpTool
		if mcpServer != "" {
			target = mcpServer + ":" + mcpTool
		}
		return "tool.call", target, mcpServer, mcpTool, toolInputJSON
	}

	switch t {
	case "bash":
		return "command.exec", firstNonEmpty(str("command"), str("cmd")), "", "", toolInputJSON
	case "read":
		return "file.read", pathVal(), "", "", toolInputJSON
	case "write", "edit":
		return "file.write", pathVal(), "", "", toolInputJSON
	case "glob":
		return "tool.call", firstNonEmpty(str("path"), str("pattern"), "glob"), "", "", toolInputJSON
	case "grep":
		return "tool.call", firstNonEmpty(str("path"), str("pattern"), "grep"), "", "", toolInputJSON
	case "list":
		return "tool.call", firstNonEmpty(str("path"), "list"), "", "", toolInputJSON
	case "index":
		return "tool.call", firstNonEmpty(str("path"), "index"), "", "", toolInputJSON
	case "webfetch":
		return "network.indicator", str("url"), "", "", toolInputJSON
	case "websearch":
		return "tool.call", firstNonEmpty(str("query"), "websearch"), "", "", toolInputJSON
	case "code_execution":
		return "tool.call", "code_execution", "", "", toolInputJSON
	case "task":
		return "tool.call", "task", "", "", toolInputJSON
	case "memory":
		return "tool.call", firstNonEmpty(str("path"), "memory"), "", "", toolInputJSON
	case "skill":
		return "tool.call", firstNonEmpty(str("name"), "skill"), "", "", toolInputJSON
	case "view_image":
		return "tool.call", firstNonEmpty(str("path"), "view_image"), "", "", toolInputJSON
	case "todo_write", "question", "batch":
		return "tool.call", t, "", "", toolInputJSON
	default:
		target = firstNonEmpty(str("path"), str("command"), str("file_path"), str("url"), t)
		return "tool.call", target, "", "", toolInputJSON
	}
}

func marshalToolInput(input map[string]any) string {
	if input == nil {
		input = map[string]any{}
	}
	b, err := json.Marshal(input)
	if err != nil {
		return "{}"
	}
	return truncateUTF8(string(b), normalize.MaxToolFieldBytes)
}

func truncateUTF8(s string, max int) string {
	if !(max > 0) {
		return ""
	}
	if len(s) > max {
		s = s[:max]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		return s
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

// sanitizeDeviceID mirrors normalize's sanitizer: keeps
// [A-Za-z0-9._-], replaces others with '_', truncates to 64 chars,
// falls back to "local" when empty.
func sanitizeDeviceID(id string) string {
	buf := make([]byte, 0, len(id))
	for i := range id {
		c := id[i]
		if (c >= 'A' && !(c > 'Z')) || (c >= 'a' && !(c > 'z')) || (c >= '0' && !(c > '9')) || c == '.' || c == '_' || c == '-' {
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

// ToAgentEvent converts a MappedEvent to a normalize.AgentEvent row.
// deviceID is sanitized exactly like normalize does; capture defaults
// to "maki"; ExpireAt is now plus 90 days. It never fails.
func ToAgentEvent(m MappedEvent, deviceID, capture string, now time.Time) normalize.AgentEvent {
	devID := sanitizeDeviceID(deviceID)
	effNow := now
	if effNow.IsZero() {
		effNow = m.TS
	}
	if effNow.IsZero() {
		effNow = time.Now()
	}
	effNow = effNow.UTC()
	ts := m.TS.UTC()
	if ts.IsZero() {
		ts = effNow
	}
	if ts.After(effNow.Add(24 * time.Hour)) {
		ts = effNow
	}
	actor := m.Actor
	if actor == "" {
		if m.Kind == "prompt.user" {
			actor = "user"
		} else {
			actor = "assistant"
		}
	}
	eventID := m.EventID
	if eventID == "" {
		sum := sha256.Sum256([]byte(m.SessionID + "|" + m.Kind + "|" + m.Target + "|" + ts.Format(time.RFC3339Nano)))
		eventID = fmt.Sprintf("maki_%x", sum)[:25]
	}
	capv := capture
	if capv == "" {
		capv = AgentID
	}
	return normalize.AgentEvent{
		DeviceID:        devID,
		SessionKey:      normalize.SessionKey(devID, m.SessionID, eventID),
		SessionID:       m.SessionID,
		SessionTreeID:   m.SessionTreeID,
		ParentSessionID: m.ParentSessionID,
		TS:              ts,
		ReceivedAt:      effNow,
		EventID:         eventID,
		Agent:           AgentID,
		Capture:         capv,
		Kind:            m.Kind,
		Actor:           actor,
		Target:          m.Target,
		MCPServer:       m.MCPServer,
		MCPTool:         m.MCPTool,
		ExitCode:        m.ExitCode,
		Model:           m.Model,
		ModelProvider:   m.ModelProvider,
		ProjectPath:     m.ProjectPath,
		Text:            m.Text,
		ToolInput:       truncateUTF8(m.ToolInput, normalize.MaxToolFieldBytes),
		ToolResult:      truncateUTF8(m.ToolResult, normalize.MaxToolFieldBytes),
		ExpireAt:        effNow.Add(90 * 24 * time.Hour),
		Raw:             buildRaw(m, eventID, actor, ts),
		DedupeKey:       devID + ":event:" + eventID,
	}
}

func buildRaw(m MappedEvent, eventID, actor string, ts time.Time) string {
	rec := map[string]any{
		"record_type":       "event",
		"event_id":          eventID,
		"source_agent":      AgentID,
		"event_type":        m.Kind,
		"session_id":        m.SessionID,
		"parent_session_id": m.ParentSessionID,
		"session_tree_id":   m.SessionTreeID,
		"target":            m.Target,
		"actor":             actor,
		"model":             m.Model,
		"model_provider":    m.ModelProvider,
		"project_path":      m.ProjectPath,
		"mcp_server":        m.MCPServer,
		"mcp_tool":          m.MCPTool,
		"ts":                ts.Format(time.RFC3339Nano),
		"exit_code":         m.ExitCode,
		"is_error":          m.IsError,
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return ""
	}
	return string(b)
}
