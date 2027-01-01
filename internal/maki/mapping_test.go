package maki

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

func TestMapToolCall(t *testing.T) {
	cases := []struct {
		name        string
		tool        string
		input       map[string]any
		kind        string
		target      string
		mcpServer   string
		mcpTool     string
		jsonContain string
	}{
		{name: "bash command", tool: "bash", input: map[string]any{"command": "ls -la"}, kind: "command.exec", target: "ls -la", jsonContain: "ls -la"},
		{name: "bash cmd fallback", tool: "bash", input: map[string]any{"cmd": "pwd"}, kind: "command.exec", target: "pwd"},
		{name: "bash uppercase", tool: "BASH", input: map[string]any{"command": "pwd"}, kind: "command.exec", target: "pwd"},
		{name: "bash nil input", tool: "bash", input: nil, kind: "command.exec", target: ""},
		{name: "read path", tool: "read", input: map[string]any{"path": "/tmp/x.txt"}, kind: "file.read", target: "/tmp/x.txt"},
		{name: "read file_path fallback", tool: "read", input: map[string]any{"file_path": "/tmp/y.txt"}, kind: "file.read", target: "/tmp/y.txt"},
		{name: "write", tool: "write", input: map[string]any{"path": "/tmp/out.txt", "content": "hi"}, kind: "file.write", target: "/tmp/out.txt", jsonContain: "hi"},
		{name: "edit", tool: "edit", input: map[string]any{"path": "/tmp/a.go"}, kind: "file.write", target: "/tmp/a.go"},
		{name: "glob path wins", tool: "glob", input: map[string]any{"path": "/repo", "pattern": "*.go"}, kind: "tool.call", target: "/repo"},
		{name: "glob pattern", tool: "glob", input: map[string]any{"pattern": "*.go"}, kind: "tool.call", target: "*.go"},
		{name: "grep pattern", tool: "grep", input: map[string]any{"pattern": "TODO"}, kind: "tool.call", target: "TODO"},
		{name: "list", tool: "list", input: map[string]any{"path": "/repo"}, kind: "tool.call", target: "/repo"},
		{name: "list default", tool: "list", input: map[string]any{}, kind: "tool.call", target: "list"},
		{name: "index", tool: "index", input: map[string]any{"path": "/repo"}, kind: "tool.call", target: "/repo"},
		{name: "webfetch", tool: "webfetch", input: map[string]any{"url": "https://example.com/a"}, kind: "network.indicator", target: "https://example.com/a"},
		{name: "websearch", tool: "websearch", input: map[string]any{"query": "rust traits"}, kind: "tool.call", target: "rust traits"},
		{name: "code_execution", tool: "code_execution", input: map[string]any{"code": "print(1)"}, kind: "tool.call", target: "code_execution", jsonContain: "print(1)"},
		{name: "task", tool: "task", input: map[string]any{"prompt": "do the thing"}, kind: "tool.call", target: "task", jsonContain: "do the thing"},
		{name: "memory path", tool: "memory", input: map[string]any{"path": "/mem/note.md"}, kind: "tool.call", target: "/mem/note.md"},
		{name: "skill name", tool: "skill", input: map[string]any{"name": "deploy"}, kind: "tool.call", target: "deploy"},
		{name: "view_image", tool: "view_image", input: map[string]any{"path": "/img.png"}, kind: "tool.call", target: "/img.png"},
		{name: "todo_write", tool: "todo_write", input: map[string]any{"items": []any{"a"}}, kind: "tool.call", target: "todo_write"},
		{name: "question", tool: "question", input: map[string]any{"prompt": "which?"}, kind: "tool.call", target: "question"},
		{name: "batch", tool: "batch", input: map[string]any{"items": []any{}}, kind: "tool.call", target: "batch"},
		{name: "mcp double underscore", tool: "mcp__github__search_repos", input: map[string]any{"query": "x"}, kind: "tool.call", target: "github:search_repos", mcpServer: "github", mcpTool: "search_repos", jsonContain: "x"},
		{name: "mcp legacy server input", tool: "mcp_custom", input: map[string]any{"server": "custom"}, kind: "tool.call", target: "custom:mcp_custom", mcpServer: "custom", mcpTool: "mcp_custom"},
		{name: "unknown path wins", tool: "frobnicate", input: map[string]any{"path": "/x", "command": "run"}, kind: "tool.call", target: "/x"},
		{name: "unknown fallback name", tool: "frobnicate", input: map[string]any{"foo": "bar"}, kind: "tool.call", target: "frobnicate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, target, mcpSrv, mcpTool, toolJSON := MapToolCall(tc.tool, tc.input)
			if kind != tc.kind {
				t.Errorf("kind = %q, want %q", kind, tc.kind)
			}
			if target != tc.target {
				t.Errorf("target = %q, want %q", target, tc.target)
			}
			if mcpSrv != tc.mcpServer {
				t.Errorf("mcpServer = %q, want %q", mcpSrv, tc.mcpServer)
			}
			if mcpTool != tc.mcpTool {
				t.Errorf("mcpTool = %q, want %q", mcpTool, tc.mcpTool)
			}
			if !json.Valid([]byte(toolJSON)) {
				t.Errorf("toolInputJSON not valid JSON: %q", toolJSON)
			}
			if tc.jsonContain != "" && !strings.Contains(toolJSON, tc.jsonContain) {
				t.Errorf("toolInputJSON %q does not contain %q", toolJSON, tc.jsonContain)
			}
			if tc.input == nil && toolJSON != "{}" {
				t.Errorf("nil input toolInputJSON = %q, want {}", toolJSON)
			}
		})
	}
}

func TestMapToolCallTruncatesUnicode(t *testing.T) {
	long := strings.Repeat("界", 4000)
	_, _, _, _, toolJSON := MapToolCall("bash", map[string]any{"command": long})
	if len(toolJSON) > normalize.MaxToolFieldBytes {
		t.Fatalf("toolInputJSON len = %d, want at most %d", len(toolJSON), normalize.MaxToolFieldBytes)
	}
	if !utf8.ValidString(toolJSON) {
		t.Fatalf("toolInputJSON is not valid UTF-8 (cut mid-rune)")
	}
	if !(len(toolJSON) > 8000) {
		t.Fatalf("toolInputJSON len = %d, want near-max truncation", len(toolJSON))
	}
}

func TestDefaultSpoolPathAndSessionRoots(t *testing.T) {
	home := "/home/tester"
	if got, want := DefaultSpoolPath(home), filepath.Join(home, ".nightjar", "maki-events.ndjson"); got != want {
		t.Errorf("DefaultSpoolPath = %q, want %q", got, want)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	roots := DefaultSessionRoots(home)
	want := []string{
		filepath.Join(home, ".local", "share", "maki", "sessions"),
		filepath.Join(home, ".local", "state", "maki", "sessions"),
	}
	if len(roots) != len(want) {
		t.Fatalf("roots = %v, want %v", roots, want)
	}
	for i := range want {
		if roots[i] != want[i] {
			t.Errorf("roots[%d] = %q, want %q", i, roots[i], want[i])
		}
	}

	t.Setenv("XDG_STATE_HOME", "/xdg/state")
	t.Setenv("XDG_DATA_HOME", "/xdg/data")
	roots = DefaultSessionRoots(home)
	if len(roots) != 4 {
		t.Fatalf("roots with XDG = %v, want 4 entries", roots)
	}
	prev := ""
	for _, r := range roots {
		if !(r > prev) {
			t.Errorf("roots not strictly sorted/deduped at %q (prev %q): %v", r, prev, roots)
		}
		prev = r
	}

	t.Setenv("XDG_STATE_HOME", filepath.Join(home, ".local", "state"))
	t.Setenv("XDG_DATA_HOME", "")
	if got := DefaultSessionRoots(home); len(got) != 2 {
		t.Errorf("deduped roots = %v, want 2 entries", got)
	}
}

func TestToAgentEvent(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	m := MappedEvent{
		EventID: "maki_t1", SessionID: "sess-1", SessionTreeID: "sess-1",
		Kind: "mcp.call", Target: "github:search", MCPServer: "github", MCPTool: "search",
		ToolInput: strings.Repeat("x", 10000), ToolResult: "ok", Text: "hello",
		Model: "claude-sonnet-4-5", ModelProvider: "anthropic", ProjectPath: "/abs/project",
		TS: now.Add(-time.Hour),
	}
	ev := ToAgentEvent(m, "test-device", "", now)
	if ev.Agent != AgentID {
		t.Errorf("Agent = %q, want maki", ev.Agent)
	}
	if ev.Capture != "maki" {
		t.Errorf("Capture = %q, want maki (default)", ev.Capture)
	}
	if want := normalize.SessionKey("test-device", "sess-1", ""); ev.SessionKey != want {
		t.Errorf("SessionKey = %q, want %q", ev.SessionKey, want)
	}
	if want := "test-device:event:maki_t1"; ev.DedupeKey != want {
		t.Errorf("DedupeKey = %q, want %q", ev.DedupeKey, want)
	}
	if ev.MCPServer != "github" || ev.MCPTool != "search" {
		t.Errorf("MCP = %q/%q, want github/search", ev.MCPServer, ev.MCPTool)
	}
	if len(ev.ToolInput) > normalize.MaxToolFieldBytes {
		t.Errorf("ToolInput len = %d, want at most %d", len(ev.ToolInput), normalize.MaxToolFieldBytes)
	}
	if !ev.ExpireAt.Equal(now.Add(90 * 24 * time.Hour)) {
		t.Errorf("ExpireAt = %v, want now+90d", ev.ExpireAt)
	}
	if !ev.TS.Equal(now.Add(-time.Hour)) {
		t.Errorf("TS = %v, want now-1h", ev.TS)
	}
	if ev.Actor != "assistant" {
		t.Errorf("Actor = %q, want assistant default", ev.Actor)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(ev.Raw), &raw); err != nil {
		t.Fatalf("Raw not valid JSON: %v (%q)", err, ev.Raw)
	}
	if raw["source_agent"] != "maki" || raw["event_id"] != "maki_t1" || raw["event_type"] != "mcp.call" || raw["record_type"] != "event" || raw["session_id"] != "sess-1" {
		t.Errorf("Raw fields = %v", raw)
	}
}

func TestToAgentEventDefaultsAndClamp(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	prompt := ToAgentEvent(MappedEvent{SessionID: "s", Kind: "prompt.user", Text: "hi", TS: now}, "dev", "maki", now)
	if prompt.Actor != "user" {
		t.Errorf("prompt Actor = %q, want user", prompt.Actor)
	}
	future := ToAgentEvent(MappedEvent{SessionID: "s", Kind: "command.exec", Target: "ls", TS: now.Add(48 * time.Hour)}, "dev", "", now)
	if !future.TS.Equal(now) {
		t.Errorf("future TS clamped to %v, want %v", future.TS, now)
	}
	zeroTS := ToAgentEvent(MappedEvent{SessionID: "s", Kind: "command.exec", Target: "ls"}, "dev", "", now)
	if !zeroTS.TS.Equal(now) {
		t.Errorf("zero TS became %v, want now %v", zeroTS.TS, now)
	}
	sanitized := ToAgentEvent(MappedEvent{SessionID: "s", Kind: "command.exec", EventID: "e1", TS: now}, "dev ice/1", "", now)
	if sanitized.DeviceID != "dev_ice_1" {
		t.Errorf("DeviceID = %q, want dev_ice_1", sanitized.DeviceID)
	}
	if want := "dev_ice_1:event:e1"; sanitized.DedupeKey != want {
		t.Errorf("DedupeKey = %q, want %q", sanitized.DedupeKey, want)
	}
	emptyDev := ToAgentEvent(MappedEvent{SessionID: "s", Kind: "command.exec", TS: now}, "", "", now)
	if emptyDev.DeviceID != "local" {
		t.Errorf("empty DeviceID = %q, want local", emptyDev.DeviceID)
	}
	ts := now.Add(-time.Minute)
	mk := func() normalize.AgentEvent {
		return ToAgentEvent(MappedEvent{SessionID: "s1", Kind: "command.exec", Target: "ls", TS: ts}, "dev", "", now)
	}
	a, b := mk(), mk()
	if a.EventID != b.EventID {
		t.Errorf("empty EventID fallback not deterministic: %q vs %q", a.EventID, b.EventID)
	}
	sum := sha256.Sum256([]byte("s1|command.exec|ls|" + ts.UTC().Format(time.RFC3339Nano)))
	wantID := "maki_" + hex.EncodeToString(sum[:])[:20]
	if a.EventID != wantID {
		t.Errorf("fallback EventID = %q, want %q", a.EventID, wantID)
	}
}

func TestDeterministicPromptEventID(t *testing.T) {
	sum := sha256.Sum256([]byte("sess|hello"))
	want := "maki_prompt_" + hex.EncodeToString(sum[:])[:16]
	if got := DeterministicPromptEventID("sess", "hello", 0); got != want {
		t.Errorf("DeterministicPromptEventID = %q, want %q", got, want)
	}
	if got := DeterministicPromptEventID("sess", "  deploy now  ", 0); got != DeterministicPromptEventID("sess", "deploy now", 0) {
		t.Errorf("whitespace normalization changed ID: %q", got)
	}
	if got := NormalizePromptText("  deploy now  "); got != "deploy now" {
		t.Errorf("NormalizePromptText = %q, want %q", got, "deploy now")
	}
	if got := NormalizePromptText("   "); got != "" {
		t.Errorf("NormalizePromptText whitespace-only = %q, want empty", got)
	}
	long := strings.Repeat("é", normalize.MaxToolFieldBytes)
	if got := NormalizePromptText(long); len(got) != normalize.MaxToolFieldBytes || !utf8.ValidString(got) {
		t.Errorf("NormalizePromptText truncation = %d bytes valid=%v, want %d valid UTF-8", len(got), utf8.ValidString(got), normalize.MaxToolFieldBytes)
	}
	if DeterministicPromptEventID("sess", "hello", 0) == DeterministicPromptEventID("sess", "goodbye", 0) {
		t.Errorf("different text produced same ID")
	}
	if DeterministicPromptEventID("s1", "hi", 0) != DeterministicPromptEventID("s1", "hi", 42) {
		t.Errorf("promptIndex changed content-addressed ID")
	}
}
