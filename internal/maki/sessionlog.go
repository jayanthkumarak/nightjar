// Session-log parsing for MAKI at-rest JSONL session files. Each file
// is a sequence of tagged records: header, msg, sub_msg, meta, out and
// frame. The parser is stateful per file and crash-safe: malformed or
// partial trailing lines simply yield no events.
package maki

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type toolMeta struct {
	name          string
	kind          string
	target        string
	mcpServer     string
	mcpTool       string
	toolInputJSON string
}

// SessionLogParser parses one MAKI session .jsonl file line by line.
type SessionLogParser struct {
	path         string
	fallbackRoot string
	rootID       string
	model        string
	modelProv    string
	projectPath  string
	createdAt    time.Time
	hasCreated   bool
	updatedAt    time.Time
	hasUpdated   bool
	seq          map[string]int
	promptSeq    map[string]int
	tools        map[string]map[string]toolMeta
	lastTS       time.Time
	hasLast      bool
}

// NewSessionLogParser creates a parser for the session file at path.
// path is used only to derive a fallback root session ID (basename
// without the .jsonl suffix) for subagent records seen before header.
func NewSessionLogParser(path string) *SessionLogParser {
	p := &SessionLogParser{
		path:      path,
		seq:       make(map[string]int),
		promptSeq: make(map[string]int),
		tools:     make(map[string]map[string]toolMeta),
	}
	if path != "" {
		base := filepath.Base(path)
		p.fallbackRoot = strings.TrimSuffix(base, ".jsonl")
	}
	return p
}

func (p *SessionLogParser) rootSessionID() string {
	if p.rootID != "" {
		return p.rootID
	}
	return p.fallbackRoot
}

// LastTS returns the last timestamp emitted by this parser (zero time if none).
func (p *SessionLogParser) LastTS() time.Time { return p.lastTS }

// UpdatedAt returns the latest meta.updated_at timestamp seen so far and whether one was seen.
func (p *SessionLogParser) UpdatedAt() (time.Time, bool) { return p.updatedAt, p.hasUpdated }

// nextTS returns the monotonic timestamp for the next emitted event in
// session key: createdAt plus seq steps of 10ms, capped at the meta
// updated_at hint when applicable, and never moving backwards.
func (p *SessionLogParser) nextTS(key string, fallback time.Time) time.Time {
	seqVal := p.seq[key]
	p.seq[key] = seqVal + 1
	base := p.createdAt
	if !p.hasCreated {
		base = fallback.UTC()
	}
	// Use 1ms steps offset by 500us so RFC3339Nano always renders fractional
	// digits (never a bare "...:00Z" string that sorts lexically after
	// "...:00.01Z" in SQLite TEXT comparisons on sessions.first_ts/last_ts).
	ts := base.Add(time.Duration(seqVal)*time.Millisecond + 500*time.Microsecond)
	if p.hasCreated && p.hasUpdated && p.updatedAt.After(p.createdAt) && ts.After(p.updatedAt) {
		ts = p.updatedAt
	}
	if p.hasLast && !ts.After(p.lastTS) {
		ts = p.lastTS.Add(time.Millisecond)
	}
	p.lastTS = ts
	p.hasLast = true
	return ts
}

func unixToTime(v int64) (time.Time, bool) {
	if !(v > 0) {
		return time.Time{}, false
	}
	if v > 1000000000000 {
		sec := v / 1000
		rem := v - sec*1000
		return time.Unix(sec, rem*int64(time.Millisecond)).UTC(), true
	}
	return time.Unix(v, 0).UTC(), true
}

func parseUnixFlex(raw json.RawMessage) (time.Time, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return time.Time{}, false
	}
	var iv int64
	if json.Unmarshal(raw, &iv) == nil {
		return unixToTime(iv)
	}
	var fv float64
	if json.Unmarshal(raw, &fv) == nil {
		return unixToTime(int64(fv))
	}
	var sv string
	if json.Unmarshal(raw, &sv) == nil {
		sv = strings.TrimSpace(sv)
		if n, err := strconv.ParseInt(sv, 10, 64); err == nil {
			return unixToTime(n)
		}
		if t, err := time.Parse(time.RFC3339Nano, sv); err == nil {
			return t.UTC(), true
		}
		if t, err := time.Parse(time.RFC3339, sv); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

type sessionLine struct {
	T         string          `json:"t"`
	ID        string          `json:"id"`
	Model     string          `json:"model"`
	Cwd       string          `json:"cwd"`
	CreatedAt json.RawMessage `json:"created_at"`
	UpdatedAt json.RawMessage `json:"updated_at"`
	Sub       string          `json:"sub"`
	D         *messageRaw     `json:"d"`
}

type messageRaw struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
	Kind    json.RawMessage `json:"kind"`
}

type contentBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	Thinking  string          `json:"thinking"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Tool      string          `json:"tool"`
	Input     map[string]any  `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

// FeedLine parses one MAKI session JSONL line and returns the events it
// carries. Header and meta lines only update parser state; out, frame,
// unknown and malformed lines yield nil.
func (p *SessionLogParser) FeedLine(line []byte, fallback time.Time) []MappedEvent {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	var sl sessionLine
	if json.Unmarshal(trimmed, &sl) != nil {
		return nil
	}
	switch sl.T {
	case "header":
		p.applyHeader(sl)
		return nil
	case "meta":
		p.applyMeta(sl)
		return nil
	case "msg":
		return p.feedMessage(sl.D, "", false, fallback)
	case "sub_msg":
		return p.feedMessage(sl.D, sl.Sub, true, fallback)
	}
	return nil
}

func (p *SessionLogParser) applyHeader(sl sessionLine) {
	if sl.ID != "" {
		p.rootID = sl.ID
	}
	if sl.Cwd != "" {
		p.projectPath = sl.Cwd
	}
	if sl.Model != "" {
		if idx := strings.Index(sl.Model, "/"); idx >= 0 {
			p.modelProv = sl.Model[:idx]
			p.model = sl.Model[idx+1:]
		} else {
			p.model = sl.Model
			p.modelProv = ""
		}
	}
	if t, ok := parseUnixFlex(sl.CreatedAt); ok {
		p.createdAt = t
		p.hasCreated = true
	}
}

func (p *SessionLogParser) applyMeta(sl sessionLine) {
	if t, ok := parseUnixFlex(sl.UpdatedAt); ok {
		p.updatedAt = t
		p.hasUpdated = true
	}
}

func (p *SessionLogParser) synthEventID(parserKey, sessionID, tag, payload string) string {
	sum := sha256.Sum256([]byte(sessionID + "|" + tag + "|" + payload + "|" + strconv.Itoa(p.seq[parserKey])))
	return "maki_" + hex.EncodeToString(sum[:])[:16]
}

func (p *SessionLogParser) feedMessage(d *messageRaw, sub string, isSub bool, fallback time.Time) []MappedEvent {
	if d == nil {
		return nil
	}
	rootID := p.rootSessionID()
	sessionID := rootID
	parentID := ""
	treeID := rootID
	parserKey := rootID
	if isSub {
		subVal := sub
		if subVal == "" {
			subVal = "sub"
		}
		if rootID != "" {
			sessionID = rootID + "/" + subVal
		} else {
			sessionID = subVal
		}
		parentID = rootID
		treeID = rootID
		parserKey = sessionID
	}
	role := strings.ToLower(strings.TrimSpace(d.Role))
	if role == "user" && hasContextUpdateKind(d.Kind) {
		return nil
	}
	blocks := parseContentBlocks(d.Content)
	var events []MappedEvent
	for _, blk := range blocks {
		bt := strings.ToLower(strings.TrimSpace(blk.Type))
		switch bt {
		case "tool_use":
			events = append(events, p.toolUseEvent(blk, sessionID, parentID, treeID, parserKey, fallback))
		case "tool_result":
			events = append(events, p.toolResultEvent(blk, sessionID, parentID, treeID, parserKey, fallback))
		case "text":
			if role == "user" {
				if ev, ok := p.userPromptEvent(blk.Text, sessionID, parentID, treeID, parserKey, fallback); ok {
					events = append(events, ev)
				}
			} else if ev, ok := p.assistantTextEvent(blk.Text, sessionID, parentID, treeID, parserKey, fallback); ok {
				events = append(events, ev)
			}
		}
	}
	return events
}

func (p *SessionLogParser) baseEvent(sessionID, parentID, treeID, parserKey string, fallback time.Time) MappedEvent {
	return MappedEvent{
		SessionID:       sessionID,
		ParentSessionID: parentID,
		SessionTreeID:   treeID,
		Model:           p.model,
		ModelProvider:   p.modelProv,
		ProjectPath:     p.projectPath,
		TS:              p.nextTS(parserKey, fallback),
	}
}

func (p *SessionLogParser) toolUseEvent(blk contentBlock, sessionID, parentID, treeID, parserKey string, fallback time.Time) MappedEvent {
	name := firstNonEmpty(blk.Name, blk.Tool)
	kind, target, mcpSrv, mcpTool, toolInputJSON := MapToolCall(name, blk.Input)
	toolUseID := firstNonEmpty(blk.ID, blk.ToolUseID)
	eventID := ""
	if toolUseID != "" {
		eventID = "maki_" + toolUseID
	} else {
		eventID = p.synthEventID(parserKey, sessionID, "tool_use", name+"|"+toolInputJSON)
	}
	if toolUseID != "" {
		m := p.tools[parserKey]
		if m == nil {
			m = make(map[string]toolMeta)
			p.tools[parserKey] = m
		}
		m[toolUseID] = toolMeta{name: name, kind: kind, target: target, mcpServer: mcpSrv, mcpTool: mcpTool, toolInputJSON: toolInputJSON}
	}
	ev := p.baseEvent(sessionID, parentID, treeID, parserKey, fallback)
	ev.EventID = eventID
	ev.Kind = kind
	ev.Target = target
	ev.MCPServer = mcpSrv
	ev.MCPTool = mcpTool
	ev.ToolInput = toolInputJSON
	ev.Actor = "assistant"
	return ev
}

func (p *SessionLogParser) lookupTool(parserKey, toolUseID string) (toolMeta, bool) {
	if toolUseID == "" {
		return toolMeta{}, false
	}
	if m, ok := p.tools[parserKey]; ok {
		if meta, ok2 := m[toolUseID]; ok2 {
			return meta, true
		}
	}
	for _, m := range p.tools {
		if meta, ok := m[toolUseID]; ok {
			return meta, true
		}
	}
	return toolMeta{}, false
}

func (p *SessionLogParser) toolResultEvent(blk contentBlock, sessionID, parentID, treeID, parserKey string, fallback time.Time) MappedEvent {
	toolUseID := firstNonEmpty(blk.ToolUseID, blk.ID)
	meta, found := p.lookupTool(parserKey, toolUseID)
	kind := "tool.result"
	target := ""
	toolInput := ""
	mcpSrv := ""
	mcpTool := ""
	if found {
		if meta.kind == "command.exec" {
			kind = "command.result"
		}
		target = meta.target
		toolInput = meta.toolInputJSON
		mcpSrv = meta.mcpServer
		mcpTool = meta.mcpTool
	}
	contentText := extractBlockText(blk.Content)
	if contentText == "" && blk.Text != "" {
		contentText = blk.Text
	}
	var exitCode int64
	if blk.IsError {
		exitCode = 1
	}
	eventID := ""
	if toolUseID != "" {
		eventID = "maki_" + toolUseID + "_res"
	} else {
		eventID = p.synthEventID(parserKey, sessionID, "tool_result", contentText)
	}
	ev := p.baseEvent(sessionID, parentID, treeID, parserKey, fallback)
	ev.EventID = eventID
	ev.Kind = kind
	ev.Target = target
	ev.MCPServer = mcpSrv
	ev.MCPTool = mcpTool
	ev.ToolInput = toolInput
	ev.ToolResult = contentText
	ev.Text = contentText
	ev.Actor = "tool"
	ev.IsError = blk.IsError
	ev.ExitCode = exitCode
	return ev
}

func (p *SessionLogParser) userPromptEvent(rawText, sessionID, parentID, treeID, parserKey string, fallback time.Time) (MappedEvent, bool) {
	text := NormalizePromptText(rawText)
	if text == "" {
		return MappedEvent{}, false
	}
	if strings.HasPrefix(text, "\u003ccontext-update>") || strings.HasPrefix(text, "\u003csystem-reminder>") {
		return MappedEvent{}, false
	}
	p.promptSeq[parserKey]++
	ev := p.baseEvent(sessionID, parentID, treeID, parserKey, fallback)
	ev.EventID = DeterministicPromptEventID(sessionID, text, 0)
	ev.Kind = "prompt.user"
	ev.Text = text
	ev.Actor = "user"
	return ev, true
}

func (p *SessionLogParser) assistantTextEvent(rawText, sessionID, parentID, treeID, parserKey string, fallback time.Time) (MappedEvent, bool) {
	text := strings.TrimSpace(rawText)
	if text == "" {
		return MappedEvent{}, false
	}
	if strings.HasPrefix(text, "\u003ccontext-update>") || strings.HasPrefix(text, "\u003csystem-reminder>") {
		return MappedEvent{}, false
	}
	ev := p.baseEvent(sessionID, parentID, treeID, parserKey, fallback)
	ev.EventID = p.synthEventID(parserKey, sessionID, "assistant", text)
	ev.Kind = "message.assistant"
	ev.Text = text
	ev.Actor = "assistant"
	return ev, true
}

func hasContextUpdateKind(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) == nil {
		_, ok := m["context_update"]
		return ok
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s == "context_update"
	}
	return false
}

func parseContentBlocks(raw json.RawMessage) []contentBlock {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return nil
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return []contentBlock{{Type: "text", Text: s}}
	}
	var blocks []contentBlock
	if json.Unmarshal(trimmed, &blocks) == nil {
		return blocks
	}
	var single contentBlock
	if json.Unmarshal(trimmed, &single) == nil {
		return []contentBlock{single}
	}
	return nil
}

func extractBlockText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return s
	}
	var arr []contentBlock
	if json.Unmarshal(trimmed, &arr) == nil {
		var sb strings.Builder
		for _, b := range arr {
			if b.Text != "" {
				sb.WriteString(b.Text)
			} else if len(b.Content) > 0 {
				sb.WriteString(extractBlockText(b.Content))
			}
		}
		return sb.String()
	}
	var single contentBlock
	if json.Unmarshal(trimmed, &single) == nil {
		if single.Text != "" {
			return single.Text
		}
		return extractBlockText(single.Content)
	}
	return ""
}
