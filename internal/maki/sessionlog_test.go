package maki

import (
	"strings"
	"testing"
	"time"
)

const testRootID = "11111111-1111-1111-1111-111111111111"

func testFallback() time.Time { return time.Unix(1760000000, 0).UTC() }

func feedAll(p *SessionLogParser, lines []string, fallback time.Time) []MappedEvent {
	var out []MappedEvent
	for _, l := range lines {
		out = append(out, p.FeedLine([]byte(l), fallback)...)
	}
	return out
}

func byEventID(events []MappedEvent) map[string]MappedEvent {
	m := make(map[string]MappedEvent, len(events))
	for _, ev := range events {
		m[ev.EventID] = ev
	}
	return m
}

func sampleLines() []string {
	return []string{
		`{"t":"header","v":3,"id":"11111111-1111-1111-1111-111111111111","model":"anthropic/claude-sonnet-4-5","cwd":"/abs/project","created_at":1760000000}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"text","text":"List files please"}],"kind":{}}}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"text","text":"hidden context prompt"}],"kind":{"context_update":{"foo":1}}}}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"text","text":"\u003ccontext-update>{\"x\":1}\u003c/context-update>"}],"kind":{}}}`,
		`{"t":"msg","d":{"role":"assistant","content":[{"type":"text","text":"Running ls"},{"type":"tool_use","id":"t1","name":"bash","input":{"command":"ls -la"}}],"kind":{}}}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"file.txt\n","is_error":false}]}}`,
		`{"t":"sub_msg","sub":"sub-1","d":{"role":"assistant","content":[{"type":"tool_use","id":"ts1","name":"read","input":{"path":"/abs/project/go.mod"}}]}}`,
		`{"t":"sub_msg","sub":"sub-1","d":{"role":"user","content":[{"type":"tool_result","tool_use_id":"ts1","content":"module example","is_error":true}]}}`,
		`{"t":"meta","title":"t","updated_at":1760000123,"subagents":[{"tool_use_id":"x","name":"task"}]}`,
		`{"t":"out","d":"ignored"}`,
		`{"t":"frame","d":"ignored"}`,
		`{not json`,
		`{"t":"mystery","d":{}}`,
	}
}

func TestSessionLogParserSample(t *testing.T) {
	events := feedAll(NewSessionLogParser("/tmp/sessions/x.jsonl"), sampleLines(), testFallback())
	m := byEventID(events)

	promptID := DeterministicPromptEventID(testRootID, "List files please", 0)
	prompt, ok := m[promptID]
	if !ok {
		t.Fatalf("prompt event %q missing; events = %+v", promptID, events)
	}
	if prompt.Kind != "prompt.user" || prompt.Text != "List files please" || prompt.Actor != "user" {
		t.Errorf("prompt = %+v", prompt)
	}
	if prompt.SessionID != testRootID || prompt.ParentSessionID != "" || prompt.SessionTreeID != testRootID {
		t.Errorf("prompt session fields = %q/%q/%q", prompt.SessionID, prompt.ParentSessionID, prompt.SessionTreeID)
	}
	if prompt.Model != "claude-sonnet-4-5" || prompt.ModelProvider != "anthropic" || prompt.ProjectPath != "/abs/project" {
		t.Errorf("prompt model/project = %q/%q/%q", prompt.Model, prompt.ModelProvider, prompt.ProjectPath)
	}
	if want := testFallback().Add(500 * time.Microsecond); !prompt.TS.Equal(want) {
		t.Errorf("prompt TS = %v, want %v", prompt.TS, want)
	}

	promptCount := 0
	for _, ev := range events {
		if ev.Kind == "prompt.user" {
			promptCount++
		}
		if strings.Contains(ev.Text, "\u003ccontext-update>") || ev.Text == "hidden context prompt" {
			t.Errorf("context update leaked as event: %+v", ev)
		}
	}
	if promptCount != 1 {
		t.Errorf("prompt count = %d, want 1", promptCount)
	}

	bash, ok := m["maki_t1"]
	if !ok {
		t.Fatalf("bash tool_use event maki_t1 missing; events = %+v", events)
	}
	if bash.Kind != "command.exec" || bash.Target != "ls -la" {
		t.Errorf("bash tool_use = %+v", bash)
	}
	if !strings.Contains(bash.ToolInput, "ls -la") {
		t.Errorf("bash ToolInput = %q, want containing command", bash.ToolInput)
	}

	res, ok := m["maki_t1_res"]
	if !ok {
		t.Fatalf("bash tool_result event maki_t1_res missing; events = %+v", events)
	}
	if res.Kind != "command.result" || res.Target != "ls -la" || res.ToolResult != "file.txt\n" || res.IsError || res.ExitCode != 0 {
		t.Errorf("bash result = %+v", res)
	}

	sub, ok := m["maki_ts1"]
	if !ok {
		t.Fatalf("sub tool_use event maki_ts1 missing; events = %+v", events)
	}
	if sub.SessionID != testRootID+"/sub-1" || sub.ParentSessionID != testRootID || sub.SessionTreeID != testRootID {
		t.Errorf("sub session fields = %q/%q/%q", sub.SessionID, sub.ParentSessionID, sub.SessionTreeID)
	}
	if sub.Kind != "file.read" || sub.Target != "/abs/project/go.mod" {
		t.Errorf("sub tool_use = %+v", sub)
	}

	subRes, ok := m["maki_ts1_res"]
	if !ok {
		t.Fatalf("sub tool_result maki_ts1_res missing; events = %+v", events)
	}
	if subRes.Kind != "tool.result" || subRes.Target != "/abs/project/go.mod" || !subRes.IsError || subRes.ExitCode != 1 || subRes.ToolResult != "module example" {
		t.Errorf("sub result = %+v", subRes)
	}

	foundAssistant := false
	for _, ev := range events {
		if ev.Kind == "message.assistant" && ev.Text == "Running ls" {
			foundAssistant = true
		}
	}
	if !foundAssistant {
		t.Errorf("assistant text event missing; events = %+v", events)
	}

	for i, ev := range events {
		if i > 0 && events[i-1].TS.After(ev.TS) {
			t.Errorf("timestamps went backwards at %d: %v after %v", i, ev.TS, events[i-1].TS)
		}
	}
}

func TestSessionLogParserDeterministic(t *testing.T) {
	a := feedAll(NewSessionLogParser("/tmp/sessions/x.jsonl"), sampleLines(), testFallback())
	b := feedAll(NewSessionLogParser("/tmp/sessions/x.jsonl"), sampleLines(), testFallback())
	if len(a) != len(b) {
		t.Fatalf("reparse lengths %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].EventID != b[i].EventID || a[i].Kind != b[i].Kind || !a[i].TS.Equal(b[i].TS) {
			t.Errorf("event %d differs on reparse: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestSessionLogParserSkipsNonEvents(t *testing.T) {
	lines := []string{
		``,
		`{partial`,
		`{"t":"out","d":{}}`,
		`{"t":"frame","d":{}}`,
		`{"t":"meta","title":"x","updated_at":1760000123}`,
		`{"t":"unknown"}`,
		`{"no_t":true}`,
	}
	for _, l := range lines {
		p := NewSessionLogParser("/tmp/sessions/x.jsonl")
		if got := p.FeedLine([]byte(l), testFallback()); len(got) != 0 {
			t.Errorf("line %q produced %d events, want 0", l, len(got))
		}
	}
}

func TestSessionLogParserLegacyStringAndArrayResult(t *testing.T) {
	lines := []string{
		`{"t":"header","v":2,"id":"sess-ms","model":"openai/gpt-x","cwd":"/p","created_at":1760000000000}`,
		`{"t":"msg","d":{"role":"user","content":"hello legacy"}}`,
		`{"t":"msg","d":{"role":"assistant","content":[{"type":"tool_use","id":"a1","name":"read","input":{"path":"/p/f.txt"}}]}}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"tool_result","tool_use_id":"a1","content":[{"type":"text","text":"part1"},{"type":"text","text":"part2"}],"is_error":false}]}}`,
	}
	events := feedAll(NewSessionLogParser("/tmp/sessions/y.jsonl"), lines, testFallback())
	m := byEventID(events)

	promptID := DeterministicPromptEventID("sess-ms", "hello legacy", 0)
	prompt, ok := m[promptID]
	if !ok {
		t.Fatalf("legacy string prompt %q missing; events = %+v", promptID, events)
	}
	if prompt.Kind != "prompt.user" || prompt.Model != "gpt-x" || prompt.ModelProvider != "openai" {
		t.Errorf("legacy prompt = %+v", prompt)
	}
	if want := time.Unix(1760000000, 0).UTC().Add(500 * time.Microsecond); !prompt.TS.Equal(want) {
		t.Errorf("ms created_at parsed to %v, want %v", prompt.TS, want)
	}

	res, ok := m["maki_a1_res"]
	if !ok {
		t.Fatalf("array-content result maki_a1_res missing; events = %+v", events)
	}
	if res.ToolResult != "part1part2" || res.Kind != "tool.result" || res.Target != "/p/f.txt" {
		t.Errorf("array result = %+v", res)
	}
}

func TestSessionLogParserSubBeforeHeader(t *testing.T) {
	fallback := time.Unix(1700000000, 0).UTC()
	p := NewSessionLogParser("/tmp/sessions/abc-123.jsonl")
	line := `{"t":"sub_msg","sub":"subx","d":{"role":"assistant","content":[{"type":"tool_use","id":"u1","name":"list","input":{"path":"/tmp"}}]}}`
	events := p.FeedLine([]byte(line), fallback)
	if len(events) != 1 {
		t.Fatalf("events = %+v, want 1", events)
	}
	ev := events[0]
	if ev.SessionID != "abc-123/subx" || ev.ParentSessionID != "abc-123" || ev.SessionTreeID != "abc-123" {
		t.Errorf("fallback session fields = %q/%q/%q", ev.SessionID, ev.ParentSessionID, ev.SessionTreeID)
	}
	if want := fallback.Add(500 * time.Microsecond); !ev.TS.Equal(want) {
		t.Errorf("TS = %v, want %v", ev.TS, want)
	}
}

func TestSessionLogParserSystemReminderSkippedAndGetters(t *testing.T) {
	p := NewSessionLogParser("/tmp/sessions/x.jsonl")
	fallback := time.Unix(1700000000, 0).UTC()
	if !p.LastTS().IsZero() {
		t.Errorf("LastTS before any event = %v, want zero", p.LastTS())
	}
	if ts, ok := p.UpdatedAt(); ok || !ts.IsZero() {
		t.Errorf("UpdatedAt before meta = %v, %v, want zero, false", ts, ok)
	}
	lines := []string{
		`{"t":"header","v":3,"id":"11111111-1111-1111-1111-111111111111","model":"anthropic/claude-sonnet-4-5","cwd":"/abs/project","created_at":1760000000}`,
		`{"t":"meta","title":"t","updated_at":1760000123}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"text","text":"\u003csystem-reminder>ignored reminder\u003c/system-reminder>"}],"kind":{}}}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"text","text":"\u003ccontext-update>ignored context\u003c/context-update>"}],"kind":{}}}`,
		`{"t":"msg","d":{"role":"user","content":[{"type":"text","text":"  real prompt  "}],"kind":{}}}`,
	}
	events := feedAll(p, lines, fallback)
	if len(events) != 1 {
		t.Fatalf("events = %+v, want only the real prompt", events)
	}
	ev := events[0]
	if ev.Kind != "prompt.user" || ev.Text != "real prompt" {
		t.Errorf("prompt = %+v, want normalized real prompt", ev)
	}
	wantTS := time.Unix(1760000000, 0).UTC().Add(500 * time.Microsecond)
	if !ev.TS.Equal(wantTS) {
		t.Errorf("prompt TS = %v, want %v (skipped prompts must not advance seq)", ev.TS, wantTS)
	}
	if !p.LastTS().Equal(wantTS) {
		t.Errorf("LastTS = %v, want %v", p.LastTS(), wantTS)
	}
	wantUpdated := time.Unix(1760000123, 0).UTC()
	if ts, ok := p.UpdatedAt(); !ok || !ts.Equal(wantUpdated) {
		t.Errorf("UpdatedAt = %v, %v, want %v, true", ts, ok, wantUpdated)
	}
}
