package maki

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func makiSrcLine(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func makiSrcOpenStore(t *testing.T, home string) store.Store {
	t.Helper()
	st, err := store.OpenSQLite(filepath.Join(home, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makiSrcCollect(t *testing.T, ctx context.Context, st store.Store, keys []string) []normalize.AgentEvent {
	t.Helper()
	var out []normalize.AgentEvent
	for _, k := range keys {
		evs, err := st.GetSessionEvents(ctx, k)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, evs...)
	}
	return out
}

func makiSrcAppend(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSourcePollSessionLogFastSkipAndPartialLine(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	root := filepath.Join(home, "sessions")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolPath := filepath.Join(home, ".nightjar", "maki-events.ndjson")
	st := makiSrcOpenStore(t, home)

	// Byte 60 is the less-than sign; build the synthetic context tag at
	// runtime so this fixture never contains the raw markup byte pair.
	ctxTag := string(rune(60)) + "context-update" + string(rune(62))
	lines := []string{
		makiSrcLine(t, map[string]any{
			"t": "header", "v": 3, "id": "sess-1",
			"model": "openai/gpt-5", "cwd": "/tmp/proj", "created_at": 1700000000,
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": ctxTag + " synthetic context"}},
				"kind":    map[string]any{"context_update": map[string]any{}},
			},
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": "please cat the credentials file"}},
				"kind":    map[string]any{},
			},
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "t1", "name": "bash",
					"input": map[string]any{"command": "cat ~/.aws/credentials"},
				}},
				"kind": map[string]any{},
			},
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "user",
				"content": []any{map[string]any{
					"type": "tool_result", "tool_use_id": "t1",
					"content": "AKIAIOSFODNN7EXAMPLE", "is_error": false,
				}},
				"kind": map[string]any{},
			},
		}),
		makiSrcLine(t, map[string]any{
			"t": "sub_msg", "sub": "sub-1",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "t2", "name": "read",
					"input": map[string]any{"path": "/tmp/secret.txt"},
				}},
				"kind": map[string]any{},
			},
		}),
	}
	sessPath := filepath.Join(root, "sess1.jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := NewSource(SourceOptions{
		HomeDir:   home,
		Roots:     []string{root},
		SpoolPath: spoolPath,
		DeviceID:  "testdev",
	})

	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 1: %v", err)
	}
	if rep.InsertedEvents == 0 {
		t.Fatalf("poll 1 inserted nothing: %+v", rep)
	}
	if len(rep.TouchedSessions) == 0 {
		t.Fatalf("poll 1 touched no sessions: %+v", rep)
	}
	evs := makiSrcCollect(t, ctx, st, rep.TouchedSessions)
	if len(evs) == 0 {
		t.Fatal("poll 1 stored no events")
	}
	sawPrompt, sawCreds := false, false
	for _, ev := range evs {
		if ev.Agent != "maki" {
			t.Fatalf("event agent = %q, want maki (event %s)", ev.Agent, ev.EventID)
		}
		if strings.Contains(ev.Text, "context-update") || strings.Contains(ev.Target, "context-update") {
			t.Fatalf("context-update leaked as event: %+v", ev)
		}
		if strings.Contains(ev.Text, "please cat") {
			sawPrompt = true
		}
		if strings.Contains(ev.Target, ".aws/credentials") || strings.Contains(ev.ToolInput, ".aws/credentials") {
			sawCreds = true
		}
	}
	if !sawPrompt {
		t.Fatalf("user prompt not ingested: %+v", evs)
	}
	if !sawCreds {
		t.Fatalf("bash tool call not ingested: %+v", evs)
	}

	// Immediate re-poll: fast-skip must report nothing new.
	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 2: %v", err)
	}
	if rep.InsertedEvents != 0 || len(rep.TouchedSessions) != 0 {
		t.Fatalf("poll 2 = %+v, want 0 inserted and no touched sessions", rep)
	}

	// A prompt line without a trailing newline is not consumed yet.
	second := makiSrcLine(t, map[string]any{
		"t": "msg",
		"d": map[string]any{
			"role":    "user",
			"content": []any{map[string]any{"type": "text", "text": "second prompt please"}},
			"kind":    map[string]any{},
		},
	})
	makiSrcAppend(t, sessPath, second)
	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 3 (partial line): %v", err)
	}
	if rep.InsertedEvents != 0 {
		t.Fatalf("poll 3 inserted %d from a partial line, want 0", rep.InsertedEvents)
	}

	// Completing the line ingests the new prompt exactly once.
	makiSrcAppend(t, sessPath, "\n")
	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 4 (completed line): %v", err)
	}
	if rep.InsertedEvents != 1 {
		t.Fatalf("poll 4 inserted %d, want exactly 1", rep.InsertedEvents)
	}
	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 5: %v", err)
	}
	if rep.InsertedEvents != 0 || len(rep.TouchedSessions) != 0 {
		t.Fatalf("poll 5 = %+v, want 0 inserted and no touched sessions", rep)
	}
}

func TestSourcePollSpoolDeduplicatesAgainstSessionLog(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	root := filepath.Join(home, "sessions")
	spoolDir := filepath.Join(home, ".nightjar")
	for _, d := range []string{root, spoolDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	spoolPath := filepath.Join(spoolDir, "maki-events.ndjson")
	st := makiSrcOpenStore(t, home)

	spoolLine := makiSrcLine(t, map[string]any{
		"record_type":    "event",
		"event_id":       "maki_t99",
		"timestamp":      "2026-01-01T00:00:00Z",
		"session_id":     "sess-9",
		"event_type":     "command.exec",
		"command":        "cat ~/.aws/credentials",
		"tool_name":      "bash",
		"tool_input":     `{"command":"cat ~/.aws/credentials"}`,
		"model":          "gpt-5",
		"model_provider": "openai",
		"project_path":   "/tmp/proj",
	})
	if err := os.WriteFile(spoolPath, []byte(spoolLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := NewSource(SourceOptions{
		HomeDir:   home,
		Roots:     []string{root},
		SpoolPath: spoolPath,
		DeviceID:  "testdev",
	})

	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("spool poll: %v", err)
	}
	if rep.InsertedEvents != 1 {
		t.Fatalf("spool poll inserted %d, want 1", rep.InsertedEvents)
	}
	if len(rep.TouchedSessions) == 0 {
		t.Fatal("spool poll touched no session")
	}

	// The matching at-rest session entry for the same tool call (id t99)
	// must dedupe against the live spool row, not insert a second time.
	sessLines := []string{
		makiSrcLine(t, map[string]any{
			"t": "header", "v": 3, "id": "sess-9",
			"model": "openai/gpt-5", "cwd": "/tmp/proj", "created_at": 1700000000,
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "t99", "name": "bash",
					"input": map[string]any{"command": "cat ~/.aws/credentials"},
				}},
				"kind": map[string]any{},
			},
		}),
	}
	sessPath := filepath.Join(root, "sess9.jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(sessLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("session poll: %v", err)
	}
	if rep.InsertedEvents != 0 {
		t.Fatalf("session poll inserted %d, want 0 (dedupe against spool)", rep.InsertedEvents)
	}
	if len(rep.TouchedSessions) != 0 {
		t.Fatalf("session poll touched %v, want none", rep.TouchedSessions)
	}

	sessions, err := st.ListSessions(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, sr := range sessions {
		evs, err := st.GetSessionEvents(ctx, sr.SessionKey)
		if err != nil {
			t.Fatal(err)
		}
		total += len(evs)
	}
	if total != 1 {
		t.Fatalf("total stored events = %d, want exactly 1", total)
	}
}
