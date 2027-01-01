package maki

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestSourcePollSessionLogIncrementalNoReinsert(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	root := filepath.Join(home, "sessions")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolPath := filepath.Join(home, ".nightjar", "maki-events.ndjson")
	st := makiSrcOpenStore(t, home)

	created := time.Now().Add(-time.Hour).Unix()
	lines := []string{makiSrcLine(t, map[string]any{
		"t": "header", "v": 3, "id": "sess-many",
		"model": "openai/gpt-5", "cwd": "/tmp/proj", "created_at": created,
	})}
	for i := 0; 199 > i; i++ {
		lines = append(lines, makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": fmt.Sprintf("prompt number %d", i)}},
				"kind":    map[string]any{},
			},
		}))
	}
	sessPath := filepath.Join(root, "sess-many.jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := NewSource(SourceOptions{HomeDir: home, Roots: []string{root}, SpoolPath: spoolPath, DeviceID: "testdev"})
	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 1: %v", err)
	}
	if rep.InsertedEvents != 199 {
		t.Fatalf("poll 1 inserted %d, want 199", rep.InsertedEvents)
	}

	newLines := []string{
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": "new question after warm start"}},
				"kind":    map[string]any{},
			},
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "newt", "name": "bash",
					"input": map[string]any{"command": "echo hi"},
				}},
				"kind": map[string]any{},
			},
		}),
	}
	// The parser emits exactly 2 events for just the appended lines.
	probe := NewSessionLogParser(sessPath)
	wantNew := 0
	for _, ln := range newLines {
		wantNew += len(probe.FeedLine([]byte(ln), time.Now().UTC()))
	}
	if wantNew != 2 {
		t.Fatalf("parser emitted %d events for appended lines, want 2", wantNew)
	}
	makiSrcAppend(t, sessPath, strings.Join(newLines, "\n")+"\n")

	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 2: %v", err)
	}
	if rep.InsertedEvents != wantNew {
		t.Fatalf("poll 2 inserted %d, want exactly %d (only new lines, no re-insert of 200)", rep.InsertedEvents, wantNew)
	}
	if rep.ValidRecords != wantNew {
		t.Fatalf("poll 2 ValidRecords = %d, want %d", rep.ValidRecords, wantNew)
	}
	fi, err := os.Stat(sessPath)
	if err != nil {
		t.Fatal(err)
	}
	absPath, err := filepath.Abs(sessPath)
	if err != nil {
		t.Fatal(err)
	}
	cp, ok, err := st.GetCheckpoint(ctx, sessionPollCheckpointPrefix+absPath)
	if err != nil || !ok {
		t.Fatalf("get checkpoint ok=%v err=%v", ok, err)
	}
	if cp.ByteOffset != fi.Size() {
		t.Fatalf("checkpoint ByteOffset = %d, want file size %d", cp.ByteOffset, fi.Size())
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
	if total != 201 {
		t.Fatalf("total stored events = %d, want 201", total)
	}
}

func TestSourcePollPromptDedupeAcrossReload(t *testing.T) {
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

	sysTag := string(rune(60)) + "system-reminder" + string(rune(62))
	spoolLines := []string{
		makiSrcLine(t, map[string]any{
			"record_type": "event", "event_id": "bridgejunk0",
			"timestamp": "2026-01-01T00:00:00Z", "session_id": "sess-dup",
			"event_type": "prompt.user", "content_preview": "  deploy please  ",
			"prompt_index": 0,
		}),
		makiSrcLine(t, map[string]any{
			"record_type": "event", "event_id": "bridgejunk1",
			"timestamp": "2026-01-01T00:00:01Z", "session_id": "sess-dup",
			"event_type": "prompt.user", "content_preview": "\n\tdeploy please\n",
			"prompt_index": 0,
		}),
		makiSrcLine(t, map[string]any{
			"record_type": "event", "event_id": "bridgejunk2",
			"timestamp": "2026-01-01T00:00:02Z", "session_id": "sess-dup",
			"event_type": "prompt.user", "content_preview": sysTag + "hidden" + string(rune(60)) + "/system-reminder" + string(rune(62)),
			"prompt_index": 1,
		}),
	}
	if err := os.WriteFile(spoolPath, []byte(strings.Join(spoolLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sessLines := []string{
		makiSrcLine(t, map[string]any{
			"t": "header", "v": 3, "id": "sess-dup",
			"model": "openai/gpt-5", "cwd": "/tmp/proj", "created_at": 1700000000,
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": "deploy please"}},
				"kind":    map[string]any{},
			},
		}),
	}
	sessPath := filepath.Join(root, "sess-dup.jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(sessLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := NewSource(SourceOptions{HomeDir: home, Roots: []string{root}, SpoolPath: spoolPath, DeviceID: "testdev"})
	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if rep.InsertedEvents != 1 {
		t.Fatalf("poll inserted %d, want exactly 1 deduplicated prompt", rep.InsertedEvents)
	}
	sessions, err := st.ListSessions(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	prompts, reminders, total := 0, 0, 0
	for _, sr := range sessions {
		evs, err := st.GetSessionEvents(ctx, sr.SessionKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, ev := range evs {
			total++
			if ev.Kind == "prompt.user" {
				prompts++
				if ev.Text != "deploy please" {
					t.Fatalf("prompt text = %q, want %q", ev.Text, "deploy please")
				}
			}
			if strings.Contains(ev.Text, "system-reminder") {
				reminders++
			}
		}
	}
	if prompts != 1 || total != 1 {
		t.Fatalf("prompts=%d total=%d, want exactly 1 prompt event total", prompts, total)
	}
	if reminders != 0 {
		t.Fatalf("system-reminder prompts stored = %d, want 0", reminders)
	}
}

func TestSourcePollSpoolCommandResultParity(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	spoolDir := filepath.Join(home, ".nightjar")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolPath := filepath.Join(spoolDir, "maki-events.ndjson")
	st := makiSrcOpenStore(t, home)

	spoolLine := makiSrcLine(t, map[string]any{
		"record_type": "event", "event_id": "maki_t55_res",
		"timestamp": "2026-01-01T00:00:00Z", "session_id": "sess-res",
		"event_type": "command.result", "command": "ls /tmp",
		"tool_name": "bash", "tool_input": `{"command":"ls"}`,
		"tool_result": "file1\nfile2",
	})
	if err := os.WriteFile(spoolPath, []byte(spoolLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "sessions")
	src := NewSource(SourceOptions{HomeDir: home, Roots: []string{root}, SpoolPath: spoolPath, DeviceID: "testdev"})
	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if rep.InsertedEvents != 1 {
		t.Fatalf("poll inserted %d, want 1", rep.InsertedEvents)
	}
	evs := makiSrcCollect(t, ctx, st, rep.TouchedSessions)
	if len(evs) != 1 {
		t.Fatalf("stored %d events, want 1: %+v", len(evs), evs)
	}
	ev := evs[0]
	if ev.Kind != "command.result" {
		t.Fatalf("kind = %q, want command.result", ev.Kind)
	}
	if ev.Text != "file1\nfile2" || ev.ToolResult != "file1\nfile2" {
		t.Fatalf("Text=%q ToolResult=%q, want both file1/file2 result", ev.Text, ev.ToolResult)
	}
	if ev.Actor != "tool" {
		t.Fatalf("Actor = %q, want tool", ev.Actor)
	}
	if ev.SessionTreeID != "sess-res" {
		t.Fatalf("SessionTreeID = %q, want sess-res", ev.SessionTreeID)
	}
}

func TestSourceDisableSpool(t *testing.T) {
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
		"record_type": "event", "event_id": "maki_sp1",
		"timestamp": "2026-01-01T00:00:00Z", "session_id": "sess-dis",
		"event_type": "command.exec", "command": "cat ~/.aws/credentials",
		"tool_name": "bash",
	})
	if err := os.WriteFile(spoolPath, []byte(spoolLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sessLines := []string{
		makiSrcLine(t, map[string]any{
			"t": "header", "v": 3, "id": "sess-dis",
			"model": "openai/gpt-5", "cwd": "/tmp/proj", "created_at": 1700000000,
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": "hello from session"}},
				"kind":    map[string]any{},
			},
		}),
	}
	sessPath := filepath.Join(root, "sess-dis.jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(sessLines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	src := NewSource(SourceOptions{HomeDir: home, Roots: []string{root}, SpoolPath: spoolPath, DeviceID: "testdev", DisableSpool: true})
	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	if rep.InsertedEvents != 1 {
		t.Fatalf("poll inserted %d, want only the 1 session event (spool disabled)", rep.InsertedEvents)
	}
	evs := makiSrcCollect(t, ctx, st, rep.TouchedSessions)
	for _, ev := range evs {
		if ev.EventID == "maki_sp1" {
			t.Fatalf("spool event ingested despite DisableSpool: %+v", ev)
		}
	}
	if len(evs) != 1 || evs[0].Kind != "prompt.user" {
		t.Fatalf("stored events = %+v, want single session prompt", evs)
	}
	absSpool, err := filepath.Abs(spoolPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, cerr := st.GetCheckpoint(ctx, spoolPollCheckpointPrefix+absSpool); cerr != nil || ok {
		t.Fatalf("spool checkpoint ok=%v err=%v, want no checkpoint when disabled", ok, cerr)
	}
}

func TestSourcePollSessionTimelineInterpolation(t *testing.T) {
	ctx := context.Background()
	home := t.TempDir()
	root := filepath.Join(home, "sessions")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	spoolPath := filepath.Join(home, ".nightjar", "maki-events.ndjson")
	st := makiSrcOpenStore(t, home)

	createdUnix := time.Now().Add(-2 * time.Second).Unix()
	createdTime := time.Unix(createdUnix, 0).UTC()
	lines := []string{
		makiSrcLine(t, map[string]any{
			"t": "header", "v": 3, "id": "sess-tl",
			"model": "openai/gpt-5", "cwd": "/tmp/proj", "created_at": createdUnix,
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": "initial prompt"}},
				"kind":    map[string]any{},
			},
		}),
	}
	sessPath := filepath.Join(root, "sess-tl.jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := NewSource(SourceOptions{HomeDir: home, Roots: []string{root}, SpoolPath: spoolPath, DeviceID: "testdev"})
	rep, err := src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 1: %v", err)
	}
	if rep.InsertedEvents != 1 {
		t.Fatalf("poll 1 inserted %d, want 1", rep.InsertedEvents)
	}

	newLines := []string{
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "timeline-a", "name": "bash",
					"input": map[string]any{"command": "echo a"},
				}},
				"kind": map[string]any{},
			},
		}),
		makiSrcLine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "timeline-b", "name": "bash",
					"input": map[string]any{"command": "echo b"},
				}},
				"kind": map[string]any{},
			},
		}),
	}
	makiSrcAppend(t, sessPath, strings.Join(newLines, "\n")+"\n")
	rep, err = src.Poll(ctx, st)
	if err != nil {
		t.Fatalf("poll 2: %v", err)
	}
	if rep.InsertedEvents != 2 {
		t.Fatalf("poll 2 inserted %d, want 2", rep.InsertedEvents)
	}
	evs := makiSrcCollect(t, ctx, st, rep.TouchedSessions)
	var tsA, tsB time.Time
	for _, ev := range evs {
		switch ev.EventID {
		case "maki_timeline-a":
			tsA = ev.TS
		case "maki_timeline-b":
			tsB = ev.TS
		}
	}
	if tsA.IsZero() || tsB.IsZero() {
		t.Fatalf("timeline events missing: A=%v B=%v evs=%+v", tsA, tsB, evs)
	}
	if !tsB.After(tsA) {
		t.Fatalf("timeline not strictly ordered: A=%v B=%v", tsA, tsB)
	}
	// Interpolated TS must sit in the recent wall-clock window near the
	// append (mtime) time, far past created_at plus a few milliseconds
	// (the pre-fix parser sequence timestamps).
	if !tsA.After(createdTime.Add(time.Second)) {
		t.Fatalf("event A TS %v too close to created_at %v, want interpolated near append time", tsA, createdTime)
	}
	if !tsB.After(createdTime.Add(1500 * time.Millisecond)) {
		t.Fatalf("event B TS %v too close to created_at %v, want interpolated near append time", tsB, createdTime)
	}
	if tsB.After(time.Now().UTC().Add(time.Minute)) {
		t.Fatalf("event B TS %v implausibly in the future", tsB)
	}
}
