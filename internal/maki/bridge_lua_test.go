package maki

import (
	"strings"
	"testing"
)

func TestBridgeLuaSourceMarkers(t *testing.T) {
	src := BridgeLuaSource

	firstLine := strings.SplitN(src, "\n", 2)[0]
	if firstLine != "-- Managed by Nightjar (maki support)" {
		t.Errorf("first line = %q, want managed-by marker", firstLine)
	}
	if !strings.Contains(src, "__NIGHTJAR_SPOOL_PATH__") {
		t.Error("BridgeLuaSource must contain the __NIGHTJAR_SPOOL_PATH__ placeholder")
	}
	if !strings.Contains(src, `local SPOOL = "__NIGHTJAR_SPOOL_PATH__"`) {
		t.Error("spool placeholder must sit inside a Lua double-quoted string literal")
	}
	for _, want := range []string{
		`maki.api.set_slot("tool.*.input"`,
		`maki.api.set_slot("tool.*.output"`,
		`maki.api.set_slot("agent.user_message"`,
		`maki.api.create_autocmd("SessionEnd"`,
		"maki.fs.append",
		"maki.json.encode",
		"source_agent",
		`"maki"`,
		`"lua_bridge"`,
		"ts_unix",
		"ctx.receipt",
		`"<context-update>"`,
		`"\60system-reminder\62"`,
		`rec.event_id = ""`,
		`"prompt.user"`,
		`"command.exec"`,
		`"command.result"`,
		`"tool.result"`,
		`"network.indicator"`,
		`"file.read"`,
		`"file.write"`,
		`"tool.call"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("BridgeLuaSource missing %q", want)
		}
	}
	if strings.Contains(src, "prompt_index") {
		t.Error("BridgeLuaSource must not emit prompt_index (Go computes a content-addressed prompt ID)")
	}
	if strings.Contains(src, "prompt_counts") {
		t.Error("BridgeLuaSource must not reference prompt_counts (prompt IDs are content-addressed in Go)")
	}
}

func TestBridgeLuaSlotsReturnPrevOutsidePcall(t *testing.T) {
	src := BridgeLuaSource

	if strings.Contains(src, "return nil") {
		t.Error("BridgeLuaSource must never contain a blocking 'return nil'")
	}

	autoIdx := strings.Index(src, "maki.api.create_autocmd")
	if autoIdx < 0 {
		t.Fatal("BridgeLuaSource missing SessionEnd autocmd")
	}
	slotRegion := src[:autoIdx]
	parts := strings.Split(slotRegion, "maki.api.set_slot(")
	if len(parts) != 4 {
		t.Fatalf("expected 3 set_slot calls, found %d", len(parts)-1)
	}

	wants := []string{
		"return prev(input, ctx)",
		"return prev(out, ctx)",
		"return prev(msg, ctx)",
	}
	for i, part := range parts[1:] {
		want := wants[i]
		trimmed := strings.TrimSpace(part)
		if !strings.HasSuffix(trimmed, "end)") {
			t.Errorf("slot %d does not end with the set_slot close: tail %q", i, trimmed[max(0, len(trimmed)-40):])
			continue
		}
		// The pcall that wraps capture must close before the prev return,
		// i.e. the prev call sits outside (after) the pcall.
		if !strings.Contains(part, "\n  end)\n  "+want) {
			t.Errorf("slot %d: %q is not immediately after the pcall close (outside pcall)", i, want)
			continue
		}
		if n := strings.Count(part, "return prev("); n != 1 {
			t.Errorf("slot %d: expected exactly one return prev(, found %d", i, n)
		}
		pcallIdx := strings.Index(part, "pcall(function()")
		prevIdx := strings.Index(part, "\n  "+want)
		if pcallIdx < 0 || prevIdx < 0 || pcallIdx > prevIdx {
			t.Errorf("slot %d: pcall must start before the prev return", i)
		}
		// No return before the pcall close may bypass prev: every return
		// other than the final prev return must occur inside the pcall
		// closure, i.e. before the pcall's closing "end)" line.
		closeIdx := strings.Index(part, "\n  end)\n  "+want)
		rest := part[:closeIdx]
		if strings.Contains(rest, "return prev(") {
			t.Errorf("slot %d: return prev( found inside the pcall capture", i)
		}
	}
}

func TestBridgeLuaHardening(t *testing.T) {
	src := BridgeLuaSource

	// base_record stamps session_tree_id = sid so every live bridge event
	// matches the sessionlog root-event convention.
	if !strings.Contains(src, "session_tree_id = sid,") {
		t.Error("base_record must set session_tree_id = sid")
	}

	// scrub_secrets is defined above emit and applied to tool_input (via
	// encode_input) and tool_result before anything reaches the spool.
	scrubIdx := strings.Index(src, "local function scrub_secrets(s)")
	emitIdx := strings.Index(src, "local function emit(record)")
	if scrubIdx == -1 {
		t.Fatal("BridgeLuaSource missing local scrub_secrets helper")
	}
	if emitIdx == -1 || scrubIdx > emitIdx {
		t.Error("scrub_secrets must be defined above emit")
	}
	for _, want := range []string{
		`AKIA[%w_%-]+`,
		`sk%-[%w_%-]+`,
		`pplx%-[%w_%-]+`,
		`ghp_[%w]+`,
		`%-+BEGIN[%u ]*%-+`,
		`[REDACTED]`,
		`return scrub_secrets(enc:sub(1, 8192))`,
		`rec.tool_result = scrub_secrets(out.text:sub(1, 8192))`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("BridgeLuaSource missing scrub pattern/application %q", want)
		}
	}
	if !strings.Contains(src, "rec.tool_input = encode_input(input)") || !strings.Contains(src, "rec.tool_input = encode_input(inp)") {
		t.Error("tool_input slots must route through encode_input (which scrubs)")
	}
	start := strings.Index(src, `maki.api.set_slot("agent.user_message"`)
	if start == -1 {
		t.Fatal("BridgeLuaSource missing agent.user_message slot")
	}
	rest := src[start:]
	end := strings.Index(rest, "maki.api.create_autocmd")
	if end == -1 {
		t.Fatal("BridgeLuaSource missing SessionEnd autocmd after prompt slot")
	}
	promptSlot := rest[:end]
	for _, want := range []string{
		`text = text:match("^%s*(.-)%s*$") or text`,
		`if text == "" then`,
		`local head = text:sub(1, 17)`,
		`"\60system-reminder\62"`,
		"\x3ccontext-update\x3e",
		`rec.event_id = ""`,
		`rec.session_tree_id = sid`,
		`rec.content_preview = text:sub(1, 16384)`,
	} {
		if !strings.Contains(promptSlot, want) {
			t.Errorf("agent.user_message slot missing %q", want)
		}
	}
	if strings.Contains(promptSlot, "prompt_index") {
		t.Error("agent.user_message slot must not set rec.prompt_index")
	}
	if strings.Contains(promptSlot, "prompt_counts") {
		t.Error("agent.user_message slot must not reference prompt_counts")
	}
	if strings.Contains(promptSlot, "scrub_secrets") {
		t.Error("agent.user_message slot must not scrub content_preview (Go hash parity with sessionlog)")
	}
}
