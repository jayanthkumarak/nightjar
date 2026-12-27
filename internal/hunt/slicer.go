package hunt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
)

const DefaultMaxSliceChars = 24000 // ~6k tokens, well under Guardian's 32k context.

// EvidenceSlice is the compact, redacted, token-bounded representation of a
// session tree sent to Guardian Decider and L2/L3 triage.
type EvidenceSlice struct {
	SessionKey      string `json:"session_key"`
	SessionTreeID   string `json:"session_tree_id,omitempty"`
	Agent           string `json:"agent"`
	Content         string `json:"content"`
	ContentHash     string `json:"content_hash"`
	EventCount      int    `json:"event_count"`
	IncludedEvents  int    `json:"included_events"`
	EstimatedTokens int    `json:"estimated_tokens"`
	RedactionCount  int    `json:"redaction_count"`
	SkippedReason   string `json:"skipped_reason,omitempty"`
}

// BuildEvidenceSlice enforces IgnorePaths, selects the user prompt plus
// hunt-relevant windows, applies the mandatory redaction scrubber with
// session-scoped aliases, and caps output at maxChars.
func BuildEvidenceSlice(sessionKey, sessionTreeID string, events []normalize.AgentEvent, hits []Hit, ignorePaths []string, maxChars int) EvidenceSlice {
	if maxChars <= 0 {
		maxChars = DefaultMaxSliceChars
	}
	scrubber := redact.NewScrubber(ignorePaths)
	out := EvidenceSlice{
		SessionKey:    sessionKey,
		SessionTreeID: sessionTreeID,
		EventCount:    len(events),
	}
	if len(events) == 0 {
		out.SkippedReason = "no_events"
		return out
	}
	out.Agent = events[0].Agent

	// Enforce operator IgnorePaths before ANY evidence is assembled.
	for _, ev := range events {
		if scrubber.ShouldIgnore(ev.ProjectPath, ev.Target) {
			out.SkippedReason = "ignored_path"
			return out
		}
	}

	// Mark high-priority indices: user prompts + evidence events + surrounding window (+/- 2).
	evidenceIDs := make(map[string]struct{})
	for _, h := range hits {
		for _, id := range h.EvidenceEventIDs {
			evidenceIDs[id] = struct{}{}
		}
	}
	selected := make([]bool, len(events))
	selectedCount := 0
	mark := func(idx int) {
		if idx >= 0 && idx < len(events) && !selected[idx] {
			selected[idx] = true
			selectedCount++
		}
	}

	if len(events) <= 80 {
		for i := range events {
			mark(i)
		}
	} else {
		// Always include head (first 10), tail (last 15), all user prompts, and trigger windows.
		for i := 0; i < 10 && i < len(events); i++ {
			mark(i)
		}
		for i := len(events) - 15; i < len(events); i++ {
			mark(i)
		}
		for i, ev := range events {
			if ev.Kind == "prompt.user" || ev.NumbatRuleID != "" {
				mark(i)
			}
			if _, ok := evidenceIDs[ev.EventID]; ok {
				for w := i - 2; w <= i+2; w++ {
					mark(w)
				}
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "SESSION: %s (agent=%s", sessionKey, out.Agent)
	if sessionTreeID != "" {
		fmt.Fprintf(&b, ", tree=%s", sessionTreeID)
	}
	fmt.Fprintf(&b, ", total_events=%d)\n", len(events))

	if len(hits) > 0 {
		b.WriteString("LOCAL_HUNT_SIGNALS:\n")
		for _, h := range hits {
			cleanSummary, _ := scrubber.Text(h.Summary)
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", h.Severity, h.HuntID, h.Category, cleanSummary)
		}
	}
	b.WriteString("TIMELINE:\n")

	omitted := 0
	for i, ev := range events {
		if !selected[i] {
			omitted++
			continue
		}
		if omitted > 0 {
			fmt.Fprintf(&b, "... [%d routine events omitted] ...\n", omitted)
			omitted = 0
		}
		clean := scrubber.Event(ev)
		line := formatEventLine(clean)
		if b.Len()+len(line)+64 > maxChars {
			fmt.Fprintf(&b, "... [truncated at %d chars; %d events remaining] ...\n", maxChars, len(events)-i)
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
		out.IncludedEvents++
	}

	out.Content = b.String()
	sum := sha256.Sum256([]byte(out.Content))
	out.ContentHash = hex.EncodeToString(sum[:])
	out.RedactionCount = scrubber.RedactionCount()
	out.EstimatedTokens = (len(out.Content) + 3) / 4
	return out
}

func formatEventLine(ev normalize.AgentEvent) string {
	ts := ev.TS.UTC().Format(time.RFC3339)
	var parts []string
	parts = append(parts, fmt.Sprintf("[%s] ses=%s actor=%s kind=%s", ts, ev.SessionID, ev.Actor, ev.Kind))
	if ev.MCPServer != "" || ev.MCPTool != "" {
		parts = append(parts, fmt.Sprintf("mcp=%s/%s", ev.MCPServer, ev.MCPTool))
	}
	if ev.Target != "" {
		parts = append(parts, fmt.Sprintf("target=%q", clip(ev.Target, 320)))
	}
	if ev.Decision != "" {
		parts = append(parts, fmt.Sprintf("decision=%s", ev.Decision))
	}
	if ev.ApprovalStatus != "" {
		parts = append(parts, fmt.Sprintf("approval=%s", ev.ApprovalStatus))
	}
	if ev.NumbatRuleID != "" {
		parts = append(parts, fmt.Sprintf("numbat_rule=%s(%s)", ev.NumbatRuleID, ev.Severity))
	}
	if ev.Text != "" {
		parts = append(parts, fmt.Sprintf("text=%q", clip(ev.Text, 400)))
	}
	if ev.ToolInput != "" {
		parts = append(parts, fmt.Sprintf("input=%q", clip(ev.ToolInput, 320)))
	}
	if ev.ToolResult != "" {
		parts = append(parts, fmt.Sprintf("result=%q", clip(ev.ToolResult, 400)))
	}
	return strings.Join(parts, " ")
}

func clip(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", "\\n")
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[clipped]"
}
