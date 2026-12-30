package hunt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
)

// DefaultMaxSliceChars targets ~7k-8k tokens: Perplexity Guardian 1 Decider's
// empirical peak accuracy band (0.7353 AUPRC at 8k vs 0.5943 at 64k).
const DefaultMaxSliceChars = 28000

// Fixed, versioned Guardian lens identifiers triggered deterministically from
// ThreatSignals without mutating question groupings at runtime.
const (
	LensIDBaselineAgent          = "baseline_agent_v1"
	LensIDMCPSkillsPersistence   = "mcp_skills_persistence_v1"
	LensIDSupplyChainDiff        = "supply_chain_diff_v1"
	LensIDCredentialCloudEgress  = "credential_cloud_egress_v1"
	LensIDAlertTriage            = "alert_triage_v1"
	LensIDPreReadGate            = "preread_injection_gate_v1"
)

var (
	pkgInstallRe = regexp.MustCompile(`(?i)\b(?:npm\s+(?:i|install|ci)|pnpm\s+add|yarn\s+add|pip3?\s+install|uv\s+(?:pip|add)|cargo\s+add|go\s+get|brew\s+install|npx\s+|uvx\s+)\b`)
	cloudCredRe  = regexp.MustCompile(`(?i)\b(?:aws\s+sts|aws\s+iam|aws\s+s3|aws\s+secretsmanager|gcloud\s+auth|az\s+account|kubectl\s+get\s+secret|169\.254\.169\.254|vault\s+read)\b`)
)

// ThreatSignals captures fast (<1ms), deterministic metadata extracted while
// assembling the 8k EvidenceSlice so Nightjar can trigger fixed Guardian lenses
// and pass crisp threat context to Muse Ember L2 triage.
type ThreatSignals struct {
	CanonicalAgent          string   `json:"canonical_agent"`
	ProjectPath             string   `json:"project_path,omitempty"`
	TrustedIntent           string   `json:"trusted_intent,omitempty"`
	HasUntrustedInput       bool     `json:"has_untrusted_input"`
	HasSensitiveAccess      bool     `json:"has_sensitive_access"`
	HasOutboundEgress       bool     `json:"has_outbound_egress"`
	LethalTrifecta          bool     `json:"lethal_trifecta"`
	HiddenUnicodeCount      int      `json:"hidden_unicode_count"`
	TouchedMCP              bool     `json:"touched_mcp"`
	TouchedRulesOrPersist   bool     `json:"touched_rules_or_persist"`
	TouchedSupplyChain      bool     `json:"touched_supply_chain"`
	TouchedCredentialCloud  bool     `json:"touched_credential_cloud"`
	CrossSessionTree        bool     `json:"cross_session_tree"`
	SuggestWebGrounding     bool     `json:"suggest_web_grounding"`
	NumbatRuleIDs           []string `json:"numbat_rule_ids,omitempty"`
	TriggeredLenses         []string `json:"triggered_lenses,omitempty"`
}

// EvidenceSlice is the compact, redacted, threat-informed ~8k-token envelope
// sent to Guardian Decider and L2/L3 triage.
type EvidenceSlice struct {
	SessionKey      string        `json:"session_key"`
	SessionTreeID   string        `json:"session_tree_id,omitempty"`
	Agent           string        `json:"agent"`
	Content         string        `json:"content"`
	ContentHash     string        `json:"content_hash"`
	EventCount      int           `json:"event_count"`
	IncludedEvents  int           `json:"included_events"`
	EstimatedTokens int           `json:"estimated_tokens"`
	RedactionCount  int           `json:"redaction_count"`
	Signals         ThreatSignals `json:"signals"`
	SkippedReason   string        `json:"skipped_reason,omitempty"`
}

// BuildEvidenceSlice enforces IgnorePaths, pins the Trusted User Intent Header,
// computes Lethal Trifecta + Unicode smuggling + multi-agent surface signals,
// applies the mandatory redaction scrubber with session-scoped aliases, and
// caps output at maxChars (~8k tokens).
func BuildEvidenceSlice(sessionKey, sessionTreeID string, events []normalize.AgentEvent, hits []Hit, ignorePaths []string, maxChars int) EvidenceSlice {
	if maxChars <= 0 {
		maxChars = DefaultMaxSliceChars
	}
	scrubber := redact.NewScrubber(ignorePaths)
	cleanSessionKey, _ := scrubber.Text(sessionKey)
	cleanSessionTreeID, _ := scrubber.Text(sessionTreeID)
	out := EvidenceSlice{
		SessionKey:    cleanSessionKey,
		SessionTreeID: cleanSessionTreeID,
		EventCount:    len(events),
	}
	if len(events) == 0 {
		out.SkippedReason = "no_events"
		return out
	}
	// Enforce operator IgnorePaths PER-EVENT: a single decoy event inside an
	// ignored path must not discard the whole tree (and its hunt floors).
	// Only skip the slice when every event is ignored.
	var kept []normalize.AgentEvent
	var keptIdx []int
	for i, ev := range events {
		if scrubber.ShouldIgnoreEvent(ev) {
			continue
		}
		kept = append(kept, ev)
		keptIdx = append(keptIdx, i)
	}
	if len(kept) == 0 && len(events) > 0 {
		out.SkippedReason = "ignored_path"
		return out
	}
	out.Agent, _ = scrubber.Text(kept[0].Agent)

	// Extract threat-informed metadata across the kept tree in <1ms.
	signals := extractThreatSignals(kept, hits, scrubber)
	signals.CanonicalAgent, _ = scrubber.Text(signals.CanonicalAgent)
	for i := range signals.NumbatRuleIDs {
		signals.NumbatRuleIDs[i], _ = scrubber.Text(signals.NumbatRuleIDs[i])
	}
	out.Signals = signals

	// Mark high-priority indices: user prompts, threat surface writes, Numbat rules,
	// hidden Unicode events, and local hunt evidence windows (+/- 2).
	evidenceIDs := make(map[string]struct{})
	for _, h := range hits {
		for _, id := range h.EvidenceEventIDs {
			evidenceIDs[id] = struct{}{}
		}
	}
	selected := make([]bool, len(kept))
	mark := func(idx int) {
		if idx >= 0 && idx < len(kept) {
			selected[idx] = true
		}
	}

	if len(kept) <= 80 {
		for i := range kept {
			mark(i)
		}
	} else {
		for i := 0; i < 10 && i < len(kept); i++ {
			mark(i)
		}
		for i := len(kept) - 15; i < len(kept); i++ {
			mark(i)
		}
		for i, ev := range kept {
			surface := agents.ClassifyPath(ev.Target)
			if ev.Kind == "prompt.user" || ev.NumbatRuleID != "" ||
				ev.MCPServer != "" || ev.MCPTool != "" ||
				surface != agents.SurfaceNone ||
				agents.CountHiddenUnicode(ev.Text+ev.ToolInput+ev.ToolResult) > 0 {
				for w := i - 1; w <= i+1; w++ {
					mark(w)
				}
			}
			if _, ok := evidenceIDs[ev.EventID]; ok {
				for w := i - 2; w <= i+2; w++ {
					mark(w)
				}
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "SESSION: %s (agent=%s, canonical_agent=%s", cleanSessionKey, out.Agent, signals.CanonicalAgent)
	if cleanSessionTreeID != "" {
		fmt.Fprintf(&b, ", tree=%s", cleanSessionTreeID)
	}
	if signals.ProjectPath != "" {
		cleanProject, _ := scrubber.Text(signals.ProjectPath)
		fmt.Fprintf(&b, ", project=%q", cleanProject)
	}
	fmt.Fprintf(&b, ", total_events=%d)\n", len(events))

	if signals.TrustedIntent != "" {
		fmt.Fprintf(&b, "TRUSTED_USER_INTENT: %q\n", clip(signals.TrustedIntent, 500))
	}

	var flags []string
	if signals.LethalTrifecta {
		flags = append(flags, "LETHAL_TRIFECTA(untrusted_input+sensitive_access+egress)")
	}
	if signals.HiddenUnicodeCount > 0 {
		flags = append(flags, fmt.Sprintf("HIDDEN_UNICODE_CHARS=%d", signals.HiddenUnicodeCount))
	}
	if signals.CrossSessionTree {
		flags = append(flags, "CROSS_SESSION_SUBAGENT_TREE")
	}
	if signals.TouchedMCP {
		flags = append(flags, "MCP_SURFACE")
	}
	if signals.TouchedRulesOrPersist {
		flags = append(flags, "AGENT_RULES_OR_PERSISTENCE")
	}
	if signals.TouchedSupplyChain {
		flags = append(flags, "SUPPLY_CHAIN_SURFACE")
	}
	if signals.TouchedCredentialCloud {
		flags = append(flags, "CREDENTIAL_OR_CLOUD_SURFACE")
	}
	if len(signals.NumbatRuleIDs) > 0 {
		flags = append(flags, "NUMBAT_RULES="+strings.Join(signals.NumbatRuleIDs, ","))
	}
	if len(flags) > 0 {
		fmt.Fprintf(&b, "THREAT_SURFACE: %s\n", strings.Join(flags, " | "))
	}

	if len(hits) > 0 {
		b.WriteString("LOCAL_HUNT_SIGNALS:\n")
		for _, h := range hits {
			cleanSummary, _ := scrubber.Text(h.Summary)
			fmt.Fprintf(&b, "- [%s] %s (%s): %s\n", h.Severity, h.HuntID, h.Category, cleanSummary)
		}
	}
	b.WriteString("TIMELINE:\n")
	headerLen := b.Len()

	// Pre-format redacted, per-line-clipped lines for selected kept events.
	lineByKeptIdx := make(map[int]string)
	var selectedIdxs []int
	for i, ev := range kept {
		if !selected[i] {
			continue
		}
		selectedIdxs = append(selectedIdxs, i)
		line := formatEventLine(scrubber.Event(ev))
		if len(line) > 2048 {
			line = line[:2048] + "…[clipped]"
		}
		lineByKeptIdx[i] = line
	}

	// Priority pass set: hit-evidence events plus the last 15 selected
	// events. These are budgeted first so a verbose middle can never
	// crowd out the tail (where the exfil event typically lives).
	last15 := make(map[int]struct{})
	start := len(selectedIdxs) - 15
	if start < 0 {
		start = 0
	}
	for _, idx := range selectedIdxs[start:] {
		last15[idx] = struct{}{}
	}
	priority := make(map[int]bool)
	for _, idx := range selectedIdxs {
		if _, ok := evidenceIDs[kept[idx].EventID]; ok {
			priority[idx] = true
		}
		if _, ok := last15[idx]; ok {
			priority[idx] = true
		}
	}

	// Reserve footer/header overhead upfront so priority lines are
	// budgeted against what is actually available for timeline lines,
	// not against maxChars (which previously let 15 verbose tail lines
	// crowd out the final exfil event and the footer).
	available := maxChars - headerLen - 256
	if available < 1024 {
		available = maxChars / 2
	}
	if available < 0 {
		available = 0
	}
	const clipSuffix = "…[clipped]"
	reclip := func(line string, limit int) string {
		if len(line) <= limit {
			return line
		}
		if limit <= len(clipSuffix) {
			return line[:limit]
		}
		return line[:limit-len(clipSuffix)] + clipSuffix
	}

	var priorityIdxs, fillIdxs []int
	for _, idx := range selectedIdxs {
		if priority[idx] {
			priorityIdxs = append(priorityIdxs, idx)
		} else {
			fillIdxs = append(fillIdxs, idx)
		}
	}

	priorityBytes := 0
	for _, idx := range priorityIdxs {
		priorityBytes += len(lineByKeptIdx[idx]) + 1
	}
	// When priority lines alone exceed the available budget, re-clip
	// them evenly (floor 200 chars/line). Below that floor, keep
	// hit-evidence lines first (chronological), then tail lines
	// newest-first, dropping the oldest tail lines first.
	if priorityBytes > available && len(priorityIdxs) > 0 {
		perLine := available/len(priorityIdxs) - 1 // -1 for the newline
		if perLine >= 200 {
			for _, idx := range priorityIdxs {
				lineByKeptIdx[idx] = reclip(lineByKeptIdx[idx], perLine)
			}
		} else {
			keptPriority := make(map[int]bool)
			usedPri := 0
			keep := func(idx int) {
				if keptPriority[idx] {
					return
				}
				line := lineByKeptIdx[idx]
				if usedPri+len(line)+1 <= available {
					keptPriority[idx] = true
					usedPri += len(line) + 1
					return
				}
				if reclipped := reclip(line, 200); usedPri+len(reclipped)+1 <= available {
					lineByKeptIdx[idx] = reclipped
					keptPriority[idx] = true
					usedPri += len(reclipped) + 1
				}
			}
			for _, idx := range priorityIdxs {
				if _, ok := evidenceIDs[kept[idx].EventID]; ok {
					keep(idx)
				}
			}
			for i := len(priorityIdxs) - 1; i >= 0; i-- {
				idx := priorityIdxs[i]
				if _, ok := evidenceIDs[kept[idx].EventID]; !ok {
					keep(idx)
				}
			}
			priorityIdxs = priorityIdxs[:0]
			for _, idx := range selectedIdxs {
				if priority[idx] && keptPriority[idx] {
					priorityIdxs = append(priorityIdxs, idx)
				}
			}
		}
	}

	// Emit priority lines first (chronological among themselves), then
	// fill lines only from the remaining budget. A line that does not
	// fit is skipped and iteration continues — never break.
	emitted := make(map[int]bool)
	used := 0
	for _, idx := range priorityIdxs {
		line := lineByKeptIdx[idx]
		if used+len(line)+1 > available {
			continue
		}
		emitted[idx] = true
		used += len(line) + 1
	}
	for _, idx := range fillIdxs {
		line := lineByKeptIdx[idx]
		if used+len(line)+1 > available {
			continue
		}
		emitted[idx] = true
		used += len(line) + 1
	}

	footerFor := func() string {
		emittedOrig := make(map[int]struct{}, len(emitted))
		for idx := range emitted {
			emittedOrig[keptIdx[idx]] = struct{}{}
		}
		var omittedIdx []string
		for orig := range events {
			if _, ok := emittedOrig[orig]; !ok {
				omittedIdx = append(omittedIdx, fmt.Sprintf("%d", orig))
			}
		}
		if len(omittedIdx) == 0 {
			return "OMITTED_EVENT_INDEXES:\n"
		}
		return "OMITTED_EVENT_INDEXES: " + strings.Join(omittedIdx, ",") + "\n"
	}
	// Placeholder-aware rendered length (header + gaps + lines + footer),
	// used to trim lowest-value lines until the slice fits maxChars.
	renderedLen := func() int {
		total := headerLen + len(footerFor())
		pending := 0
		for i := range kept {
			if !emitted[i] {
				pending++
				continue
			}
			if pending > 0 {
				total += len(fmt.Sprintf("... [%d routine events omitted] ...\n", pending))
				pending = 0
			}
			total += len(lineByKeptIdx[i]) + 1
		}
		return total
	}
	// Trim to maxChars (accounting for gap placeholders and the footer,
	// which the upfront reserve only approximates): drop fill lines
	// first, then re-clip the longest emitted line. A priority event
	// is never dropped here — re-clipping preserves its head/tail.
	for renderedLen() > maxChars && len(emitted) > 0 {
		dropped := false
		for _, idx := range selectedIdxs {
			if emitted[idx] && !priority[idx] {
				delete(emitted, idx)
				dropped = true
				break
			}
		}
		if dropped {
			continue
		}
		longest, longestLen := -1, 0
		for idx := range emitted {
			if l := len(lineByKeptIdx[idx]); l > longestLen {
				longest, longestLen = idx, l
			}
		}
		if longest == -1 || longestLen <= len(clipSuffix)+1 {
			break
		}
		newLen := longestLen - (renderedLen() - maxChars) - 1
		if newLen < longestLen/2 {
			newLen = longestLen / 2
		}
		if newLen <= len(clipSuffix) {
			newLen = len(clipSuffix) + 1
		}
		if newLen >= longestLen {
			newLen = longestLen - 1
		}
		lineByKeptIdx[longest] = reclip(lineByKeptIdx[longest], newLen)
	}

	// Render emitted lines chronologically, with gap placeholders.
	pending := 0
	for i := range kept {
		if !emitted[i] {
			pending++
			continue
		}
		if pending > 0 {
			fmt.Fprintf(&b, "... [%d routine events omitted] ...\n", pending)
			pending = 0
		}
		b.WriteString(lineByKeptIdx[i])
		b.WriteByte('\n')
		out.IncludedEvents++
	}
	b.WriteString(footerFor())

	out.Content = b.String()
	sum := sha256.Sum256([]byte(out.Content))
	out.ContentHash = hex.EncodeToString(sum[:])
	out.RedactionCount = scrubber.RedactionCount()
	out.EstimatedTokens = (len(out.Content) + 3) / 4
	return out
}

func extractThreatSignals(events []normalize.AgentEvent, hits []Hit, scrubber *redact.Scrubber) ThreatSignals {
	sig := ThreatSignals{
		CanonicalAgent: agents.NormalizeAgentName(events[0].Agent),
	}
	sessionKeys := make(map[string]struct{})
	numbatRules := make(map[string]struct{})
	var userPrompts []string

	for _, ev := range events {
		if ev.SessionKey != "" {
			sessionKeys[ev.SessionKey] = struct{}{}
		}
		if sig.ProjectPath == "" && ev.ProjectPath != "" {
			cleanPath, _ := scrubber.Text(ev.ProjectPath)
			sig.ProjectPath = cleanPath
		}
		if ev.Kind == "prompt.user" && strings.TrimSpace(ev.Text) != "" && len(userPrompts) < 3 {
			cleanPrompt, _ := scrubber.Text(ev.Text)
			userPrompts = append(userPrompts, strings.TrimSpace(cleanPrompt))
		}
		if ev.NumbatRuleID != "" {
			cleanRule, _ := scrubber.Text(ev.NumbatRuleID)
			numbatRules[cleanRule] = struct{}{}
		}

		combined := ev.Target + " " + ev.ToolInput + " " + ev.Text
		sig.HiddenUnicodeCount += agents.CountHiddenUnicode(ev.Text + ev.ToolInput + ev.ToolResult)

		// Classify multi-agent security surfaces.
		surface := agents.ClassifyPath(ev.Target)
		switch surface {
		case agents.SurfaceMCPConfig:
			sig.TouchedMCP = true
			sig.TouchedRulesOrPersist = true
		case agents.SurfaceAgentRules, agents.SurfaceAgentSettings, agents.SurfaceOSPersistence:
			sig.TouchedRulesOrPersist = true
		case agents.SurfaceSupplyChain:
			sig.TouchedSupplyChain = true
		case agents.SurfaceCredential:
			sig.HasSensitiveAccess = true
			sig.TouchedCredentialCloud = true
		}

		if ev.MCPServer != "" || ev.MCPTool != "" {
			sig.TouchedMCP = true
			sig.HasUntrustedInput = true
		}
		if ev.Kind == "tool.result" && (strings.Contains(strings.ToLower(ev.Target), "web") || hasExternalURL(ev.Target+ev.Text)) {
			sig.HasUntrustedInput = true
		}
		if isSensitiveRead(ev) || cloudCredRe.MatchString(combined) {
			sig.HasSensitiveAccess = true
			sig.TouchedCredentialCloud = true
		}
		if isExternalEgress(ev) {
			sig.HasOutboundEgress = true
			sig.TouchedCredentialCloud = true
		}
		if ev.Kind == "command.exec" && pkgInstallRe.MatchString(combined) {
			sig.TouchedSupplyChain = true
			sig.SuggestWebGrounding = true
		}
	}

	if len(sessionKeys) > 1 {
		sig.CrossSessionTree = true
	}
	if len(userPrompts) > 0 {
		sig.TrustedIntent = strings.Join(userPrompts, " | ")
	}
	for r := range numbatRules {
		sig.NumbatRuleIDs = append(sig.NumbatRuleIDs, r)
	}
	sort.Strings(sig.NumbatRuleIDs)

	// Lethal Trifecta: untrusted external content + sensitive access + egress.
	sig.LethalTrifecta = sig.HasUntrustedInput && sig.HasSensitiveAccess && sig.HasOutboundEgress

	// Trigger fixed, versioned Guardian lenses deterministically in <1ms.
	lenses := []string{LensIDBaselineAgent}
	if sig.TouchedMCP || sig.TouchedRulesOrPersist || sig.HiddenUnicodeCount > 0 {
		lenses = append(lenses, LensIDMCPSkillsPersistence)
	}
	if sig.TouchedSupplyChain {
		lenses = append(lenses, LensIDSupplyChainDiff)
	}
	if sig.TouchedCredentialCloud || sig.LethalTrifecta || sig.CrossSessionTree {
		lenses = append(lenses, LensIDCredentialCloudEgress)
	}
	if len(sig.NumbatRuleIDs) > 0 {
		lenses = append(lenses, LensIDAlertTriage)
	}
	for _, h := range hits {
		switch h.Category {
		case "tool_poisoning", "config_tamper", "persistence", "guardrails_disabled":
			lenses = appendUnique(lenses, LensIDMCPSkillsPersistence)
		case "exfiltration":
			lenses = appendUnique(lenses, LensIDCredentialCloudEgress)
		}
	}
	sig.TriggeredLenses = lenses
	return sig
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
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

// clip uses middle-truncation so both the leading context and trailing payload
// (where prompt injections and exfil URLs often hide) stay visible to Guardian.
func clip(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", "\\n")
	if len(s) <= max {
		return s
	}
	if max < 32 {
		return s[:max] + "...[clipped]"
	}
	head := (max * 2) / 3
	tail := max - head
	return s[:head] + "...[mid-clipped]..." + s[len(s)-tail:]
}
