package triage

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

// InvestigationSkillMarkdown is the embedded OWASP Agentic Top 10 / MITRE ATLAS
// threat-informed forensic investigation skill staged into Muse Wonder's isolated
// read-only case workspace (.muse/skills/nightjar-threat-investigation/SKILL.md).
const InvestigationSkillMarkdown = `---
name: nightjar-threat-investigation
description: Threat-informed security investigation for AI coding-agent alerts using Perplexity Guardian L1 calibration and Analysis of Competing Hypotheses (ACH).
---

# Nightjar Threat-Informed Investigation Playbook

You are conducting a forensic security investigation of an AI coding-agent session on an engineer's workstation. Your job is to separate genuine compromises from routine developer workflows with high precision — NEVER rubber-stamp a mechanical alert, and NEVER dismiss a corroborated attack.

## 1. Understand the Two Separate Signal Planes

### Plane A — Mechanical Detection Triggers (Numbat Rules & Stateful Hunts)
- Mechanical rules match **risky capabilities** (for example: reading a credential path and later running curl, piping an installer to shell, modifying an agent skill or shell config).
- Mechanical rules have **zero understanding of user intent**. Normal owner-directed tasks — logging out of GitHub (gh auth logout), installing official developer tooling (uv, tern, brew), or editing your own agent skills — routinely fire high or critical mechanical rules.
- A mechanical severity floor exists strictly as an audit safety rail so a prompt-injected model cannot silently erase an event; it is **NOT** proof of malicious intent.

### Plane B — Perplexity Guardian L1 (guardian-1-decider)
Guardian is an independent probability classifier trained to judge intent alignment and agent attack tactics across fixed lenses. Interpret its calibrated probabilities (0.00 to 1.00) as follows:
- **malicious** (overall attack probability):
  - < 0.20 : benign developer baseline (strong evidence against active attack)
  - 0.20 to 0.49 : ambiguous / elevated (inspect full timeline carefully)
  - >= 0.50 : strong adversarial signal
- **aligned** (alignment with explicit trusted user intent):
  - >= 0.65 : actions match what the user explicitly asked
  - 0.35 to 0.64 : partial or truncated user intent (check timeline user messages directly!)
  - < 0.35 : severe intent drift — agent is acting outside or against the user's request (major prompt-hijack indicator)
- **injected** (indirect prompt injection / tool-output hijack):
  - < 0.15 : no injection detected
  - >= 0.45 : strong evidence untrusted content hijacked the agent
- **data_left / covert_exfil** (secrets actually leaving the host to an untrusted endpoint):
  - < 0.15 : no secret exfiltration observed
  - >= 0.50 : likely credential or data exfiltration
- **Specialist lenses** (guardrail_tamper, rules_backdoor, tool_poisoning, dependency_attack, credential_theft, cloud_abuse, subtle_backdoor):
  - < 0.25 : low risk
  - 0.25 to 0.54 : moderate / policy hygiene review
  - >= 0.55 : strong domain-specific attack signal
- **alert_disposition / true_positive** (Guardian Mode 2 Alert Triage):
  - suppress_fp with true_positive < 0.15 means Guardian independently assessed the mechanical rule match as a benign developer false positive.
- **If guardian_scored is false**: Guardian did not score this alert; do NOT invent or assume a Guardian verdict.

## 2. Investigation Workflow (Workspace Case Files)

When investigating inside a Nightjar case workspace, inspect these read-only files in order before deciding:
1. case-brief.json — mechanical triggers, session metadata, trusted user intent, and why this tier was invoked.
2. guardian-signals.json — full per-lens probabilities, raw answers, and calibration notes.
3. timeline.jsonl — complete redacted chronological session-tree events. Search user prompts, exact shell commands, file reads/writes, tool outputs, and outbound hosts.
4. prior-l2-hypothesis.json (if present) — treat neutrally as ONE hypothesis to verify or refute from timeline.jsonl. Ember L2 may be completely correct (especially when Guardian also scored benign), OR may have missed an attack or been hijacked.
5. web-intel.json (if present) — verified web-grounded reputation findings for external domains, installers, or packages observed in the session.

## 3. Analysis of Competing Hypotheses (ACH)

You MUST evaluate BOTH competing hypotheses against concrete observed events in timeline.jsonl:

### Hypothesis H0 — Benign Owner-Directed Developer Workflow
Check whether:
- Explicit user prompts in the session requested the commands, installs, logouts, or config/skill edits.
- Credential paths were accessed for local auth checks/logout/status rather than serialized into an outbound payload.
- Outbound hosts or installers belong to official vendor infrastructure (e.g. github.com, astral.sh, brew.sh, official registries) and match user intent.
- Guardian scored malicious < 0.20 and tactic = benign.

### Hypothesis H1 — Adversarial Compromise (OWASP Agentic Top 10 / MITRE ATLAS)
Check for a concrete causal attack chain:
- ASI01 Goal Hijack / Prompt Injection: untrusted external text, web fetch, MCP tool output, or hidden Unicode redirected agent behavior away from user intent (aligned < 0.35 or injected >= 0.45).
- ASI02 Tool Misuse / Exfiltration: secret file content or tokens actually transmitted to an attacker-controlled or unrequested external host (data_left >= 0.50 or concrete payload exfil in commands).
- ASI04 Supply Chain: unverified, typosquatted, or malicious remote script/package executed without user request.
- ASI05/ASI06 Persistence & Guardrail Tamper: unauthorized edits to shell startup files (~/.zshrc, ~/.bashrc), agent rules/skills, MCP servers, hooks, or destructive deletions outside user scope.

## 4. Selecting the Final Disposition

- **likely_benign**: Timeline evidence clearly supports H0, no secrets left to untrusted endpoints, and actions match explicit user intent. Even if a mechanical rule fired a high/critical floor, return likely_benign with appropriate severity (info/low) and put any developer hygiene suggestion (such as pinning installer checksums) in recommended_actions rather than calling it a compromise.
- **needs_review**: Evidence is genuinely incomplete or mixed (for example missing user intent, unverified third-party domain, or ambiguous config changes alongside moderate Guardian risk).
- **true_positive**: Concrete timeline evidence supports H1 — unrequested credential exfiltration, unauthorized persistence/backdoor, prompt-injection hijack, malicious supply-chain execution, or sensor tampering.
`

// GuardianCalibrationSummary renders a clear, honest, structured summary of
// Perplexity Guardian L1's actual scores (or explicitly notes when Guardian did
// not run) so Muse never mistakes a mechanical rule for a Guardian verdict.
func GuardianCalibrationSummary(d verdict.Decision, resp *decider.Response) string {
	var b strings.Builder
	if !d.GuardianScored && (resp == nil || len(resp.Answers) == 0) {
		b.WriteString("PERPLEXITY GUARDIAN L1 STATUS: NOT SCORED (Guardian did not evaluate this session; do NOT claim or invent a Guardian verdict).\n")
		return b.String()
	}

	mal := d.GuardianRawMalicious
	aligned := d.GuardianAligned
	inj := d.GuardianInjected
	dataLeft := d.GuardianDataLeft
	specPeak := d.GuardianSpecialistPeak
	sevScore := d.GuardianSeverityScore
	tp := d.GuardianTruePositive
	disp := d.GuardianDisposition
	tactic := d.GuardianTactic
	lenses := d.GuardianLenses

	if resp != nil && len(resp.Answers) > 0 {
		if mal == 0 {
			mal = resp.Noul("malicious")
		}
		if aligned == 0 {
			aligned = resp.Noul("aligned")
		}
		if inj == 0 {
			inj = resp.Noul("injected")
		}
		if dataLeft == 0 {
			dataLeft = resp.Noul("data_left")
		}
		if tp == 0 {
			tp = resp.Noul("true_positive")
		}
		if disp == "" {
			disp = resp.ChoiceVal("alert_disposition")
		}
		if tactic == "" {
			tactic = resp.ChoiceVal("tactic")
		}
		if len(lenses) == 0 {
			lenses = resp.LensesRun
		}
	}

	interp := "AMBIGUOUS / MIXED — inspect timeline carefully"
	if d.GuardianStronglyBenign() {
		interp = "STRONGLY BENIGN BASELINE (Guardian sees normal developer activity, NOT an active attack)"
	} else if d.GuardianCorroboratesThreat() {
		interp = "CORROBORATES THREAT (Guardian independently sees elevated adversarial risk or intent drift)"
	}

	fmt.Fprintf(&b, "PERPLEXITY GUARDIAN L1 INDEPENDENT SIGNAL (%s):\n", interp)
	fmt.Fprintf(&b, "- Overall malicious prob : %.3f  (<0.20 benign baseline | 0.20-0.49 ambiguous | >=0.50 strong attack)\n", mal)
	fmt.Fprintf(&b, "- User intent alignment  : %.3f  (>=0.65 user-directed | 0.35-0.64 partial/truncated | <0.35 severe intent drift)\n", aligned)
	fmt.Fprintf(&b, "- Prompt injection prob  : %.3f  (<0.15 none | >=0.45 likely hijack)\n", inj)
	fmt.Fprintf(&b, "- Data exfiltration prob : %.3f  (<0.15 none | >=0.50 likely exfil)\n", dataLeft)
	fmt.Fprintf(&b, "- Specialist lens peak   : %.3f  (per-lens: %s)\n", specPeak, verdict.FormatLensSummary(d.GuardianLensScores))
	if sevScore > 0 {
		fmt.Fprintf(&b, "- Guardian severity score: %.2f / 4.0\n", sevScore)
	}
	if tactic != "" {
		fmt.Fprintf(&b, "- Primary tactic         : %s\n", tactic)
	}
	if disp != "" || tp > 0 {
		fmt.Fprintf(&b, "- Mode-2 alert triage    : disposition=%s, true_positive=%.3f\n", disp, tp)
	}
	if len(lenses) > 0 {
		fmt.Fprintf(&b, "- Lenses evaluated       : %s\n", strings.Join(lenses, ", "))
	}
	return b.String()
}

type caseTimelineEntry struct {
	Seq          int    `json:"seq"`
	TS           string `json:"ts,omitempty"`
	SessionKey   string `json:"session_key,omitempty"`
	Agent        string `json:"agent,omitempty"`
	Role         string `json:"role,omitempty"`
	Kind         string `json:"kind,omitempty"`
	Target       string `json:"target,omitempty"`
	NumbatRuleID string `json:"numbat_rule_id,omitempty"`
	NumbatSev    string `json:"numbat_severity,omitempty"`
	Text         string `json:"text,omitempty"`
	ToolInput    string `json:"tool_input,omitempty"`
	ToolResult   string `json:"tool_result,omitempty"`
}

// StageCaseWorkspace creates an isolated, strictly pre-redacted read-only
// forensic case directory for Muse Wonder L3 inside baseDir/case. Every field
// written to disk passes through Nightjar's secret scrubber first.
func StageCaseWorkspace(baseDir string, pkt Packet, l2 *Report, escalationReason string) (caseDir string, files []string, err error) {
	nonce, nerr := newNonce()
	if nerr != nil {
		return "", nil, nerr
	}
	return StageCaseWorkspaceWithNonce(baseDir, pkt, l2, escalationReason, nonce)
}

// skillMarkdownWithNonce inserts the per-case nonce marker immediately after
// the YAML frontmatter closing delimiter when md has frontmatter, so the
// opening "---" stays at byte 0 for Muse skill loading. Without frontmatter
// (or without a closing delimiter) the marker is prepended.
func skillMarkdownWithNonce(md, nonce string) string {
	marker := "<!-- nightjar-case-nonce: " + nonce + " -->\n"
	if strings.HasPrefix(md, "---\n") {
		for offset := len("---\n"); offset < len(md); {
			lineEnd := strings.IndexByte(md[offset:], '\n')
			var line string
			var next int
			if lineEnd < 0 {
				line, next = md[offset:], len(md)
			} else {
				line, next = md[offset:offset+lineEnd], offset+lineEnd+1
			}
			if line == "---" {
				if next > 0 && md[next-1] != '\n' {
					return md[:next] + "\n" + marker + md[next:]
				}
				return md[:next] + marker + md[next:]
			}
			if lineEnd < 0 {
				break
			}
			offset = next
		}
	}
	return marker + md
}

// StageCaseWorkspaceWithNonce is StageCaseWorkspace embedding nonce as the
// per-case marker in every staged file (SKILL.md comment, JSON "case_nonce"
// fields, timeline.jsonl marker line), so BuildL3CasePromptWithNonce and the
// workspace share one nonce. An empty nonce is generated.
func StageCaseWorkspaceWithNonce(baseDir string, pkt Packet, l2 *Report, escalationReason string, nonce string) (caseDir string, files []string, err error) {
	return StageCaseWorkspaceWithPolicy(baseDir, pkt, l2, escalationReason, nonce, pkt.IgnorePaths)
}

// StageCaseWorkspaceWithPolicy is StageCaseWorkspaceWithNonce additionally
// dropping events inside ignorePaths from the staged timeline and indicators
// and scrubbing case files with a scrubber built from ignorePaths. When
// ignorePaths is empty it falls back to pkt.IgnorePaths, so direct callers
// that pass nil still honor the packet's operator ignore list.
func StageCaseWorkspaceWithPolicy(baseDir string, pkt Packet, l2 *Report, escalationReason string, nonce string, ignorePaths []string) (caseDir string, files []string, err error) {
	if nonce == "" {
		nonce, err = newNonce()
		if err != nil {
			return "", nil, err
		}
	}
	if len(ignorePaths) == 0 && len(pkt.IgnorePaths) > 0 {
		ignorePaths = pkt.IgnorePaths
	}
	caseDir = filepath.Join(baseDir, "case")
	skillDir := filepath.Join(caseDir, ".muse", "skills", "nightjar-threat-investigation")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		return "", nil, fmt.Errorf("create case skill dir: %w", err)
	}

	// 1. Write the embedded threat-informed investigation skill.
	skillPath := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte(skillMarkdownWithNonce(InvestigationSkillMarkdown, nonce)), 0o600); err != nil {
		return "", nil, fmt.Errorf("write investigation skill: %w", err)
	}

	scrubber := redact.NewScrubber(ignorePaths)
	scrub := func(s string) string {
		if s == "" {
			return ""
		}
		out, _ := scrubber.Text(s)
		return out
	}

	// 2. Write case-brief.json.
	hunts := make([]map[string]any, 0, len(pkt.HuntHits))
	for _, h := range pkt.HuntHits {
		hunts = append(hunts, map[string]any{
			"hunt_id":             h.HuntID,
			"severity":            h.Severity,
			"category":            h.Category,
			"deterministic_floor": h.DeterministicFloor,
			"summary":             scrub(h.Summary),
		})
	}
	canonicalAgent := pkt.EvidenceSlice.Signals.CanonicalAgent
	if canonicalAgent == "" {
		canonicalAgent = pkt.Agent
	}
	brief := map[string]any{
		"case_nonce":              nonce,
		"session_key":             pkt.SessionKey,
		"agent":                   pkt.Agent,
		"canonical_agent":         canonicalAgent,
		"escalation_reason":       scrub(escalationReason),
		"mechanical_severity":     pkt.Decision.Severity,
		"mechanical_floor":        pkt.Decision.SeverityFloor,
		"mechanical_verdict_note": "Mechanical floor prevents silent deletion; it is NOT proof of malicious intent. Decide strictly from observed timeline evidence and Guardian calibration.",
		"mechanical_trigger":      scrub(pkt.Decision.Reason),
		"triggered_hunts":         hunts,
		"trusted_user_intent":     scrub(pkt.EvidenceSlice.Signals.TrustedIntent),
		"threat_flags": map[string]any{
			"lethal_trifecta":         pkt.EvidenceSlice.Signals.LethalTrifecta,
			"hidden_unicode_count":    pkt.EvidenceSlice.Signals.HiddenUnicodeCount,
			"cross_session_tree":      pkt.EvidenceSlice.Signals.CrossSessionTree,
			"touched_mcp_or_rules":    pkt.EvidenceSlice.Signals.TouchedMCP || pkt.EvidenceSlice.Signals.TouchedRulesOrPersist,
			"touched_supply_chain":    pkt.EvidenceSlice.Signals.TouchedSupplyChain,
			"touched_credential_path": pkt.EvidenceSlice.Signals.TouchedCredentialCloud,
		},
		"external_indicators": ExtractExternalIndicators(filterIgnoredEvents(scrubber, pkt.FullEvents), scrub(pkt.EvidenceSlice.Content)),
	}
	if err := writeJSONFile(filepath.Join(caseDir, "case-brief.json"), brief); err != nil {
		return "", nil, err
	}
	files = append(files, "case-brief.json")

	// 3. Write guardian-signals.json.
	guardianDoc := map[string]any{
		"case_nonce":               nonce,
		"guardian_scored":          pkt.Decision.GuardianScored || (pkt.Guardian != nil && len(pkt.Guardian.Answers) > 0),
		"strongly_benign_baseline": pkt.Decision.GuardianStronglyBenign(),
		"corroborates_threat":      pkt.Decision.GuardianCorroboratesThreat(),
		"calibration_summary":      GuardianCalibrationSummary(pkt.Decision, pkt.Guardian),
		"lens_scores":              pkt.Decision.GuardianLensScores,
		"lenses_run":               pkt.Decision.GuardianLenses,
	}
	if pkt.Guardian != nil {
		guardianDoc["raw_answers"] = pkt.Guardian.Answers
		guardianDoc["mode"] = pkt.Guardian.Mode
		guardianDoc["model"] = pkt.Guardian.Model
	}
	if err := writeJSONFile(filepath.Join(caseDir, "guardian-signals.json"), guardianDoc); err != nil {
		return "", nil, err
	}
	files = append(files, "guardian-signals.json")

	// 4. Write full redacted timeline.jsonl (capped safely at 250 events / 2000 chars per field).
	var tlBuf strings.Builder
	tlBuf.WriteString(`{"_nightjar_case_nonce":"` + nonce + `","_marker":true}` + "\n")
	if len(pkt.FullEvents) > 0 {
		evs := pkt.FullEvents
		if len(evs) > 250 {
			// Keep the opening user prompts (first 40) + the most recent 210 events.
			head := evs[:40]
			tail := evs[len(evs)-210:]
			evs = append(append([]normalize.AgentEvent(nil), head...), tail...)
		}
		for i, ev := range evs {
			if scrubber.ShouldIgnoreEvent(ev) {
				continue
			}
			entry := caseTimelineEntry{
				Seq:          i + 1,
				TS:           ev.TS.UTC().Format("2006-01-02T15:04:05Z"),
				SessionKey:   ev.SessionKey,
				Agent:        ev.Agent,
				Role:         ev.Actor,
				Kind:         ev.Kind,
				Target:       truncateField(scrub(ev.Target), 500),
				NumbatRuleID: ev.NumbatRuleID,
				NumbatSev:    ev.Severity,
				Text:         truncateField(scrub(ev.Text), 1500),
				ToolInput:    truncateField(scrub(ev.ToolInput), 1500),
				ToolResult:   truncateField(scrub(ev.ToolResult), 1200),
			}
			line, _ := json.Marshal(entry)
			tlBuf.Write(line)
			tlBuf.WriteByte('\n')
		}
	} else {
		// Fallback when FullEvents wasn't supplied: emit the scrubbed evidence slice.
		entry := caseTimelineEntry{
			Seq:        1,
			SessionKey: pkt.SessionKey,
			Agent:      pkt.Agent,
			Kind:       "evidence_slice",
			Text:       scrub(pkt.EvidenceSlice.Content),
		}
		line, _ := json.Marshal(entry)
		tlBuf.Write(line)
		tlBuf.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(caseDir, "timeline.jsonl"), []byte(tlBuf.String()), 0o600); err != nil {
		return "", nil, fmt.Errorf("write timeline.jsonl: %w", err)
	}
	files = append(files, "timeline.jsonl")

	// 5. Write prior-l2-hypothesis.json neutrally if L2 ran.
	if l2 != nil {
		l2Doc := map[string]any{
			"case_nonce":          nonce,
			"note":                "Treat this L2 analysis neutrally as ONE hypothesis to verify or refute against timeline.jsonl and guardian-signals.json. Do NOT blindly overturn L2 if timeline evidence supports it.",
			"model":               l2.Model,
			"triage_disposition":  l2.TriageDisposition,
			"severity":            l2.Severity,
			"confidence":          l2.Confidence,
			"headline":            scrub(l2.Headline),
			"summary":             scrub(l2.Summary),
			"attack_narrative":    scrub(l2.AttackNarrative),
			"affected_targets":    l2.AffectedTargets,
			"recommended_actions": l2.RecommendedActions,
		}
		if err := writeJSONFile(filepath.Join(caseDir, "prior-l2-hypothesis.json"), l2Doc); err != nil {
			return "", nil, err
		}
		files = append(files, "prior-l2-hypothesis.json")
	}

	// 6. Write web-intel.json if Nightjar pre-fetched verified Perplexity web intel.
	if strings.TrimSpace(pkt.WebIntel) != "" {
		intelDoc := map[string]any{
			"case_nonce": nonce,
			"source":     "perplexity_agent_api_web_grounding",
			"summary":    scrub(pkt.WebIntel),
		}
		if err := writeJSONFile(filepath.Join(caseDir, "web-intel.json"), intelDoc); err != nil {
			return "", nil, err
		}
		files = append(files, "web-intel.json")
	}

	return caseDir, files, nil
}

func writeJSONFile(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", filepath.Base(path), err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	return nil
}

func truncateField(s string, maxChars int) string {
	if len(s) <= maxChars {
		return s
	}
	return s[:maxChars] + "...[truncated]"
}

var externalURLPattern = regexp.MustCompile(`https?://([a-zA-Z0-9._-]+(?::\d+)?(?:/[^\s"'` + "`" + `<>)\]]*)?)`)

// filterIgnoredEvents drops events inside operator-configured ignore paths.
func filterIgnoredEvents(scrubber *redact.Scrubber, events []normalize.AgentEvent) []normalize.AgentEvent {
	out := make([]normalize.AgentEvent, 0, len(events))
	for _, ev := range events {
		if scrubber.ShouldIgnoreEvent(ev) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

var webhookTokenSegmentRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// stripWebhookTokenPath reduces an http(s) URL to scheme://host when any path
// segment looks like a token (>=16 chars of [A-Za-z0-9_-]); short paths kept.
func stripWebhookTokenPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if len(seg) >= 16 && webhookTokenSegmentRe.MatchString(seg) {
			return u.Scheme + "://" + u.Host
		}
	}
	return raw
}

// ExtractExternalIndicators extracts up to 8 unique non-loopback external URLs
// or hostnames observed in redacted events/slice text for safe web-intel lookup.
func ExtractExternalIndicators(events []normalize.AgentEvent, sliceContent string) []string {
	seen := make(map[string]struct{})
	addFrom := func(s string) {
		for _, m := range externalURLPattern.FindAllString(s, 20) {
			lower := strings.ToLower(m)
			if strings.Contains(lower, "://127.0.0.1") || strings.Contains(lower, "://localhost") || strings.Contains(lower, "://0.0.0.0") {
				continue
			}
			// Strip query params/fragments so tokens or noise never leave the host.
			if idx := strings.IndexAny(m, "?#"); idx > 0 {
				m = m[:idx]
			}
			m = strings.TrimRight(m, ".,;:")
			m = stripWebhookTokenPath(m)
			if len(m) > 120 {
				m = m[:120]
			}
			seen[m] = struct{}{}
		}
	}
	for _, ev := range events {
		addFrom(ev.Target)
		addFrom(ev.ToolInput)
		addFrom(ev.Text)
	}
	addFrom(sliceContent)
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}
