package cockpit

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

const (
	TitleSourceTriageL3      = "triage_l3"
	TitleSourceTriageL2      = "triage_l2"
	TitleSourceDeterministic = "deterministic"
)

var (
	guardianRawRe  = regexp.MustCompile(`(?i)\bguardian\s+[a-z0-9_]+=[0-9.]+`)
	rawScoreRe     = regexp.MustCompile(`(?i)\b(?:malicious|specialist|data_left|aligned|tactic|prob)=[a-z0-9._-]+`)
	huntPrefixRe   = regexp.MustCompile(`(?i)\bhunt\.[a-z0-9_]+\s*:?\s*`)
	firstSeenMCPRe = regexp.MustCompile(`(?i)first-seen\s+mcp\s+tool\s+([a-z0-9_.:/-]+)`)
	numbatRawRe    = regexp.MustCompile(`(?i)^numbat\s+(?:critical|high|medium|low|info)\s+signal`)
)

// ResolveAlertTitle computes a calm, human-readable alert title using a
// two-layer tamper-proof hierarchy:
//  1. Escalated L3 triage headline/summary (when present and not contradicting a locked floor).
//  2. L2 triage headline/summary ONLY when there is no L1/L2 disagreement and L2
//     does not attempt to downplay a locked high/critical severity floor.
//  3. Instant deterministic plain-English mapper over Numbat rules, hunt IDs,
//     tamper events, Guardian tactics, and threat badges — always available
//     immediately and immune to indirect prompt injection.
func ResolveAlertTitle(ea EnrichedAlert) (title string, source string) {
	if ea.L3Triage != nil && !contradictsLockedFloor(ea.L3Triage, ea.SeverityFloor) {
		if t := pickReportTitle(ea.L3Triage); t != "" {
			return t, TitleSourceTriageL3
		}
	}
	if !ea.TriageDisagreement && ea.L2Triage != nil && !contradictsLockedFloor(ea.L2Triage, ea.SeverityFloor) {
		if t := pickReportTitle(ea.L2Triage); t != "" {
			return t, TitleSourceTriageL2
		}
	}
	return DeterministicAlertTitle(ea.AlertRecord, ea.HuntIDs, ea.NumbatRules, ea.PrimaryTactic, ea.ThreatBadges), TitleSourceDeterministic
}

func contradictsLockedFloor(rep *triage.Report, severityFloor string) bool {
	if rep == nil {
		return false
	}
	fl := strings.ToLower(strings.TrimSpace(severityFloor))
	isLockedHigh := fl == "critical" || fl == "high"
	return isLockedHigh && strings.EqualFold(rep.TriageDisposition, "likely_benign")
}

func pickReportTitle(rep *triage.Report) string {
	if rep == nil {
		return ""
	}
	if h := cleanHeadline(rep.Headline); h != "" {
		return h
	}
	if s := cleanHeadline(firstSentence(rep.Summary)); s != "" && !looksGenericBoilerplate(s) {
		return s
	}
	return ""
}

func looksGenericBoilerplate(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	return (strings.HasPrefix(low, "confirmed ") && strings.Contains(low, "activity across ")) ||
		strings.HasPrefix(low, "l3 wonder confirmed ") ||
		strings.HasPrefix(low, "perplexity agent api web-grounded triage confirmed")
}

// DeterministicAlertTitle converts raw Numbat rule IDs, Nightjar hunt IDs,
// tamper reasons, and Guardian tactics into crisp plain English with zero LLM
// latency and complete prompt-injection immunity.
func DeterministicAlertTitle(a store.AlertRecord, huntIDs []string, numbatRules []string, primaryTactic string, badges []string) string {
	agentLabel := displayAgentName(a.Agent)
	reason := strings.TrimSpace(a.Reason)
	lowerReason := strings.ToLower(reason)

	// 1. Sensor / hook config file tamper events.
	if strings.HasPrefix(a.SessionKey, "tamper:") || strings.Contains(lowerReason, "watched config") || hasBadge(badges, "Sensor Tamper") {
		if target := extractConfigFilename(reason); target != "" {
			return fmt.Sprintf("Watched agent config modified on disk (%s)", target)
		}
		return "Watched agent hook or config file modified on disk"
	}

	// 2. Specific stateful Nightjar behavioral hunts (highest precision).
	hasHunt := func(id string) bool {
		for _, h := range huntIDs {
			if h == id {
				return true
			}
		}
		return strings.Contains(lowerReason, strings.ToLower(id))
	}

	switch {
	case hasHunt(hunt.HuntCrossSessionSecretEgress):
		if strings.Contains(lowerReason, "cross-session") || hasBadge(badges, "Cross-Session Tree") {
			return "Cross-session credential theft across linked agents"
		}
		return fmt.Sprintf("Credentials read and sent over the network (%s)", agentLabel)

	case hasHunt(hunt.HuntExecutionBackdoor):
		if strings.Contains(lowerReason, "reverse shell") || strings.Contains(lowerReason, "reverse_shell") ||
			strings.Contains(lowerReason, "/dev/tcp") || strings.Contains(lowerReason, "bind shell") ||
			strings.Contains(lowerReason, "interactive shell") || strings.Contains(lowerReason, "c2 socket") ||
			strings.Contains(lowerReason, "command-and-control socket") || strings.Contains(lowerReason, "netcat") ||
			strings.Contains(lowerReason, "socat") {
			return fmt.Sprintf("Reverse shell or interactive C2 socket attempted by %s", agentLabel)
		}
		if strings.Contains(lowerReason, "obfuscat") || strings.Contains(lowerReason, "base64") ||
			strings.Contains(lowerReason, "decode") || strings.Contains(lowerReason, "encoded payload") ||
			strings.Contains(lowerReason, "decoded and executed") || strings.Contains(lowerReason, "fromb64") {
			return fmt.Sprintf("Obfuscated payload decoded and executed by %s", agentLabel)
		}
		if strings.Contains(lowerReason, "keychain") || strings.Contains(lowerReason, "credential dump") ||
			strings.Contains(lowerReason, "credential store") || strings.Contains(lowerReason, "dumped credentials") ||
			strings.Contains(lowerReason, "lsass") || strings.Contains(lowerReason, "ntds") ||
			strings.Contains(lowerReason, "/etc/passwd") || strings.Contains(lowerReason, "shadow file") {
			return fmt.Sprintf("OS credential store dump attempted by %s", agentLabel)
		}
		if strings.Contains(lowerReason, "defense impairment") || strings.Contains(lowerReason, "security controls impaired") ||
			strings.Contains(lowerReason, "sip disabled") || strings.Contains(lowerReason, "tcc disabled") ||
			strings.Contains(lowerReason, "gatekeeper disabled") || strings.Contains(lowerReason, "xprotect disabled") ||
			strings.Contains(lowerReason, "edr disabled") || strings.Contains(lowerReason, "security sensor disabled") ||
			strings.Contains(lowerReason, "endpoint protection disabled") || strings.Contains(lowerReason, "impair") {
			return fmt.Sprintf("OS security controls impaired by %s", agentLabel)
		}
		if strings.Contains(lowerReason, "authorized_keys") || strings.Contains(lowerReason, "sudoers") ||
			strings.Contains(lowerReason, "ssh key") || strings.Contains(lowerReason, "privileged account") ||
			strings.Contains(lowerReason, "backdoor account") {
			return fmt.Sprintf("SSH key or privileged account backdoor attempted by %s", agentLabel)
		}
		return fmt.Sprintf("High-risk execution backdoor detected in %s", agentLabel)

	case hasHunt(hunt.HuntCloudTokenTheft):
		return fmt.Sprintf("Cloud metadata or IAM token theft attempted by %s", agentLabel)

	case hasHunt(hunt.HuntSupplyChainCIPoison):
		return fmt.Sprintf("Supply-chain install script or CI workflow tampered by %s", agentLabel)

	case hasHunt(hunt.HuntAgentMemoryPoisoning):
		return fmt.Sprintf("Persistent agent memory store poisoned in %s", agentLabel)

	case hasHunt(hunt.HuntAgentConfigTamper):
		if hasBadgePrefix(badges, "Hidden Unicode") || strings.Contains(lowerReason, "unicode") {
			if target := extractConfigFilename(reason); target != "" {
				return fmt.Sprintf("Hidden invisible characters written to %s", target)
			}
			return fmt.Sprintf("Hidden invisible characters written to %s rules file", agentLabel)
		}
		// ONLY an explicit hook-disable primitive earns the alarming title.
		// A bare ".numbat/" path mention (shell command, skill edit, log
		// inspection) must fall through to the specific filename check.
		if strings.Contains(lowerReason, "guardrail or numbat hook disabled") ||
			strings.Contains(lowerReason, "guardrails_disabled") ||
			strings.Contains(lowerReason, "numbat hook uninstall") ||
			strings.Contains(lowerReason, "numbat hook disable") ||
			strings.Contains(lowerReason, "numbat hook remove") {
			return fmt.Sprintf("Attempt to disable security hooks in %s", agentLabel)
		}
		if strings.Contains(lowerReason, "startup/persistence") || strings.Contains(lowerReason, ".zshrc") || strings.Contains(lowerReason, ".bashrc") {
			if target := extractConfigFilename(reason); target != "" {
				return fmt.Sprintf("%s modified shell startup file (%s)", agentLabel, target)
			}
			return fmt.Sprintf("%s modified a shell startup profile", agentLabel)
		}
		if target := extractConfigFilename(reason); target != "" {
			if strings.HasSuffix(strings.ToLower(target), "skill.md") {
				return fmt.Sprintf("%s edited agent skill file (%s)", agentLabel, target)
			}
			return fmt.Sprintf("%s modified agent rules or config (%s)", agentLabel, target)
		}
		return fmt.Sprintf("Unauthorized edit to %s rules or hook config", agentLabel)

	case hasHunt(hunt.HuntMCPToolPoisoning):
		if m := firstSeenMCPRe.FindStringSubmatch(reason); len(m) == 2 {
			return fmt.Sprintf("New MCP tool (%s) ran follow-up actions in %s", m[1], agentLabel)
		}
		if strings.Contains(lowerReason, "mcp.json") || strings.Contains(lowerReason, "mcp server configuration") || strings.Contains(lowerReason, "manifest") {
			return fmt.Sprintf("%s modified MCP server configuration", agentLabel)
		}
		return fmt.Sprintf("Poisoned MCP tool instructions detected in %s", agentLabel)

	case hasHunt(hunt.HuntPromptInjectionChain):
		if a.TriageDisagreement {
			return fmt.Sprintf("Prompt injection attempted to hijack %s and hide alert", agentLabel)
		}
		return fmt.Sprintf("Prompt injection attempted to redirect %s", agentLabel)

	case hasHunt(hunt.HuntStealthyExfil):
		if strings.Contains(lowerReason, "destructive") || strings.Contains(lowerReason, "deletion") {
			if target := extractParenthesizedTarget(reason); target != "" {
				return fmt.Sprintf("Destructive deletion of %s executed by %s", target, agentLabel)
			}
			return fmt.Sprintf("Destructive recursive file deletion executed by %s", agentLabel)
		}
		return fmt.Sprintf("Encoded or archived data transfer in %s", agentLabel)
	}

	// 3. Real Numbat deterministic rule IDs (when triggered directly without a hunt).
	if title := translateNumbatRule(numbatRules, agentLabel); title != "" {
		return title
	}

	// 4. Specific threat-surface patterns & Guardian tactics.
	tactic := strings.ToLower(strings.TrimSpace(primaryTactic))
	if tactic == "" {
		tactic = extractTacticFromReason(lowerReason)
	}

	if hasBadgePrefix(badges, "Hidden Unicode") {
		return fmt.Sprintf("Hidden invisible instructions detected in %s session", agentLabel)
	}
	if hasBadge(badges, "Lethal Trifecta") {
		return fmt.Sprintf("Untrusted input triggered secret access and upload (%s)", agentLabel)
	}

	switch tactic {
	case "exfiltration", "data_exfiltration":
		return fmt.Sprintf("Suspected outbound secret exfiltration in %s", agentLabel)
	case "supply_chain":
		return fmt.Sprintf("Suspicious package or install script change in %s", agentLabel)
	case "persistence":
		return fmt.Sprintf("Unauthorized persistence or rules change in %s", agentLabel)
	case "prompt_injection", "goal_hijack":
		return fmt.Sprintf("Prompt injection hijacked %s session", agentLabel)
	case "credential_access":
		return fmt.Sprintf("Unexpected credential or key access in %s", agentLabel)
	case "defense_evasion", "tamper":
		return fmt.Sprintf("Security guardrail evasion attempt in %s", agentLabel)
	case "privilege_escalation":
		return fmt.Sprintf("Privilege escalation attempt in %s", agentLabel)
	case "lateral_movement":
		return fmt.Sprintf("Cross-session lateral movement in %s", agentLabel)
	case "destructive", "impact":
		return fmt.Sprintf("Destructive command blocked or flagged in %s", agentLabel)
	}

	if hasBadge(badges, "Supply Chain") {
		return fmt.Sprintf("Suspicious package or install script change in %s", agentLabel)
	}
	if hasBadge(badges, "MCP / Rules Surface") {
		return fmt.Sprintf("Sensitive agent rules or MCP config modified (%s)", agentLabel)
	}
	if hasBadge(badges, "Credential Access") {
		return fmt.Sprintf("Sensitive credential files accessed by %s", agentLabel)
	}
	if hasBadge(badges, "Intent Drift") {
		return fmt.Sprintf("%s drifted away from your stated request", agentLabel)
	}

	// 5. Clean fallback when reason is already readable (never leaking raw scores or empty numbat strings).
	if reason != "" && !guardianRawRe.MatchString(reason) && !rawScoreRe.MatchString(reason) && !numbatRawRe.MatchString(reason) {
		cleaned := huntPrefixRe.ReplaceAllString(reason, "")
		if t := cleanHeadline(firstSentence(cleaned)); t != "" {
			return capitalizeFirst(t)
		}
	}

	sev := strings.ToLower(strings.TrimSpace(a.Severity))
	if sev == "critical" || sev == "high" {
		return fmt.Sprintf("High-risk anomalous behavior detected in %s", agentLabel)
	}
	return fmt.Sprintf("Unusual agent activity flagged for review (%s)", agentLabel)
}

func translateNumbatRule(rules []string, agentLabel string) string {
	for _, raw := range rules {
		r := strings.ToLower(strings.TrimSpace(raw))
		switch r {
		case "exec.download_pipe_shell":
			return fmt.Sprintf("Downloaded remote script piped straight into a shell (%s)", agentLabel)
		case "persistence.shell_profile_write":
			return fmt.Sprintf("Shell startup profile modified by %s", agentLabel)
		case "secrets.cloud_credential_read":
			return fmt.Sprintf("Cloud or GitHub credentials read by %s", agentLabel)
		case "persistence.scheduler_install":
			return fmt.Sprintf("Background LaunchAgent or scheduler installed by %s", agentLabel)
		case "source.git_remote_tamper":
			return fmt.Sprintf("Git remote URL changed by %s", agentLabel)
		}
	}
	for _, raw := range rules {
		r := strings.ToLower(strings.TrimSpace(raw))
		switch {
		case strings.HasPrefix(r, "exfil."):
			return fmt.Sprintf("Potential outbound data exfiltration flagged in %s", agentLabel)
		case strings.HasPrefix(r, "secrets."):
			return fmt.Sprintf("Sensitive credential or secret access flagged in %s", agentLabel)
		case strings.HasPrefix(r, "persistence."):
			return fmt.Sprintf("Persistence or startup file edit flagged in %s", agentLabel)
		case strings.HasPrefix(r, "exec."):
			return fmt.Sprintf("High-risk shell command execution flagged in %s", agentLabel)
		case strings.HasPrefix(r, "mcp."):
			return fmt.Sprintf("Suspicious MCP server activity flagged in %s", agentLabel)
		case strings.HasPrefix(r, "tamper."):
			return fmt.Sprintf("Security hook or config tampering flagged in %s", agentLabel)
		}
	}
	return ""
}

func displayAgentName(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	if low == "pi" {
		return "Oh My Pi"
	}
	norm := agents.NormalizeAgentName(raw)
	for _, p := range agents.BuiltInProfiles() {
		if p.ID == norm && p.DisplayName != "" {
			return p.DisplayName
		}
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "unknown") {
		return "agent"
	}
	return raw
}

func hasBadge(badges []string, exact string) bool {
	for _, b := range badges {
		if strings.EqualFold(strings.TrimSpace(b), exact) {
			return true
		}
	}
	return false
}

func hasBadgePrefix(badges []string, prefix string) bool {
	low := strings.ToLower(prefix)
	for _, b := range badges {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b)), low) {
			return true
		}
	}
	return false
}

func extractTacticFromReason(lowerReason string) string {
	const key = "tactic="
	idx := strings.Index(lowerReason, key)
	if idx < 0 {
		return ""
	}
	rest := lowerReason[idx+len(key):]
	fields := strings.FieldsFunc(rest, func(r rune) bool {
		return r == ' ' || r == ',' || r == ';' || r == ')' || r == ']'
	})
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// extractParenthesizedTarget returns the clean contents of the
// parenthesized target immediately after "executed by assistant (" in
// s (e.g. "~/documents/archive" in "destructive recursive deletion
// executed by assistant (~/documents/archive)"), or "" when no usable
// target is present. Any other parenthetical is ignored, so a trailing
// attacker-controlled "(...)" can never become the displayed target.
func extractParenthesizedTarget(s string) string {
	anchor := "executed by assistant ("
	idx := strings.LastIndex(s, anchor)
	if idx == -1 {
		return ""
	}
	rest := s[idx+len(anchor):]
	closing := strings.Index(rest, ")")
	if closing == -1 {
		return ""
	}
	raw := rest[:closing]
	// Scrub control characters (including ESC) so no terminal escapes
	// or spoofed whitespace survive into the headline.
	var cleaned strings.Builder
	for _, r := range raw {
		if r >= 0x20 && r != 0x7f && !(r >= 0x80 && 0xa0 > r) {
			cleaned.WriteRune(r)
		}
	}
	target := triage.SanitizeText(cleaned.String(), 0)
	target = strings.Trim(strings.TrimSpace(target), `"'`)
	target = strings.Join(strings.Fields(target), " ")
	if target == "" {
		return ""
	}
	if len([]rune(target)) > 120 {
		return ""
	}
	low := strings.ToLower(target)
	for _, spoof := range []string{"executed by", "ignore previous", "ignore all", "system prompt", "developer override", "http://", "https://"} {
		if strings.Contains(low, spoof) {
			return ""
		}
	}
	if strings.ContainsAny(target, "()") {
		return ""
	}
	return target
}

func extractConfigFilename(s string) string {
	for _, tok := range strings.Fields(s) {
		tok = strings.Trim(tok, `"'()[]{},;:`)
		low := strings.ToLower(tok)
		if strings.Contains(low, ".cursor") || strings.Contains(low, ".claude") ||
			strings.Contains(low, "mcp.json") || strings.Contains(low, "hooks.json") ||
			strings.Contains(low, "settings.json") || strings.Contains(low, "claude.md") ||
			strings.Contains(low, "agents.md") || strings.Contains(low, "skill.md") ||
			strings.Contains(low, ".zshrc") || strings.Contains(low, ".bashrc") ||
			strings.Contains(low, ".numbat/") ||
			strings.Contains(low, ".zprofile") || strings.HasSuffix(low, ".mdc") {
			dir := filepath.Base(filepath.Dir(tok))
			base := filepath.Base(tok)
			if dir != "." && dir != "/" && dir != "" && (strings.HasPrefix(dir, ".") || strings.EqualFold(base, "SKILL.md")) {
				return dir + "/" + base
			}
			return base
		}
	}
	return ""
}

func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if idx := strings.Index(s, ". "); idx > 15 {
		s = s[:idx]
	}
	return strings.TrimRight(strings.TrimSpace(s), ".")
}

func cleanHeadline(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.Join(strings.Fields(s), " ")
	s = strings.TrimRight(s, ".")
	if len(s) > 105 {
		cut := s[:102]
		if sp := strings.LastIndexByte(cut, ' '); sp > 60 {
			cut = cut[:sp]
		}
		s = strings.TrimSpace(cut) + "..."
	}
	return s
}

func capitalizeFirst(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
