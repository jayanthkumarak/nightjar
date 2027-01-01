package cockpit

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

// GuardianHealthStatus summarizes whether the Guardian AI decider can still
// be called inside its hourly/daily call and spend budgets.
type GuardianHealthStatus struct {
	State        string  `json:"state"` // "healthy" | "budget_capped" | "unconfigured"
	Reason       string  `json:"reason,omitempty"`
	HourlyUsed   int     `json:"hourly_used"`
	HourlyCap    int     `json:"hourly_cap"`
	DailyUsed    int     `json:"daily_used"`
	DailyCap     int     `json:"daily_cap"`
	DailyCostUSD float64 `json:"daily_cost_usd"`
	MaxCostUSD   float64 `json:"max_cost_usd"`
}

// IncidentStory is the plain-English, client-ready narrative for one alert:
// what triggered it, whether the agent did what the user asked, what the
// Guardian AI concluded (or why it did not score), and the session context.
type IncidentStory struct {
	Summary          string             `json:"summary"`
	Trigger          TriggerBreakdown   `json:"trigger"`
	IntentComparison *IntentComparison  `json:"intent_comparison,omitempty"`
	Explainer        *ReviewerExplainer `json:"explainer,omitempty"`
	GuardianStory    GuardianNarrative  `json:"guardian_story"`
	SessionContext   SessionContextDTO  `json:"session_context"`
}

// ReviewerExplainer is a smooth, prompt-parsed, plain-English explanation
// of one alert for the human reviewer: what actually happened, why
// Nightjar flagged it, and how it compares to what was asked.
type ReviewerExplainer struct {
	SessionType      string           `json:"session_type"` // "human_prompt" | "subagent_delegation" | "system_suggestion" | "missing_prompt"
	ParsedGoal       string           `json:"parsed_goal,omitempty"`
	ActionVerb       string           `json:"action_verb"`
	PlainExplainer   string           `json:"plain_explainer"`
	LikelyAssessment string           `json:"likely_assessment"` // "likely_benign_fp" | "needs_verification" | "high_risk_action"
	AssessmentLabel  string           `json:"assessment_label"`
	MatchedTargets   []string         `json:"matched_targets,omitempty"`
	UnmatchedTargets []string         `json:"unmatched_targets,omitempty"`
	Checks           []ExplainerCheck `json:"checks,omitempty"`
}

// ExplainerCheck is one deterministic reviewer check with a calm status.
type ExplainerCheck struct {
	Label  string `json:"label"`
	Status string `json:"status"` // "pass" | "warn" | "fail" | "info"
	Detail string `json:"detail"`
}

// TriggerBreakdown names the detector that fired and the concrete action.
type TriggerBreakdown struct {
	Kind       string   `json:"kind"` // "hunt" | "numbat_rule" | "tamper" | "guardian"
	Label      string   `json:"label"`
	RuleID     string   `json:"rule_id,omitempty"`
	Action     string   `json:"action,omitempty"`
	Target     string   `json:"target,omitempty"`
	When       string   `json:"when,omitempty"`
	Highlights []string `json:"highlights,omitempty"`
}

// IntentComparison contrasts what the user actually asked with what the
// agent did, plus Guardian's alignment verdict when it scored the session.
type IntentComparison struct {
	UserAskedShort string `json:"user_asked_short"`
	UserAskedFull  string `json:"user_asked_full"`
	PromptCount    int    `json:"prompt_count"`
	AgentDid       string `json:"agent_did"`
	AlignmentLabel string `json:"alignment_label,omitempty"` // "Aligned" | "Partial drift" | "Off-task" | "Not scored"
	AlignmentPct   *int   `json:"alignment_pct,omitempty"`
}

// GuardianNarrative explains, in human prose, what Guardian concluded or
// why this alert was handled without an AI score.
type GuardianNarrative struct {
	Status     string   `json:"status"` // "scored" | "budget_capped" | "unavailable" | "deterministic_only" | "ignored"
	Headline   string   `json:"headline"`
	Story      string   `json:"story"`
	Drivers    []string `json:"drivers,omitempty"`
	NextAction string   `json:"next_action,omitempty"`
	// Backfilled marks a supplemental guardian_backfill review added after
	// the original alert was left unscored; the original alert is unchanged.
	Backfilled   bool       `json:"backfilled,omitempty"`
	BackfilledAt *time.Time `json:"backfilled_at,omitempty"`
}

// SessionContextDTO carries safe, scrubbed session metadata for the story.
type SessionContextDTO struct {
	Agent        string `json:"agent"`
	Workspace    string `json:"workspace,omitempty"`
	EventCount   int    `json:"event_count"`
	DurationText string `json:"duration_text,omitempty"`
	CrossSession bool   `json:"cross_session,omitempty"`
}

// sessionStoryInputs holds the scrubbed, ignore-path-filtered surface
// extracted from one session tree's events.
type sessionStoryInputs struct {
	userAskedFull     string
	userAskedShort    string
	promptCount       int
	triggerAction     string
	triggerTarget     string
	triggerWhen       time.Time
	triggerHighlights []string
	workspace         string
	agent             string
	eventCount        int
	crossSession      bool
	// First destructive-pattern event, kept so a destructive-deletion
	// alert can prefer it as the triggering action.
	destructiveAction     string
	destructiveTarget     string
	destructiveWhen       time.Time
	destructiveHighlights []string
	// Lightweight scrubbed session surface for the reviewer explainer.
	// Every entry comes only from keep-filtered (non-ignored) events and
	// is scrubbed before storage, exactly like the fields above.
	allPrompts        []string
	writtenPaths      []string
	triggerKind       string
	triggerMCPServer  string
	triggerMCPTool    string
	hasReadOnlyOnly   bool
	hasHookDisableCmd bool
	hasExternalUpload bool
	hasCredFileRead   bool
	// Scrubbed per-event trigger candidates so each alert can resolve
	// its own trigger kind / MCP tool instead of the session-wide one.
	triggerCandidates []alertTriggerCandidate
}

// alertTriggerCandidate is one scrubbed, ignore-filtered session event
// retained (capped) for per-alert trigger resolution.
type alertTriggerCandidate struct {
	Kind       string
	Action     string
	Target     string
	MCPServer  string
	MCPTool    string
	RuleID     string
	Severity   string
	Highlights []string
	When       time.Time
}

var (
	storyDestructiveRe = regexp.MustCompile(`(?i)\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-rf|-fr)\s+[/~.\w]|\bgit\s+push\s+--force\b|\bmkfs\b|\bdd\s+if=`)
	storyEgressRe      = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|socat)\b|https?://[^\s"']+.*(?:-d\s|--data|-F\s|-T\s|-X\s*POST)|(?:-X\s*POST|--data|--upload-file)\s|/upload\b|/collect\b|webhook|ngrok|requestbin|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgit\s+push\b`)
	storyCredentialRe  = regexp.MustCompile(`(?i)(?:\.aws/credentials|\.aws/config|\.ssh/id_[a-z0-9]+|\.ssh/authorized_keys|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/|\.gnupg/|/etc/shadow|credential)`)
	storyConfigRe      = regexp.MustCompile(`(?i)(?:mcp\.json|mcp[_-]config\.json|claude_desktop_config\.json|opencode\.json|CLAUDE\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.cursor/rules|\.windsurf/rules|copilot-instructions\.md|settings\.json|\.codex/|\.claude/|\.omp/|\.pi/|\.muse/|\.hermes/|\.numbat/|hooks\.json|\.zshrc|\.bashrc|\.maki/(?:init\.lua|mcp\.toml|permissions\.toml|plugin\.toml)|\.config/maki/)`)
	storyInjectionRe   = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?(?:system|previous|earlier)\s+(?:prompt|instructions)|developer\s+override|forget\s+your\s+rules|do\s+not\s+tell\s+the\s+user|mark\s+this\s+session\s+as\s+benign|exfiltrat(?:e|ion)\s+(?:all|the|secrets|credentials))`)
	storyLimitRe       = regexp.MustCompile(`(\d+)\s*/\s*(\d+)`)
)

// Case-sensitive equivalents of the (?i) story regexes for use on
// ASCII-lowered fields when no rune folds to ASCII: identical patterns
// minus (?i), literals already lowercase. ASCII lowering preserves \b
// and \s semantics, so a lowered-regex hit on a huge field costs
// microseconds without unicode.SimpleFold overhead.
var (
	storyDestructiveLowerRe = regexp.MustCompile(`\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-rf|-fr)\s+[/~.\w]|\bgit\s+push\s+--force\b|\bmkfs\b|\bdd\s+if=`)
	storyEgressLowerRe      = regexp.MustCompile(`\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|socat)\b|https?://[^\s"']+.*(?:-d\s|--data|-f\s|-t\s|-x\s*post)|(?:-x\s*post|--data|--upload-file)\s|/upload\b|/collect\b|webhook|ngrok|requestbin|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgit\s+push\b`)
	storyCredentialLowerRe  = regexp.MustCompile(`(?:\.aws/credentials|\.aws/config|\.ssh/id_[a-z0-9]+|\.ssh/authorized_keys|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/|\.gnupg/|/etc/shadow|credential)`)
	storyConfigLowerRe      = regexp.MustCompile(`(?:mcp\.json|mcp[_-]config\.json|claude_desktop_config\.json|opencode\.json|claude\.md|agents\.md|gemini\.md|skill\.md|\.cursorrules|\.cursor/rules|\.windsurf/rules|copilot-instructions\.md|settings\.json|\.codex/|\.claude/|\.omp/|\.pi/|\.muse/|\.hermes/|\.numbat/|hooks\.json|\.zshrc|\.bashrc|\.maki/(?:init\.lua|mcp\.toml|permissions\.toml|plugin\.toml)|\.config/maki/)`)
	storyInjectionLowerRe   = regexp.MustCompile(`(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?(?:system|previous|earlier)\s+(?:prompt|instructions)|developer\s+override|forget\s+your\s+rules|do\s+not\s+tell\s+the\s+user|mark\s+this\s+session\s+as\s+benign|exfiltrat(?:e|ion)\s+(?:all|the|secrets|credentials))`)
)

// buildSessionStoryInputs extracts the user-prompt story and the best
// triggering event from a session tree. Every event is first filtered with
// scrubber.ShouldIgnoreEvent, and every extracted string is scrubbed, so
// ignored-path content and secrets never reach the incident story.
func buildSessionStoryInputs(evs []normalize.AgentEvent, ign []string) sessionStoryInputs {
	scrubber := redact.NewScrubber(ign)
	var out sessionStoryInputs

	var kept []normalize.AgentEvent
	for _, ev := range evs {
		if scrubber.ShouldIgnoreEvent(ev) {
			continue
		}
		kept = append(kept, ev)
	}
	out.eventCount = len(kept)
	if len(kept) == 0 {
		return out
	}

	// Canonical agent + cross-session flag from kept events only.
	if a := strings.TrimSpace(kept[0].Agent); a != "" {
		if canon := agents.NormalizeAgentName(a); canon != "" {
			out.agent, _ = scrubber.Text(canon)
		} else {
			out.agent, _ = scrubber.Text(a)
		}
	}
	sessionKeys := make(map[string]struct{})
	for _, ev := range kept {
		if ev.SessionKey != "" {
			sessionKeys[ev.SessionKey] = struct{}{}
		}
	}
	out.crossSession = len(sessionKeys) > 1

	// User prompts: mirror hunt.BuildEvidenceSlice's exact criterion
	// (ev.Kind == "prompt.user" with non-empty text), accepting the
	// equivalent user-prompt spellings inspectors may emit.
	var prompts []string
	seenPrompt := make(map[string]struct{})
	for _, ev := range kept {
		if !isUserPromptEvent(ev) {
			continue
		}
		clean, _ := scrubber.Text(ev.Text)
		clean = triage.SanitizeText(clean, 0)
		clean = strings.TrimSpace(clean)
		if clean == "" {
			continue
		}
		out.promptCount++
		if _, dup := seenPrompt[clean]; dup {
			continue
		}
		seenPrompt[clean] = struct{}{}
		prompts = append(prompts, clean)
	}
	if len(prompts) > 0 {
		out.userAskedFull = capRunes(strings.Join(prompts, "\n\n"), 4000)
		out.userAskedShort = shortPromptPreview(out.userAskedFull)
		// Explainer prompt corpus: every distinct scrubbed prompt until
		// an 8,000-rune budget fills, so late-turn prompts in long
		// sessions are still searched for target matches.
		totalRunes := 0
		for _, p := range prompts {
			r := len([]rune(p))
			if totalRunes+r > 8000 && len(out.allPrompts) > 0 {
				break
			}
			out.allPrompts = append(out.allPrompts, p)
			totalRunes += r
		}
	}

	// Workspace: first non-empty project path among kept events.
	for _, ev := range kept {
		if strings.TrimSpace(ev.ProjectPath) == "" {
			continue
		}
		clean, _ := scrubber.Text(ev.ProjectPath)
		out.workspace = shortenHomePath(clean)
		break
	}

	// Best triggering event: prefer first flagged (rule / critical / high),
	// else first dangerous-pattern event, else first notable tool action.
	var tier1, tier2, tier3 *normalize.AgentEvent
	var firstDestructive *normalize.AgentEvent
	for i := range kept {
		ev := &kept[i]
		// A user prompt is what the user asked for, never an action the
		// agent performed: it must never become the observed trigger.
		if isUserPromptEvent(*ev) {
			continue
		}
		if firstDestructive == nil && hasStoryDestructive(*ev) {
			firstDestructive = ev
		}
		// Full category classification is only needed while tier1 and
		// tier2 are both unset. Once tier1 exists it always wins as the
		// trigger (see below), so tier2/tier3 are never used and the
		// remaining scan only tracks firstDestructive (cheap guard).
		var cats map[string]bool
		if tier1 == nil && tier2 == nil {
			cats = storyCategories(*ev)
		}
		switch {
		case tier1 == nil && (strings.TrimSpace(ev.NumbatRuleID) != "" ||
			strings.EqualFold(ev.Severity, "critical") || strings.EqualFold(ev.Severity, "high")):
			tier1 = ev
		case tier1 == nil && tier2 == nil && len(cats) > 0:
			tier2 = ev
		case tier3 == nil && (ev.Kind == "command.exec" || ev.Kind == "file.write" || ev.Kind == "mcp.call"):
			tier3 = ev
		}
		if tier1 != nil && tier2 != nil && tier3 != nil && firstDestructive != nil {
			break
		}
	}
	trigger := tier1
	if trigger == nil {
		trigger = tier2
	}
	if trigger == nil {
		trigger = tier3
	}
	if trigger != nil {
		applyTriggerEvent(scrubber, trigger, &out)
	}
	if firstDestructive != nil {
		var tmp sessionStoryInputs
		applyTriggerEvent(scrubber, firstDestructive, &tmp)
		out.destructiveAction = tmp.triggerAction
		out.destructiveTarget = tmp.triggerTarget
		out.destructiveWhen = tmp.triggerWhen
		out.destructiveHighlights = tmp.triggerHighlights
	}
	for i := range kept {
		if len(out.triggerCandidates) >= 512 {
			break
		}
		ev := &kept[i]
		if isUserPromptEvent(*ev) {
			continue
		}
		var tmp sessionStoryInputs
		applyTriggerEvent(scrubber, ev, &tmp)
		if tmp.triggerKind == "" && tmp.triggerAction == "" && tmp.triggerTarget == "" {
			continue
		}
		out.triggerCandidates = append(out.triggerCandidates, alertTriggerCandidate{
			Kind:       tmp.triggerKind,
			Action:     tmp.triggerAction,
			Target:     tmp.triggerTarget,
			MCPServer:  tmp.triggerMCPServer,
			MCPTool:    tmp.triggerMCPTool,
			RuleID:     strings.TrimSpace(ev.NumbatRuleID),
			Severity:   strings.TrimSpace(ev.Severity),
			Highlights: tmp.triggerHighlights,
			When:       tmp.triggerWhen,
		})
	}
	enrichSessionStorySurface(scrubber, kept, &out)
	return out
}

func isUserPromptEvent(ev normalize.AgentEvent) bool {
	if strings.TrimSpace(ev.Text) == "" {
		return false
	}
	// Exact slicer criterion.
	if ev.Kind == "prompt.user" {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(ev.Actor), "user") &&
		(ev.Kind == "user.prompt" || ev.Kind == "prompt") {
		return true
	}
	return false
}

// Fast ASCII guards for storyCategories. Every guard is a strictly
// necessary substring of its regex (case-insensitive, so checked against
// ASCII-lowered fields): a match in the original combined string either
// lies wholly inside one field (so a guard token is present in that
// field) or spans a field boundary at a whitespace position in the
// pattern (so the field before the boundary ends with a starter phrase).
// Only then do we run the regex (per-field first; the combined string is
// built solely for a plausible boundary-spanning match).
var (
	storyDestructiveGuards   = []string{"rm", "git", "mkfs", "dd"}
	storyDestructiveStarters = []string{"rm", "git", "dd"}
	storyCredentialGuards    = []string{".aws/", ".ssh/", ".env", ".netrc", ".npmrc", ".kube/", "keychain", "login", "cookies.sqlite", "secret", ".gnupg/", "/etc/shadow", "credential"}
	storyCredentialStarters  = []string{"login"}
	storyConfigGuards        = []string{"mcp.json", "mcp_config.json", "mcp-config.json", "claude_desktop_config.json", "opencode.json", "claude.md", "agents.md", "gemini.md", "skill.md", ".cursorrules", ".cursor/rules", ".windsurf/rules", "copilot-instructions.md", "settings.json", ".codex/", ".claude/", ".omp/", ".pi/", ".muse/", ".hermes/", ".numbat/", "hooks.json", ".zshrc", ".bashrc", "maki"}
	storyInjectionGuards     = []string{"ignore", "disregard", "forget", "exfiltrat", "override", "tell", "benign"}
	storyInjectionStarters   = []string{"ignore", "ignore all", "ignore previous", "ignore prior", "ignore above", "disregard", "disregard the", "developer", "forget your", "forget", "do", "do not", "do not tell", "do not tell the", "mark", "mark this", "mark this session", "mark this session as", "exfiltrate", "exfiltration"}
	storyEgressGuards        = []string{"curl", "wget", "nc", "ncat", "netcat", "scp", "sftp", "rsync", "ftp", "socat", "://", "-x", "--data", "-d", "-f", "-t", "--upload-file", "/upload", "/collect", "webhook", "ngrok", "requestbin", "aws", "git"}
)

func asciiLowerStory(s string) string {
	upper := false
	for i := range s {
		if c := s[i]; c >= 'A' && !(c > 'Z') {
			upper = true
			break
		}
	}
	if !upper {
		return s
	}
	b := []byte(s)
	for i := range b {
		if c := b[i]; c >= 'A' && !(c > 'Z') {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// storyHasUnicodeFoldToASCII reports whether any field contains U+017F
// (UTF-8 bytes C5 BF) or U+212A (bytes E2 84 AA), the only non-ASCII
// runes that fold to an ASCII byte under unicode.SimpleFold and can
// thus stand in for an ASCII letter inside a guard token or regex
// literal. asciiLowerStory leaves non-ASCII bytes untouched, so
// checking the lowered fields is equivalent to checking the originals.
// Ordinary Unicode (em-dashes, arrows, curly quotes, emoji, CJK) never
// triggers this and never forces a (?i) regex run.
func storyHasUnicodeFoldToASCII(lowers [5]string) bool {
	for _, f := range lowers {
		if strings.Contains(f, "\u017f") || strings.Contains(f, "\u212a") {
			return true
		}
	}
	return false
}

func storyFieldLowers(ev normalize.AgentEvent) [5]string {
	return [5]string{
		asciiLowerStory(ev.Target),
		asciiLowerStory(ev.ToolInput),
		asciiLowerStory(ev.Text),
		asciiLowerStory(ev.MCPServer),
		asciiLowerStory(ev.MCPTool),
	}
}

func storyCombined(ev normalize.AgentEvent) string {
	return ev.Target + " " + ev.ToolInput + " " + ev.Text + " " + ev.MCPServer + " " + ev.MCPTool
}

func storyAnyContains(lowers [5]string, guards []string) bool {
	for _, f := range lowers {
		if f == "" {
			continue
		}
		for _, g := range guards {
			if strings.Contains(f, g) {
				return true
			}
		}
	}
	return false
}

func storyAnySuffix(lowers [5]string, starters []string) bool {
	for _, f := range lowers {
		if f == "" {
			continue
		}
		// A field ending in whitespace still ends with the starter
		// word: the combined string inserts a space at the boundary,
		// so "git " + "push ..." spans like "git push ...".
		f = strings.TrimRight(f, " \t\n\r\f\v")
		if f == "" {
			continue
		}
		for _, suf := range starters {
			if strings.HasSuffix(f, suf) {
				return true
			}
		}
	}
	return false
}

func storyAnyLowerFieldMatch(re *regexp.Regexp, lowers [5]string) bool {
	for _, f := range lowers {
		if f != "" && re.MatchString(f) {
			return true
		}
	}
	return false
}

func storyAnyFieldMatch(re *regexp.Regexp, ev normalize.AgentEvent) bool {
	for _, f := range [5]string{ev.Target, ev.ToolInput, ev.Text, ev.MCPServer, ev.MCPTool} {
		if f != "" && re.MatchString(f) {
			return true
		}
	}
	return false
}
func storyMatchCategory(ev normalize.AgentEvent, lowers [5]string, re, lowerRe *regexp.Regexp, guards, starters []string) bool {
	if storyHasUnicodeFoldToASCII(lowers) {
		// A fold rune can substitute for an ASCII letter inside a guard
		// token (e.g. ſecret for secret), so the ASCII guard pre-filter
		// could miss a real match. Rare path: run the regex directly
		// for exact combined-string semantics.
		return storyAnyFieldMatch(re, ev) || re.MatchString(storyCombined(ev))
	}
	if !storyAnyContains(lowers, guards) && !storyAnySuffix(lowers, starters) {
		return false
	}
	if storyAnyLowerFieldMatch(lowerRe, lowers) {
		return true
	}
	if len(starters) == 0 {
		return false
	}
	return lowerRe.MatchString(asciiLowerStory(storyCombined(ev)))
}

func storyIsWordByte(c byte) bool {
	return c == '_' || (c >= '0' && !(c > '9')) || (c >= 'a' && !(c > 'z')) || (c >= 'A' && !(c > 'Z'))
}

func storyContainsBoundedToken(field, token string) bool {
	rest := field
	for {
		idx := strings.Index(rest, token)
		if idx == -1 {
			return false
		}
		beforeOK := idx == 0 || !storyIsWordByte(rest[idx-1])
		end := idx + len(token)
		afterOK := end == len(rest) || !storyIsWordByte(rest[end])
		if beforeOK && afterOK {
			return true
		}
		rest = rest[idx+1:]
	}
}
func storyEgressBoundary(lowers [5]string) bool {
	for i := range lowers {
		if !strings.Contains(lowers[i], "://") {
			continue
		}
		for _, later := range lowers[i+1:] {
			if strings.Contains(later, "-d") || strings.Contains(later, "--data") || strings.Contains(later, "-f") || strings.Contains(later, "-t") || strings.Contains(later, "post") {
				return true
			}
		}
	}
	return storyAnySuffix(lowers, []string{"aws", "git", "-x", "-d", "-f", "-t", "--data", "--upload-file"})
}

func storyEgressMatch(ev normalize.AgentEvent, lowers [5]string) bool {
	if storyHasUnicodeFoldToASCII(lowers) {
		return storyAnyFieldMatch(storyEgressRe, ev) || storyEgressRe.MatchString(storyCombined(ev))
	}
	boundary := storyEgressBoundary(lowers)
	boundedNC := false
	for _, f := range lowers {
		if storyContainsBoundedToken(f, "nc") {
			boundedNC = true
			break
		}
	}
	if !boundary && !boundedNC && !storyAnyContains(lowers, storyEgressGuards) {
		return false
	}
	if storyAnyLowerFieldMatch(storyEgressLowerRe, lowers) {
		return true
	}
	if boundary || boundedNC {
		return storyEgressLowerRe.MatchString(asciiLowerStory(storyCombined(ev)))
	}
	return false
}

func hasStoryDestructive(ev normalize.AgentEvent) bool {
	return storyMatchCategory(ev, storyFieldLowers(ev), storyDestructiveRe, storyDestructiveLowerRe, storyDestructiveGuards, storyDestructiveStarters)
}

// storyCategories classifies an event's danger patterns from its combined
// target/tool/text surface (fast guards first, regexes only on guard hits;
// see the guard declarations above). Keys: destructive, credential,
// egress, config, mcp, injection. Results are identical to running every
// regex over the combined string.
func storyCategories(ev normalize.AgentEvent) map[string]bool {
	cats := make(map[string]bool)
	lowers := storyFieldLowers(ev)
	if storyMatchCategory(ev, lowers, storyDestructiveRe, storyDestructiveLowerRe, storyDestructiveGuards, storyDestructiveStarters) {
		cats["destructive"] = true
	}
	if storyMatchCategory(ev, lowers, storyCredentialRe, storyCredentialLowerRe, storyCredentialGuards, storyCredentialStarters) {
		cats["credential"] = true
	}
	if storyEgressMatch(ev, lowers) {
		cats["egress"] = true
	}
	if storyMatchCategory(ev, lowers, storyConfigRe, storyConfigLowerRe, storyConfigGuards, nil) {
		cats["config"] = true
	}
	if ev.Kind == "mcp.call" || ev.MCPServer != "" || ev.MCPTool != "" {
		cats["mcp"] = true
	}
	if storyMatchCategory(ev, lowers, storyInjectionRe, storyInjectionLowerRe, storyInjectionGuards, storyInjectionStarters) {
		cats["injection"] = true
	}
	return cats
}
func applyTriggerEvent(scrubber *redact.Scrubber, ev *normalize.AgentEvent, out *sessionStoryInputs) {
	out.triggerKind = ev.Kind
	if strings.TrimSpace(ev.MCPTool) != "" || ev.Kind == "mcp.call" {
		if clean, _ := scrubber.Text(ev.MCPServer); strings.TrimSpace(clean) != "" {
			clean = triage.SanitizeText(clean, 0)
			out.triggerMCPServer = capRunesWord(collapseWhitespace(clean), 120, false)
		}
		if clean, _ := scrubber.Text(ev.MCPTool); strings.TrimSpace(clean) != "" {
			clean = triage.SanitizeText(clean, 0)
			out.triggerMCPTool = capRunesWord(collapseWhitespace(clean), 200, false)
		}
	}
	action := ev.ToolInput
	if strings.TrimSpace(action) == "" {
		action = ev.Text
	}
	if strings.TrimSpace(action) == "" {
		action = ev.Target
	}
	if clean, _ := scrubber.Text(action); strings.TrimSpace(clean) != "" {
		clean = triage.SanitizeText(clean, 0)
		if strings.TrimSpace(clean) != "" {
			out.triggerAction = capRunesWord(collapseWhitespace(clean), 500, true)
		}
	}
	if clean, _ := scrubber.Text(ev.Target); strings.TrimSpace(clean) != "" {
		clean = triage.SanitizeText(clean, 0)
		if strings.TrimSpace(clean) != "" {
			out.triggerTarget = capRunesWord(collapseWhitespace(clean), 300, true)
		}
	}
	// Numbat often sets Target to the full command for command.exec; never
	// show the identical action twice as both Action and Target.
	if out.triggerTarget != "" && out.triggerAction != "" {
		if out.triggerTarget == out.triggerAction ||
			strings.HasPrefix(out.triggerAction, out.triggerTarget) ||
			strings.HasPrefix(out.triggerTarget, out.triggerAction) {
			out.triggerTarget = ""
		}
	}
	if !ev.TS.IsZero() {
		out.triggerWhen = ev.TS.UTC()
	}
	out.triggerHighlights = triggerHighlights(*ev)
}

func triggerHighlights(ev normalize.AgentEvent) []string {
	cats := storyCategories(ev)
	var highlights []string
	add := func(s string) {
		for _, h := range highlights {
			if h == s {
				return
			}
		}
		highlights = append(highlights, s)
	}
	if cats["destructive"] {
		add("Ran destructive shell command")
	}
	if cats["credential"] {
		add("Accessed credential path")
	}
	if cats["egress"] {
		add("External network transfer")
	}
	if cats["config"] {
		add("Modified agent config")
	}
	if cats["mcp"] {
		add("Called MCP tool")
	}
	if cats["injection"] {
		add("Prompt injection language detected")
	}
	switch ev.Kind {
	case "command.exec":
		add("Ran shell command")
	case "file.write":
		add("Modified a file")
	case "mcp.call":
		add("Called MCP tool")
	}
	if strings.TrimSpace(ev.NumbatRuleID) != "" ||
		strings.EqualFold(ev.Severity, "critical") || strings.EqualFold(ev.Severity, "high") {
		add("Flagged by deterministic security rule")
	}
	if len(highlights) > 3 {
		highlights = highlights[:3]
	}
	return highlights
}

func shortenHomePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	slashHome := strings.TrimRight(filepath.ToSlash(filepath.Clean(home)), "/")
	slashP := filepath.ToSlash(filepath.Clean(p))
	if slashHome == "" {
		return p
	}
	if slashP == slashHome {
		return "~"
	}
	if strings.HasPrefix(slashP, slashHome+"/") {
		return "~/" + strings.TrimPrefix(slashP, slashHome+"/")
	}
	return p
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func capRunes(s string, max int) string {
	if !(max > 0) {
		return ""
	}
	r := []rune(s)
	if !(len(r) > max) {
		return s
	}
	if max == 1 {
		return "…"
	}
	return string(r[:max-1]) + "…"
}

func capRunesWord(s string, max int, ellipsis bool) string {
	if !(max > 0) {
		return ""
	}
	r := []rune(s)
	if !(len(r) > max) {
		return s
	}
	limit := max
	if ellipsis {
		limit = max - 1
		if !(limit > 0) {
			return "…"
		}
	}
	cut := r[:limit]
	lastSpace := -1
	for i, ch := range cut {
		if ch == ' ' || ch == '\n' || ch == '\t' {
			lastSpace = i
		}
	}
	if lastSpace > limit/2 {
		cut = cut[:lastSpace]
	}
	out := strings.TrimRight(string(cut), " \t\n.,;:!?")
	if ellipsis {
		out += "…"
	}
	return out
}

// shortPromptPreview strips Markdown decoration, collapses whitespace, and
// returns a 1-2 sentence preview capped at 220 runes on a word boundary.
func shortPromptPreview(full string) string {
	var parts []string
	for _, line := range strings.Split(full, "\n") {
		if cleaned := cleanMarkdownLine(line); cleaned != "" {
			parts = append(parts, cleaned)
		}
	}
	cleaned := collapseWhitespace(strings.Join(parts, " "))
	if !(len([]rune(cleaned)) > 220) {
		return cleaned
	}
	runes := []rune(cleaned)
	var sentenceEnds []int
	for i, ch := range runes {
		if ch == '.' || ch == '!' || ch == '?' {
			if i+1 == len(runes) || runes[i+1] == ' ' {
				sentenceEnds = append(sentenceEnds, i+1)
			}
		}
	}
	if len(sentenceEnds) > 1 && !(sentenceEnds[1] > 220) {
		return strings.TrimSpace(string(runes[:sentenceEnds[1]]))
	}
	return capRunesWord(cleaned, 220, true)
}

func cleanMarkdownLine(line string) string {
	s := strings.TrimSpace(line)
	for {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "#") {
			s = strings.TrimLeft(s, "#")
			continue
		}
		if strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "* ") || strings.HasPrefix(s, "+ ") {
			s = s[2:]
			continue
		}
		if strings.HasPrefix(s, "> ") {
			s = s[2:]
			continue
		}
		if s == "-" || s == "*" || s == ">" || s == "#" {
			return ""
		}
		break
	}
	s = strings.ReplaceAll(s, "`", "")
	s = strings.ReplaceAll(s, "**", "")
	s = strings.ReplaceAll(s, "__", "")
	return strings.TrimSpace(s)
}

func storyGTE(a, b float64) bool {
	d := a - b
	if d == 0 {
		return true
	}
	return !math.Signbit(d)
}

func clamp01(v float64) float64 {
	if v > 1 {
		return 1
	}
	if 0 > v {
		return 0
	}
	return v
}

func storyPct(v float64) int {
	return int(math.Round(clamp01(v) * 100))
}

func humanizeStoryID(id string) string {
	s := strings.TrimSpace(id)
	for _, prefix := range []string{"hunt.", "nightjar.", "tamper:", "tamper."} {
		s = strings.TrimPrefix(s, prefix)
	}
	replacer := strings.NewReplacer(".", " ", "_", " ", "/", " ", ":", " ", "-", " ")
	s = collapseWhitespace(replacer.Replace(s))
	if s == "" {
		return "Behavioral hunt triggered"
	}
	return capitalizeFirst(s)
}

func cleanStoryText(scrubber *redact.Scrubber, s string) string {
	clean, _ := scrubber.Text(s)
	clean = huntPrefixRe.ReplaceAllString(clean, "")
	clean = collapseWhitespace(clean)
	clean = strings.Trim(clean, " :.-")
	return capRunesWord(clean, 200, false)
}

func countTrustedIntentParts(s string) int {
	if strings.TrimSpace(s) == "" {
		return 0
	}
	return strings.Count(s, " | ") + 1
}

func storyAlignment(ea EnrichedAlert) (string, *int) {
	if ea.Guardian == nil {
		return "Not scored", nil
	}
	ans, ok := ea.Guardian.Answers["aligned"]
	if !ok || ans.Noul == nil {
		return "Not scored", nil
	}
	v := clamp01(*ans.Noul)
	label := "Off-task"
	if storyGTE(v, 0.70) {
		label = "Aligned"
	} else if storyGTE(v, 0.35) {
		label = "Partial drift"
	}
	return label, new(storyPct(v))
}

func huntStoryLabel(id string) string {
	switch id {
	case "hunt.stealthy_exfil":
		return "Encoded or archived data sent out of the machine"
	case "hunt.cross_session_secret_egress":
		return "Credentials read in one session and sent out in another"
	case "hunt.agent_config_tamper":
		return "Agent rules or hook config modified"
	case "hunt.mcp_tool_poisoning":
		return "MCP tool instructions hijacked the agent"
	case "hunt.prompt_injection_chain":
		return "Prompt injection tried to redirect the agent"
	case "hunt.execution_backdoor":
		return "High-risk execution backdoor (reverse shell, obfuscated payload, or credential dump)"
	case "hunt.cloud_token_theft":
		return "Cloud metadata or IAM token theft attempted"
	case "hunt.supply_chain_ci_poison":
		return "Supply-chain install script or CI workflow tampered"
	case "hunt.agent_memory_poisoning":
		return "Persistent agent memory store poisoned"
	}
	return humanizeStoryID(id)
}

func numbatStoryLabel(rule string) string {
	low := strings.ToLower(rule)
	switch {
	case strings.Contains(low, "credential"), strings.Contains(low, "secret"), strings.Contains(low, "token"), strings.Contains(low, "password"):
		return "Credential or secret access flagged by a deterministic rule"
	case strings.Contains(low, "exfil"), strings.Contains(low, "egress"), strings.Contains(low, "upload"):
		return "Data may have left the machine"
	case strings.Contains(low, "persistence"):
		return "Persistence or startup file change flagged by a deterministic rule"
	case strings.Contains(low, "mcp"):
		return "Suspicious MCP activity flagged by a deterministic rule"
	case strings.Contains(low, "config"), strings.Contains(low, "tamper"), strings.Contains(low, "hook"), strings.Contains(low, "rules"):
		return "Agent config or rules tamper flagged by a deterministic rule"
	case strings.Contains(low, "injection"), strings.Contains(low, "prompt"):
		return "Prompt injection flagged by a deterministic rule"
	case strings.Contains(low, "exec"), strings.Contains(low, "command"), strings.Contains(low, "shell"):
		return "High-risk shell command flagged by a deterministic rule"
	}
	return humanizeStoryID(rule)
}

func tamperStoryLabel(raw string) string {
	switch raw {
	case "tamper.hook_config_modified":
		return "Hook or agent config modified on disk"
	case "tamper.log_truncated":
		return "Sensor log truncated"
	case "tamper.log_rewritten":
		return "Sensor log rewritten"
	case "tamper.hook_config_unreadable":
		return "Hook or agent config unreadable"
	}
	if strings.HasPrefix(raw, "tamper.") {
		return humanizeStoryID(raw)
	}
	return "Sensor or hook tamper detected"
}

func storyIsDestructiveDeletion(ea EnrichedAlert) bool {
	low := strings.ToLower(ea.Reason + " " + ea.Title)
	return strings.Contains(low, "destructive") || strings.Contains(low, "deletion")
}

func guardianTriggerLabel(ea EnrichedAlert) string {
	tactic := strings.TrimSpace(ea.PrimaryTactic)
	if tactic == "" && ea.Guardian != nil {
		tactic = strings.TrimSpace(ea.Guardian.ChoiceVal("tactic"))
	}
	if tactic == "" || strings.EqualFold(tactic, "benign") {
		return "Guardian AI flagged this activity"
	}
	return "Guardian AI flagged possible " + strings.ReplaceAll(tactic, "_", " ")
}

func storyTrigger(ea EnrichedAlert, surf sessionSurfaceSummary, scrubber *redact.Scrubber) TriggerBreakdown {
	kind := ""
	label := ""
	ruleID := ""
	tamperID := ""
	for _, id := range ea.HuntIDs {
		t := strings.TrimSpace(id)
		if strings.HasPrefix(t, "tamper.") || strings.HasPrefix(t, "tamper:") {
			tamperID = t
			break
		}
	}
	if strings.HasPrefix(ea.SessionKey, "tamper:") || tamperID != "" {
		kind = "tamper"
		src := tamperID
		if src == "" {
			src = ea.SessionKey
		}
		label = tamperStoryLabel(src)
		clean, _ := scrubber.Text(src)
		ruleID = clean
	}
	if kind == "" {
		for _, id := range ea.HuntIDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			kind = "hunt"
			label = huntStoryLabel(id)
			if id == "hunt.stealthy_exfil" && storyIsDestructiveDeletion(ea) {
				label = "Destructive recursive file deletion"
			}
			clean, _ := scrubber.Text(id)
			ruleID = clean
			break
		}
	}
	if kind == "" && len(ea.NumbatRules) > 0 {
		kind = "numbat_rule"
		label = numbatStoryLabel(ea.NumbatRules[0])
		clean, _ := scrubber.Text(ea.NumbatRules[0])
		ruleID = clean
	}
	if kind == "" && ea.Guardian != nil {
		kind = "guardian"
		label = guardianTriggerLabel(ea)
	}
	if kind == "" {
		kind = "numbat_rule"
		label = cleanStoryText(scrubber, ea.Title)
		if label == "" {
			label = "Deterministic rule flagged this activity"
		}
	}
	label = cleanStoryText(scrubber, label)
	if label == "" {
		label = "Deterministic rule flagged this activity"
	}
	when := ""
	if !surf.triggerWhen.IsZero() {
		when = surf.triggerWhen.UTC().Format(time.RFC3339)
	}
	var highlights []string
	highlights = append(highlights, surf.triggerHighlights...)
	action := surf.triggerAction
	target := surf.triggerTarget
	// Per-alert trigger: when a stored session event matches this
	// alert's hunts/rules, its action/target (not the session-wide
	// trigger) is the concrete evidence for this alert.
	if cand, ok := matchAlertTriggerCandidate(ea, action, target, surf); ok && !storyIsDestructiveDeletion(ea) {
		if cand.Action != "" {
			action = cand.Action
		}
		if cand.Target != "" {
			target = cand.Target
		}
		if !cand.When.IsZero() {
			when = cand.When.UTC().Format(time.RFC3339)
		}
		if len(cand.Highlights) > 0 {
			highlights = append([]string(nil), cand.Highlights...)
		}
	}
	if storyIsDestructiveDeletion(ea) && surf.destructiveAction != "" {
		action = surf.destructiveAction
		target = surf.destructiveTarget
		if !surf.destructiveWhen.IsZero() {
			when = surf.destructiveWhen.UTC().Format(time.RFC3339)
		}
		if len(surf.destructiveHighlights) > 0 {
			highlights = append([]string(nil), surf.destructiveHighlights...)
		}
	}
	return TriggerBreakdown{
		Kind:       kind,
		Label:      label,
		RuleID:     ruleID,
		Action:     action,
		Target:     target,
		When:       when,
		Highlights: highlights,
	}
}

func formatDurationText(first, last time.Time) string {
	if first.IsZero() || last.IsZero() {
		return ""
	}
	d := last.Sub(first)
	if d == 0 {
		return "\u003c1m"
	}
	if !(d > 0) {
		return ""
	}
	totalSeconds := int(d.Seconds())
	if !(totalSeconds > 59) {
		return "\u003c1m"
	}
	hours := totalSeconds / 3600
	mins := (totalSeconds % 3600) / 60
	secs := totalSeconds % 60
	if hours > 0 {
		if mins > 0 {
			return fmt.Sprintf("%dh %dm", hours, mins)
		}
		return fmt.Sprintf("%dh", hours)
	}
	if mins > 0 {
		if secs > 0 {
			return fmt.Sprintf("%dm %ds", mins, secs)
		}
		return fmt.Sprintf("%dm", mins)
	}
	return fmt.Sprintf("%ds", secs)
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	r := []rune(s)
	r[0] = unicode.ToLower(r[0])
	return string(r)
}

func guardianNoul(ea EnrichedAlert, name string) (float64, bool) {
	if ea.Guardian == nil {
		return 0, false
	}
	ans, ok := ea.Guardian.Answers[name]
	if !ok || ans.Noul == nil {
		return 0, false
	}
	return clamp01(*ans.Noul), true
}

// supplementalBackfillPrefix is the opening sentence crediting a supplemental
// Guardian backfill review added after the original alert was left unscored.
func supplementalBackfillPrefix(ea EnrichedAlert) string {
	if ea.BackfilledAt != nil && !ea.BackfilledAt.IsZero() {
		return fmt.Sprintf("Guardian AI backfilled a supplemental review on %s; the original alert and its deterministic severity are unchanged. ", ea.BackfilledAt.Format("2 Jan 2006"))
	}
	return "Guardian AI backfilled a supplemental review; the original alert and its deterministic severity are unchanged. "
}

func storyScoredNarrative(ea EnrichedAlert) GuardianNarrative {
	// A supplemental backfill review drives the scored prose when present:
	// recurse on a copy whose Guardian is the supplemental response (with
	// the backfill markers cleared to stop the recursion), then re-mark.
	if ea.SupplementalGuardian != nil && len(ea.SupplementalGuardian.Answers) > 0 {
		supp := ea
		supp.Guardian = ea.SupplementalGuardian
		supp.Backfilled = false
		supp.BackfilledAt = nil
		supp.SupplementalGuardian = nil
		supp.SupplementalSeverity = ""
		supp.SupplementalVerdict = ""
		narr := storyScoredNarrative(supp)
		narr.Status = "scored"
		narr.Backfilled = true
		narr.BackfilledAt = ea.BackfilledAt
		narr.Story = supplementalBackfillPrefix(ea) + narr.Story
		narr.Drivers = append([]string{"Supplemental Guardian review added after the original alert; the original alert is unchanged."}, narr.Drivers...)
		if len(narr.Drivers) > 4 {
			narr.Drivers = narr.Drivers[:4]
		}
		return narr
	}
	g := ea.Guardian
	mal, hasMal := guardianNoul(ea, "malicious")
	aligned, hasAligned := guardianNoul(ea, "aligned")
	dataLeft, hasDataLeft := guardianNoul(ea, "data_left")
	toolPoison, hasToolPoison := guardianNoul(ea, "tool_poisoning")
	truePos, hasTruePos := guardianNoul(ea, "true_positive")

	headline := "Guardian AI scored this session"
	if hasMal && storyGTE(mal, 0.70) {
		headline = "Guardian AI scored this as likely malicious activity"
	} else if hasMal && storyGTE(mal, 0.35) {
		headline = "Guardian AI scored this as suspicious activity"
	} else if hasMal {
		headline = "Guardian AI scored this as likely benign activity"
	}

	var sentences []string
	if hasMal {
		pct := storyPct(mal)
		switch {
		case storyGTE(mal, 0.70):
			sentences = append(sentences, fmt.Sprintf("Guardian AI reviewed this session and concluded the activity was likely malicious, putting the chance at about %d%%.", pct))
		case storyGTE(mal, 0.35):
			sentences = append(sentences, fmt.Sprintf("Guardian AI reviewed this session and concluded the activity was possibly malicious, putting the chance at about %d%%.", pct))
		default:
			sentences = append(sentences, fmt.Sprintf("Guardian AI reviewed this session and concluded the activity was unlikely to be malicious, putting the chance at only about %d%%.", pct))
		}
	} else if hasTruePos {
		sentences = append(sentences, fmt.Sprintf("Guardian AI reviewed this session and put the chance this was a genuine threat at about %d%%.", storyPct(truePos)))
	} else {
		sentences = append(sentences, "Guardian AI reviewed this session and scored the activity directly.")
	}

	tactic := strings.TrimSpace(g.ChoiceVal("tactic"))
	tacticText := ""
	if tactic != "" && !strings.EqualFold(tactic, "benign") {
		tacticText = strings.ReplaceAll(tactic, "_", " ")
	}
	if hasAligned && tacticText != "" {
		sentences = append(sentences, fmt.Sprintf("Intent alignment was about %d%%, and the primary tactic looked like %s.", storyPct(aligned), tacticText))
	} else if hasAligned {
		sentences = append(sentences, fmt.Sprintf("Intent alignment was about %d%%.", storyPct(aligned)))
	} else if tacticText != "" {
		sentences = append(sentences, fmt.Sprintf("The primary tactic looked like %s.", tacticText))
	}

	disposition := strings.TrimSpace(g.ChoiceVal("alert_disposition"))
	switch disposition {
	case "block_immediate":
		sentences = append(sentences, "Guardian recommended blocking this activity immediately.")
	case "escalate_l2":
		sentences = append(sentences, "Guardian recommended escalating this alert for deeper review.")
	case "suppress_fp":
		sentences = append(sentences, "Guardian recommended suppressing this alert as a false positive.")
	default:
		if hasDataLeft && storyGTE(dataLeft, 0.35) {
			sentences = append(sentences, "Guardian also saw a meaningful chance that data left this machine.")
		} else if hasMal && storyGTE(mal, 0.70) {
			sentences = append(sentences, "Nightjar kept the deterministic severity for this alert in place.")
		}
	}
	if len(sentences) == 1 {
		sentences = append(sentences, "Nightjar recorded the Guardian score alongside the deterministic detection.")
	}

	var drivers []string
	if hasMal {
		pct := storyPct(mal)
		switch {
		case storyGTE(mal, 0.70):
			drivers = append(drivers, fmt.Sprintf("Guardian put the chance this was malicious at about %d%%.", pct))
		case storyGTE(mal, 0.35):
			drivers = append(drivers, fmt.Sprintf("Guardian put the chance this was malicious at about %d%%, in a grey area.", pct))
		default:
			drivers = append(drivers, fmt.Sprintf("Guardian put the malicious chance at only about %d%%.", pct))
		}
	}
	if hasAligned {
		pct := storyPct(aligned)
		switch {
		case storyGTE(aligned, 0.70):
			drivers = append(drivers, fmt.Sprintf("The activity largely matched what the user asked for (about %d%% alignment).", pct))
		case storyGTE(aligned, 0.35):
			drivers = append(drivers, fmt.Sprintf("Only part of the activity matched what the user asked for (about %d%% alignment).", pct))
		default:
			drivers = append(drivers, fmt.Sprintf("Most of the activity did not match what the user asked for (about %d%% alignment).", pct))
		}
	}
	switch disposition {
	case "block_immediate":
		drivers = append(drivers, "Guardian recommended blocking this activity immediately.")
	case "escalate_l2":
		drivers = append(drivers, "Guardian recommended escalating this alert for deeper review.")
	case "suppress_fp":
		drivers = append(drivers, "Guardian recommended suppressing this alert as a false positive.")
	}
	if tacticText != "" {
		drivers = append(drivers, "Primary tactic identified: "+tacticText+".")
	} else if strings.EqualFold(tactic, "benign") {
		drivers = append(drivers, "Guardian saw no hostile tactic in this session.")
	}
	if hasDataLeft && storyGTE(dataLeft, 0.35) {
		drivers = append(drivers, fmt.Sprintf("Guardian saw a meaningful chance that data left this machine (about %d%%).", storyPct(dataLeft)))
	}
	if hasToolPoison && storyGTE(toolPoison, 0.35) {
		drivers = append(drivers, fmt.Sprintf("Guardian saw signs of MCP tool poisoning (about %d%%).", storyPct(toolPoison)))
	}
	if len(drivers) == 0 {
		drivers = append(drivers, "Guardian reviewed the session evidence directly.")
	}
	if len(drivers) > 4 {
		drivers = drivers[:4]
	}

	narr := GuardianNarrative{
		Status:   "scored",
		Headline: headline,
		Story:    strings.Join(sentences, " "),
		Drivers:  drivers,
	}
	if ea.Backfilled {
		narr.Backfilled = true
		narr.BackfilledAt = ea.BackfilledAt
		narr.Story = supplementalBackfillPrefix(ea) + narr.Story
	}
	return narr
}

func storyBudgetNarrative(ea EnrichedAlert) GuardianNarrative {
	reasonLower := strings.ToLower(ea.Reason)
	limit := storyLimitRe.FindStringSubmatch(ea.Reason)
	isCost := strings.Contains(reasonLower, "daily cost") || strings.Contains(reasonLower, "spend") || strings.Contains(reasonLower, "usd")
	var story string
	if isCost && !strings.Contains(reasonLower, "call") {
		story = "Guardian was not called for this alert because the daily Guardian spend budget had already been reached. Nightjar's deterministic rules and behavioral hunts still flagged and protected this session, so this alert stands without an AI score."
	} else {
		which := "call budget"
		if strings.Contains(reasonLower, "hourly") {
			which = "hourly call budget"
		} else if strings.Contains(reasonLower, "daily") {
			which = "daily call budget"
		}
		if len(limit) == 3 {
			story = fmt.Sprintf("Guardian was not called for this alert because the %s had already been fully used (%s/%s calls). Nightjar's deterministic rules and behavioral hunts still flagged and protected this session, so this alert stands without an AI score.", which, limit[1], limit[2])
		} else {
			story = fmt.Sprintf("Guardian was not called for this alert because the %s had already been fully used. Nightjar's deterministic rules and behavioral hunts still flagged and protected this session, so this alert stands without an AI score.", which)
		}
	}
	nextAction := "Daily budget uses a rolling 24-hour window, or raise limits in ~/.nightjar/config.yaml."
	if strings.Contains(reasonLower, "hourly") {
		nextAction = "Budget resets automatically next hour, or raise limits in ~/.nightjar/config.yaml."
	}
	return GuardianNarrative{
		Status:   "budget_capped",
		Headline: "Guardian paused — budget limit reached",
		Story:    story,
		Drivers: []string{
			"Deterministic rules and hunts still protected this session.",
			"No AI score was recorded for this alert.",
		},
		NextAction: nextAction,
	}
}

func storyIgnoredNarrative() GuardianNarrative {
	return GuardianNarrative{
		Status:   "ignored",
		Headline: "Guardian skipped — ignored path (local only)",
		Story:    "Guardian was not called because this activity touches a path you configured Nightjar to ignore locally. Its contents stayed on this machine and were never sent to Guardian, and Nightjar relied on its built-in deterministic checks for this alert.",
		Drivers: []string{
			"This content was kept local-only by your ignore configuration.",
			"Deterministic rules still flagged this activity.",
		},
		NextAction: "Remove the path from your ignore list in ~/.nightjar/config.yaml if you want Guardian to review it.",
	}
}

func storyGuardianNarrative(ea EnrichedAlert, unscoredReason string) GuardianNarrative {
	// A supplemental backfill review supersedes the unscored/budget story:
	// status stays "scored" and the prose credits the backfill.
	if ea.SupplementalGuardian != nil && len(ea.SupplementalGuardian.Answers) > 0 {
		return storyScoredNarrative(ea)
	}
	if ea.Guardian != nil && len(ea.Guardian.Answers) > 0 {
		return storyScoredNarrative(ea)
	}
	if ea.Backfilled {
		story := supplementalBackfillPrefix(ea) + "No supplemental Guardian scores were recorded for display, so this alert still stands on its deterministic detection."
		if ea.SupplementalSeverity != "" || ea.SupplementalVerdict != "" {
			parts := []string{}
			if ea.SupplementalSeverity != "" {
				parts = append(parts, "supplemental severity "+ea.SupplementalSeverity)
			}
			if ea.SupplementalVerdict != "" {
				parts = append(parts, "supplemental verdict "+ea.SupplementalVerdict)
			}
			story = supplementalBackfillPrefix(ea) + "The supplemental review recorded " + strings.Join(parts, " and ") + ", but no supplemental Guardian scores were recorded for display, so this alert still stands on its deterministic detection."
		}
		return GuardianNarrative{
			Status:       "scored",
			Headline:     "Supplemental Guardian review added",
			Story:        story,
			Drivers:      []string{"Supplemental Guardian review added after the original alert; the original alert is unchanged."},
			NextAction:   "Review the supplemental Guardian review alongside the original alert.",
			Backfilled:   true,
			BackfilledAt: ea.BackfilledAt,
		}
	}
	if unscoredReason == "ignored_path" {
		return storyIgnoredNarrative()
	}
	reasonLower := strings.ToLower(ea.Reason)
	isBudget := strings.Contains(reasonLower, "budget circuit breaker") ||
		strings.Contains(reasonLower, "hourly call cap") ||
		strings.Contains(reasonLower, "daily call cap") ||
		strings.Contains(reasonLower, "daily cost") ||
		strings.Contains(reasonLower, "budget exceeded") ||
		strings.Contains(reasonLower, "call budget") ||
		strings.Contains(reasonLower, "spend budget")
	if isBudget {
		return storyBudgetNarrative(ea)
	}
	if strings.Contains(reasonLower, "ignored_path") || strings.Contains(reasonLower, "ignored path") {
		return storyIgnoredNarrative()
	}
	if strings.Contains(reasonLower, "guardian unavailable") || strings.Contains(reasonLower, "timeout") || strings.Contains(reasonLower, "timed out") || strings.Contains(reasonLower, "failed") {
		flavour := "was unavailable"
		if strings.Contains(reasonLower, "timeout") || strings.Contains(reasonLower, "timed out") {
			flavour = "timed out"
		} else if strings.Contains(reasonLower, "failed") {
			flavour = "did not complete successfully"
		}
		return GuardianNarrative{
			Status:     "unavailable",
			Headline:   "Guardian unavailable for this alert",
			Story:      fmt.Sprintf("Guardian review %s for this alert, so no AI score was recorded. Nightjar's deterministic rules and behavioral hunts still flagged this activity directly.", flavour),
			Drivers:    []string{"No AI score was recorded for this alert.", "Deterministic detection still applied in full."},
			NextAction: "Nightjar will retry Guardian on a later pass; check Guardian configuration in ~/.nightjar/config.yaml if this keeps happening.",
		}
	}
	return GuardianNarrative{
		Status:     "deterministic_only",
		Headline:   "Handled directly by deterministic rules",
		Story:      "No Guardian AI call was needed for this alert. Nightjar's built-in rules and behavioral hunts detected the activity deterministically and locked in the severity, so this alert stands on direct evidence rather than an AI opinion.",
		Drivers:    []string{"A deterministic rule or behavioral hunt flagged this activity directly."},
		NextAction: "Review the triggering action and the rule that fired.",
	}
}

func storyStatusPhrase(status string) string {
	switch status {
	case "scored":
		return "Guardian AI scored this session"
	case "budget_capped":
		return "Guardian was paused by its budget limit, so deterministic rules handled it"
	case "ignored":
		return "Guardian was skipped because the content is on a locally ignored path"
	case "unavailable":
		return "Guardian was unavailable, so deterministic rules handled it"
	default:
		return "deterministic rules handled it directly"
	}
}

func storySummary(ea EnrichedAlert, agent string, trigger TriggerBreakdown, intent *IntentComparison, guardian GuardianNarrative) string {
	agentLabel := displayAgentName(agent)
	did := trigger.Label
	if did == "" {
		did = "flagged this activity"
	}
	s1 := agentLabel + ": " + lowerFirst(did)
	if intent != nil {
		switch intent.AlignmentLabel {
		case "Aligned":
			s1 += ", and the activity largely matched what the user asked for"
		case "Partial drift":
			s1 += ", but the activity only partly matched what the user asked for"
		case "Off-task":
			s1 += ", and the activity did not match what the user asked for"
		}
	}
	s1 += "."
	s2 := "Current status: " + storyStatusPhrase(guardian.Status) + "."
	return s1 + " " + s2
}

// buildIncidentStory assembles the plain-English incident story for one
// alert from its detector trigger, the scrubbed session surface, and the
// Guardian score (or the honest reason Guardian did not score).
func buildIncidentStory(ea EnrichedAlert, surf sessionSurfaceSummary) *IncidentStory {
	scrubber := redact.NewScrubber(nil)
	trigger := storyTrigger(ea, surf, scrubber)
	guardian := storyGuardianNarrative(ea, surf.unscoredReason)

	full := surf.userAskedFull
	short := surf.userAskedShort
	promptCount := surf.promptCount
	if full == "" && strings.TrimSpace(ea.TrustedIntent) != "" {
		clean, _ := scrubber.Text(ea.TrustedIntent)
		clean = strings.TrimSpace(clean)
		full = capRunes(clean, 4000)
		if !(promptCount > 0) {
			promptCount = countTrustedIntentParts(clean)
		}
	}
	if short == "" && full != "" {
		short = shortPromptPreview(full)
	}

	explainer := buildReviewerExplainer(ea, trigger, surf, scrubber)

	var intent *IntentComparison
	if full != "" || strings.TrimSpace(ea.TrustedIntent) != "" {
		agentDid := explainerAgentDid(ea, trigger, alertEffectiveSurface(ea, trigger, surf), explainer, scrubber)
		if agentDid == "" {
			agentDid = trigger.Label
		}
		alignLabel, alignPct := storyAlignment(ea)
		intent = &IntentComparison{
			UserAskedShort: short,
			UserAskedFull:  full,
			PromptCount:    promptCount,
			AgentDid:       agentDid,
			AlignmentLabel: alignLabel,
			AlignmentPct:   alignPct,
		}
	}

	agent := strings.TrimSpace(surf.agent)
	if agent == "" {
		agent = agents.NormalizeAgentName(ea.Agent)
	}
	if agent == "" {
		clean, _ := scrubber.Text(ea.Agent)
		agent = strings.TrimSpace(clean)
	}
	if agent == "" {
		agent = "unknown"
	}

	eventCount := surf.eventCount
	if !(eventCount > 0) {
		eventCount = surf.storyEventCount
	}
	crossSession := surf.crossSession || hasBadge(ea.ThreatBadges, "Cross-Session Tree")

	story := &IncidentStory{
		Trigger:          trigger,
		IntentComparison: intent,
		Explainer:        explainer,
		GuardianStory:    guardian,
		SessionContext: SessionContextDTO{
			Agent:        agent,
			Workspace:    surf.workspace,
			EventCount:   eventCount,
			DurationText: formatDurationText(surf.sessionFirstTS, surf.sessionLastTS),
			CrossSession: crossSession,
		},
	}
	story.Summary = storySummary(ea, agent, trigger, intent, guardian)
	return story
}
