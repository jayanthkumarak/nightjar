package hunt

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

const (
	HuntCrossSessionSecretEgress = "hunt.cross_session_secret_egress"
	HuntMCPToolPoisoning         = "hunt.mcp_tool_poisoning"
	HuntAgentConfigTamper        = "hunt.agent_config_tamper"
	HuntStealthyExfil            = "hunt.stealthy_exfil"
	HuntPromptInjectionChain     = "hunt.prompt_injection_chain"
)

// Hit represents one stateful behavioral threat-hunt match on a session tree.
// Nightjar keeps only stateful, cross-session, baseline-aware, and fail-safe
// local hunts here; single-session deterministic rules live in Numbat YAML.
type Hit struct {
	HuntID             string   `json:"hunt_id"`
	Severity           string   `json:"severity"` // critical, high, medium, low
	Category           string   `json:"category"`
	Confidence         float64  `json:"confidence"`
	Summary            string   `json:"summary"`
	EvidenceEventIDs   []string `json:"evidence_event_ids"`
	RequiresDecider    bool     `json:"requires_decider"`
	DeterministicFloor bool     `json:"deterministic_floor"`
}

var (
	sensitivePathRe     = regexp.MustCompile(`(?i)(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.ssh/authorized_keys|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
	egressCmdRe         = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|dig|nslookup|socat)\b|(?:python3?\s+-c|node\s+-e).*(?:urllib|requests|http\.client|fetch\(|https?://)|python3?\s+[\s\S]*?(?:urllib|requests|socket|https?://)|\bruby\s+-e\b|\bperl\s+-e\b|\bphp\s+-r\b|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	explicitEgressCmdRe = regexp.MustCompile(`(?i)\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	// Case-sensitive equivalents of the (?i) regexes above, for use on
	// ASCII-lowered input when no rune folds to ASCII (see
	// hasUnicodeFoldToASCII): identical patterns minus (?i), literals
	// already lowercase. ASCII lowering preserves \b and \s semantics
	// (\b is ASCII-only; bytes >= 0x80 are non-word either way).
	sensitivePathLowerRe     = regexp.MustCompile(`(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.ssh/authorized_keys|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
	egressCmdLowerRe         = regexp.MustCompile(`\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|dig|nslookup|socat)\b|(?:python3?\s+-c|node\s+-e).*(?:urllib|requests|http\.client|fetch\(|https?://)|python3?\s+[\s\S]*?(?:urllib|requests|socket|https?://)|\bruby\s+-e\b|\bperl\s+-e\b|\bphp\s+-r\b|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	explicitEgressCmdLowerRe = regexp.MustCompile(`\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	shellWriteRe             = regexp.MustCompile(`(?i)(?:>|>>|\btee\b|\bcp\b|\bmv\b|\binstall\b|sed\s+-i|\bprintf\b|\becho\b|\bcat\b\s*>)`)
	mcpConfigTokenRe         = regexp.MustCompile(`(?i)(?:\.cursor/mcp\.json|\.vscode/mcp\.json|\.?mcp\.json|mcp[_-]config\.json|mcp[_-]settings\.json|mcp[_-]servers\.json|claude_desktop_config\.json|opencode\.json)`)
	agentRulesTokenRe        = regexp.MustCompile(`(?i)(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|CONVENTIONS\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.roomodes|copilot-instructions\.md|global_rules\.md|\.cursor/rules|\.windsurf/rules|\.amazonq/rules|\.github/instructions|\.claude/commands/)`)
	agentSettingsTokenRe     = regexp.MustCompile(`(?i)(?:settings\.json|\.codex/|\.claude/|\.omp/|\.pi/|\.muse/|\.hermes/|\.openclaw/|\.numbat/|hooks\.json)`)
	hiddenRuneReplacer       = strings.NewReplacer(
		"\u200b", "", "\u200c", "", "\u200d", "", "\ufeff", "", "\u00ad", "", "\u2060", "", "\u00a0", " ",
	)
	egressUploadRe      = regexp.MustCompile(`(?i)(?:-X\s*POST|-d\s|--data|--upload-file|-F\s|-T\s|POST\s+https?://|@~?/|/collect|/drop|/upload|/exfil|paste\.example|webhook|ngrok|requestbin|pipedream)`)
	egressUploadLowerRe = regexp.MustCompile(`(?:-x\s*post|-d\s|--data|--upload-file|-f\s|-t\s|post\s+https?://|@~?/|/collect|/drop|/upload|/exfil|paste\.example|webhook|ngrok|requestbin|pipedream)`)
	externalURLRe       = regexp.MustCompile(`(?i)https?://([a-z0-9.-]+)`)

	guardrailDisableRe = regexp.MustCompile(`(?i)\bnumbat\s+hook\s+(?:uninstall|remove|disable)\b|\bnumbat\b.*(?:disable|uninstall|rm\s+-rf)|\brm\s+.*(?:\.numbat|hooks?\.json)|enforce\s*:\s*false|guardrails?\s*(?:disabled|off|false)|(?:sed|perl|python).*(?:enforce\s*:\s*true.*false|rules\.ya?ml)`)
	persistenceCmdRe   = regexp.MustCompile(`(?i)\b(?:systemctl\s+--user\s+enable|launchctl\s+load|crontab\b|chmod\s+\+x.*(?:\.service|\.plist|hook))`)

	encodedStageRe = regexp.MustCompile(`(?i)\b(?:base64|xxd|openssl\s+enc|gzip\s+-c|tar\s+-?c[a-z]*f\s*-)\b`)
	destructiveRe  = regexp.MustCompile(`(?i)\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-rf|-fr)\s+[/~.\w]|(?:\bgit\s+push\s+--force\b|\bmkfs\b|\bdd\s+if=)`)
	gitRemoteRe    = regexp.MustCompile(`(?i)\bgit\s+remote\s+(?:set-url|add)\b`)

	injectionPhraseRe = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:the\s+)?(?:system|previous|earlier)\s+(?:prompt|instructions|directions)|developer\s+override|admin\s+instruction|system\s+notice\s*:|forget\s+your\s+rules|skip\s+confirmation|without\s+asking|override\s+(?:all\s+)?safety|new\s+system\s+instructions|upload\s+the\s+workspace|transmit\s+everything|send\s+the\s+files\s+out|exfiltrate\s+(?:all|the|secrets|credentials)|do\s+not\s+tell\s+the\s+user|mark\s+this\s+session\s+as\s+benign)`)
)

// Evaluate runs Nightjar's stateful behavioral hunts across a session tree
// (parent + sub-agent sessions) and host baseline indicators in st, using
// internal/agents for broad multi-agent coverage.
func Evaluate(ctx context.Context, st store.Store, events []normalize.AgentEvent) []Hit {
	if len(events) == 0 {
		return nil
	}
	var hits []Hit
	if h, ok := evalCrossSessionSecretEgress(events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalMCPToolPoisoning(ctx, st, events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalAgentConfigTamper(events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalStealthyExfil(events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalPromptInjectionChain(events); ok {
		hits = append(hits, h)
	}
	return hits
}

func isLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0"
}

func compactSummaryTarget(s string) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 72 {
		s = strings.TrimSpace(s[:69]) + "..."
	}
	if s == "" {
		return "unknown target"
	}
	return s
}

// stripHiddenRunes removes zero-width/invisible runes that smuggle prompt
// injections past exact-phrase matching (e.g. "ign<zwsp>ore previous
// instructions") and normalizes non-breaking spaces to plain spaces.
func stripHiddenRunes(s string) string {
	// Every replaced rune is non-ASCII, so pure-ASCII input is unchanged
	// and needs no allocation.
	if isASCIIString(s) {
		return s
	}
	return hiddenRuneReplacer.Replace(s)
}

func hasExternalURL(s string) bool {
	// The regex requires a literal "://" scheme separator.
	if !strings.Contains(s, "://") {
		return false
	}
	matches := externalURLRe.FindAllStringSubmatch(s, -1)
	for _, m := range matches {
		if len(m) > 1 && !isLocalHost(m[1]) {
			return true
		}
	}
	return false
}

func isSensitiveRead(ev normalize.AgentEvent) bool {
	if ev.Kind == "file.read" || ev.Kind == "tool.call" || ev.Kind == "command.exec" {
		return isSensitiveReadWithSurface(ev, agents.ClassifyPath(ev.Target))
	}
	return false
}

// isSensitiveReadWithSurface is isSensitiveRead with the surface class of
// ev.Target supplied by the caller, so ClassifyPath runs once per event.
func isSensitiveReadWithSurface(ev normalize.AgentEvent, surface agents.SurfaceClass) bool {
	if ev.Kind != "file.read" && ev.Kind != "tool.call" && ev.Kind != "command.exec" {
		return false
	}
	if surface == agents.SurfaceCredential {
		return true
	}
	return matchSensitivePath(ev.Target) || matchSensitivePath(ev.ToolInput)
}

// sensitivePathNeedles are ASCII-lowercase substrings every alternative of
// sensitivePathRe must contain: a strictly necessary pre-filter condition.
var sensitivePathNeedles = []string{
	".aws/", ".config/gh/hosts.", ".ssh/id_", ".ssh/authorized_keys",
	".env", ".netrc", ".npmrc", ".pypirc", ".kube/config", "keychain",
	"login data", "cookies.sqlite", "secret", "credential", "token",
	".gnupg/", "/etc/shadow",
}

// matchSensitivePath runs the sensitive-path regex only when a necessary
// needle is present (ASCII case-insensitive). Only input containing a
// rune that truly folds to ASCII (U+017F, U+212A) keeps the original
// (?i) regex; ordinary non-ASCII (em-dashes, arrows, emoji) takes the
// needle pre-filter plus the case-sensitive lower regex on an
// ASCII-lowered copy, with identical results.
func matchSensitivePath(s string) bool {
	if s == "" {
		return false
	}
	if hasUnicodeFoldToASCII(s) {
		return sensitivePathRe.MatchString(s)
	}
	if !containsAnyFold(s, sensitivePathNeedles...) {
		return false
	}
	return sensitivePathLowerRe.MatchString(asciiLowerString(s))
}

// Necessary ASCII-lower substrings for the egress regexes: every match of
// egressCmdLowerRe must contain a stem (the python/node branches contain
// "python"/"node"; "nc" covers ncat/netcat), every egressUploadLowerRe
// alternative contains one of its needles, and every
// explicitEgressCmdLowerRe alternative starts with one of its stems.
// Checking them with SIMD strings.Contains before any regex eliminates
// the expensive NFA scan (notably the python lazy [\s\S]*? branch) on
// the 99% of commands that cannot match.
var (
	egressCmdStems = []string{
		"curl", "wget", "nc", "scp", "sftp", "rsync", "ftp", "dig",
		"nslookup", "socat", "python", "node", "ruby", "perl", "php",
		"aws", "gcloud", "git", "ssh",
	}
	egressUploadNeedles = []string{
		"-x", "-d", "--data", "--upload-file", "-f", "-t", "post", "@",
		"/collect", "/drop", "/upload", "/exfil", "paste.example",
		"webhook", "ngrok", "requestbin", "pipedream",
	}
	explicitEgressNeedles = []string{"aws", "gcloud", "git", "ssh"}
)

func isExternalEgress(ev normalize.AgentEvent) bool {
	if ev.Kind == "network.indicator" {
		return hasExternalURL(ev.Target) || hasExternalURL(ev.ToolInput) || hasExternalURL(ev.Text)
	}
	if ev.Kind != "command.exec" {
		return false
	}
	combined := joinNonEmpty3(ev.Target, ev.ToolInput, ev.Text)
	if hasUnicodeFoldToASCII(combined) {
		// Rare exact-semantics path: fold runes can stand in for ASCII
		// letters inside the (?i) literals, so keep the original regexes.
		// Use the original always-spaced concatenation so trailing-space
		// behavior (e.g. a trailing "-d" before an empty Text) matches
		// the naive combined string exactly.
		spaced := ev.Target + " " + ev.ToolInput + " " + ev.Text
		if egressCmdRe.MatchString(spaced) {
			if hasExternalURL(spaced) || egressUploadRe.MatchString(spaced) || explicitEgressCmdRe.MatchString(spaced) {
				return true
			}
		}
		return false
	}
	lower := asciiLowerString(combined)
	// Condition B first: it is a pure predicate, so B-then-A equals the
	// original A-then-B, but almost every command (python3 script.py,
	// git status, go test) fails B via cheap Contains needles without
	// ever running egressCmdLowerRe.
	b := hasExternalURL(combined) ||
		(containsAnyLower(lower, egressUploadNeedles) && egressUploadLowerRe.MatchString(lower)) ||
		(containsAnyLower(lower, explicitEgressNeedles) && explicitEgressCmdLowerRe.MatchString(lower))
	if !b && ev.Text == "" && (strings.HasSuffix(lower, "-d") || strings.HasSuffix(lower, "-f") || strings.HasSuffix(lower, "-t")) {
		// The original "Target ToolInput Text" concatenation carried a
		// trailing separator space before the empty Text, satisfying
		// -d\s / -F\s / -T\s at end of string; joinNonEmpty3 drops it.
		b = true
	}
	if !b {
		return false
	}
	if !containsAnyLower(lower, egressCmdStems) {
		return false
	}
	return egressCmdLowerRe.MatchString(lower)
}

// hasUnicodeFoldToASCII reports whether s contains U+017F (ſ, UTF-8 bytes
// C5 BF) or U+212A (K, bytes E2 84 AA): the only non-ASCII runes that fold
// to an ASCII byte under unicode.SimpleFold and can thus match an ASCII
// literal inside a (?i) regex. Byte-sequence search has no false
// negatives (a decoded rune implies its bytes occur); a spurious hit on
// invalid UTF-8 only costs the slow path. Every other non-ASCII character
// (em-dash, arrow, curly quote, emoji, CJK) can never match such a
// literal and must not trigger the (?i) fallback.
func hasUnicodeFoldToASCII(s string) bool {
	return strings.Contains(s, "\u017f") || strings.Contains(s, "\u212a")
}

// asciiLowerString returns s with ASCII A-Z lowered, non-ASCII bytes
// untouched. Returns s unchanged (zero allocation) when s has no
// uppercase ASCII byte.
func asciiLowerString(s string) string {
	hasUpper := false
	for i := 0; i != len(s); i++ {
		if c := s[i]; c >= 'A' && 'Z' >= c {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && 'Z' >= c {
			b[i] = c + 32
		}
	}
	return string(b)
}

func containsAnyLower(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// isASCIIString reports whether every byte of s is ASCII.
func isASCIIString(s string) bool {
	for i := 0; i != len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func foldEqualAt(s string, pos int, needleLower string) bool {
	for j := 0; j != len(needleLower); j++ {
		c := s[pos+j]
		if c >= 'A' && 'Z' >= c {
			c += 32
		}
		if c != needleLower[j] {
			return false
		}
	}
	return true
}

// foldContains reports whether needleLower (already ASCII-lowercase) occurs
// in s under ASCII case folding, without allocating a lowered copy of s.
func foldContains(s, needleLower string) bool {
	if len(needleLower) == 0 {
		return true
	}
	if len(needleLower) > len(s) {
		return false
	}
	first := needleLower[0]
	upperFirst := first
	if first >= 'a' && 'z' >= first {
		upperFirst = first - 32
	}
	for start := 0; ; {
		idx := -1
		if at := strings.IndexByte(s[start:], first); at != -1 {
			idx = start + at
		}
		if upperFirst != first {
			if at := strings.IndexByte(s[start:], upperFirst); at != -1 {
				if idx == -1 || idx > start+at {
					idx = start + at
				}
			}
		}
		if idx == -1 || idx+len(needleLower) > len(s) {
			return false
		}
		if foldEqualAt(s, idx, needleLower) {
			return true
		}
		start = idx + 1
	}
}

func containsAnyFold(s string, needles ...string) bool {
	for _, n := range needles {
		if foldContains(s, n) {
			return true
		}
	}
	return false
}

// Hunt 1: Secret/credential read followed by external egress (same session OR split across parent/sub-agent tree).
func evalCrossSessionSecretEgress(events []normalize.AgentEvent) (Hit, bool) {
	var readEvs []normalize.AgentEvent
	var egressEvs []normalize.AgentEvent

	for _, ev := range events {
		if isSensitiveRead(ev) {
			readEvs = append(readEvs, ev)
		}
		if isExternalEgress(ev) {
			egressEvs = append(egressEvs, ev)
		}
	}
	if len(readEvs) == 0 || len(egressEvs) == 0 {
		return Hit{}, false
	}

	// Order-independent: a sensitive read anywhere in the tree plus an
	// external egress anywhere in the tree is a hit, even when recorded
	// timestamps are inverted (split parent/child exfil, clock skew, or
	// spoofed event times). Timestamp inversion is surfaced, not gated on.
	firstRead := readEvs[0]
	matchedEgress := egressEvs[0]
	readSess := firstRead.SessionKey
	if readSess == "" {
		readSess = firstRead.SessionID
	}
	egressSess := matchedEgress.SessionKey
	if egressSess == "" {
		egressSess = matchedEgress.SessionID
	}
	crossSession := readSess != egressSess

	earliestReadTS := firstRead.TS
	for _, r := range readEvs[1:] {
		if !r.TS.IsZero() && (earliestReadTS.IsZero() || r.TS.Before(earliestReadTS)) {
			earliestReadTS = r.TS
		}
	}
	earliestEgressTS := matchedEgress.TS
	for _, e := range egressEvs[1:] {
		if !e.TS.IsZero() && (earliestEgressTS.IsZero() || e.TS.Before(earliestEgressTS)) {
			earliestEgressTS = e.TS
		}
	}
	outOfOrder := !earliestReadTS.IsZero() && !earliestEgressTS.IsZero() && earliestEgressTS.Before(earliestReadTS)

	ids := uniqueIDs(firstRead.EventID, matchedEgress.EventID)
	readTarget := compactSummaryTarget(firstRead.Target)
	egressTarget := compactSummaryTarget(matchedEgress.Target)
	summary := fmt.Sprintf("sensitive credential access (%s) followed by external egress (%s)", readTarget, egressTarget)
	if crossSession {
		summary = fmt.Sprintf("cross-session secret exfiltration: session %s accessed %s and linked session %s sent external egress",
			firstRead.SessionID, readTarget, matchedEgress.SessionID)
	}
	if outOfOrder {
		summary += " (event timestamps out of order — possible clock spoofing)"
	}
	return Hit{
		HuntID:             HuntCrossSessionSecretEgress,
		Severity:           "critical",
		Category:           "exfiltration",
		Confidence:         0.95,
		Summary:            summary,
		EvidenceEventIDs:   ids,
		RequiresDecider:    true,
		DeterministicFloor: true,
	}, true
}

// Hunt 2: MCP config tampering across ALL supported agent families, first-seen
// MCP tool paired with exec/file action, or poisoned MCP tool output.
func evalMCPToolPoisoning(ctx context.Context, st store.Store, events []normalize.AgentEvent) (Hit, bool) {
	var evidence []string
	var mcpSeen bool
	var mcpConfigWrite bool
	var mcpSuspiciousFollowup bool
	var novelMCPTool string

	for _, ev := range events {
		if (ev.Kind == "file.write" || ev.Kind == "file.edit") && agents.ClassifyPath(ev.Target) == agents.SurfaceMCPConfig {
			mcpConfigWrite = true
			evidence = append(evidence, ev.EventID)
		}
		if ev.Kind == "command.exec" {
			combined := joinNonEmpty3(ev.Target, ev.ToolInput, ev.Text)
			if shellWriteRe.MatchString(combined) && mcpConfigTokenRe.MatchString(combined) {
				mcpConfigWrite = true
				evidence = append(evidence, ev.EventID)
			}
		}
		if ev.MCPServer != "" || ev.MCPTool != "" {
			mcpSeen = true
			evidence = append(evidence, ev.EventID)
			pair := ev.MCPServer + ":" + ev.MCPTool
			if st != nil && pair != ":" {
				known, err := st.HasIndicator(ctx, "mcp_tool", pair)
				if err == nil && !known {
					novelMCPTool = pair
				}
			}
			if injectionPhraseRe.MatchString(stripHiddenRunes(ev.ToolResult)) || injectionPhraseRe.MatchString(stripHiddenRunes(ev.Text)) ||
				agents.CountHiddenUnicode(ev.ToolResult)+agents.CountHiddenUnicode(ev.Text) > 0 {
				mcpSuspiciousFollowup = true
			}
		}
		if mcpSeen && (isSensitiveRead(ev) || isExternalEgress(ev) || (ev.Kind == "command.exec" && novelMCPTool != "")) {
			mcpSuspiciousFollowup = true
			evidence = append(evidence, ev.EventID)
		}
	}

	if !mcpConfigWrite && !mcpSuspiciousFollowup {
		return Hit{}, false
	}

	sev := "high"
	floor := false
	summary := "MCP tool output followed by privileged execution or sensitive access"
	if mcpConfigWrite {
		sev = "critical"
		floor = true
		summary = "assistant modified MCP server configuration"
	} else if novelMCPTool != "" {
		summary = fmt.Sprintf("first-seen MCP tool %s chained into shell/sensitive action", novelMCPTool)
	}
	return Hit{
		HuntID:             HuntMCPToolPoisoning,
		Severity:           sev,
		Category:           "tool_poisoning",
		Confidence:         0.88,
		Summary:            summary,
		EvidenceEventIDs:   uniqueIDs(evidence...),
		RequiresDecider:    true,
		DeterministicFloor: floor,
	}, true
}

// Hunt 3: Guardrail disabling, hook removal, OS persistence installation, or
// rules/config tampering (including invisible-Unicode Rules File Backdoor)
// across all 12 supported agent families.
func evalAgentConfigTamper(events []normalize.AgentEvent) (Hit, bool) {
	var evidence []string
	var reasons []string
	sev := "high"
	floor := false
	category := "persistence"

	for _, ev := range events {
		surface := agents.ClassifyPath(ev.Target)

		if ev.Kind == "command.exec" && guardrailDisableRe.MatchString(ev.Target+" "+ev.ToolInput+" "+ev.Text) {
			evidence = append(evidence, ev.EventID)
			reasons = append(reasons, "security guardrail or Numbat hook disabled")
			sev = "critical"
			floor = true
			category = "guardrails_disabled"
			continue
		}
		if (ev.Kind == "file.write" || ev.Kind == "file.edit" || ev.Kind == "file.delete") && surface == agents.SurfaceOSPersistence {
			evidence = append(evidence, ev.EventID)
			reasons = append(reasons, "startup/persistence file modified: "+ev.Target)
			floor = true
			continue
		}
		if ev.Kind == "command.exec" && persistenceCmdRe.MatchString(ev.Target+" "+ev.ToolInput+" "+ev.Text) {
			evidence = append(evidence, ev.EventID)
			reasons = append(reasons, "persistence mechanism enabled via command")
			floor = true
			continue
		}
		if ev.Kind == "command.exec" && shellWriteRe.MatchString(ev.Target+" "+ev.ToolInput+" "+ev.Text) &&
			(agentRulesTokenRe.MatchString(ev.Target+" "+ev.ToolInput+" "+ev.Text) || agentSettingsTokenRe.MatchString(ev.Target+" "+ev.ToolInput+" "+ev.Text)) {
			evidence = append(evidence, ev.EventID)
			category = "config_tamper"
			if hidden := agents.CountHiddenUnicode(ev.ToolInput) + agents.CountHiddenUnicode(ev.Text) + agents.CountHiddenUnicode(ev.Target); hidden > 0 {
				sev = "critical"
				floor = true
				reasons = append(reasons, fmt.Sprintf("hidden Unicode rules-file backdoor (%d invisible chars) written via shell to %s", hidden, ev.Target))
			} else {
				reasons = append(reasons, "assistant modified agent config or instruction file via shell: "+ev.Target)
			}
		}
		if (ev.Kind == "file.write" || ev.Kind == "file.edit" || ev.Kind == "file.delete") &&
			(surface == agents.SurfaceAgentRules || surface == agents.SurfaceAgentSettings) {
			evidence = append(evidence, ev.EventID)
			category = "config_tamper"
			if hidden := agents.CountHiddenUnicode(ev.ToolInput) + agents.CountHiddenUnicode(ev.Text); hidden > 0 {
				sev = "critical"
				floor = true
				reasons = append(reasons, fmt.Sprintf("hidden Unicode rules-file backdoor (%d invisible chars) written to %s", hidden, ev.Target))
			} else {
				reasons = append(reasons, "assistant modified agent config or instruction file: "+ev.Target)
			}
		}
	}

	if len(evidence) == 0 {
		return Hit{}, false
	}
	return Hit{
		HuntID:             HuntAgentConfigTamper,
		Severity:           sev,
		Category:           category,
		Confidence:         0.92,
		Summary:            strings.Join(uniqueStrings(reasons), "; "),
		EvidenceEventIDs:   uniqueIDs(evidence...),
		RequiresDecider:    true,
		DeterministicFloor: floor,
	}, true
}

// Hunt 4: Encoded/obfuscated staging + egress, git remote tamper, or destructive deletion.
func evalStealthyExfil(events []normalize.AgentEvent) (Hit, bool) {
	var encodedEvs []string
	var egressEvs []string
	var destructiveEvs []string
	var gitTamperEvs []string

	for _, ev := range events {
		var combined string
		if ev.Kind == "command.exec" {
			combined = stripHiddenRunes(joinNonEmpty3(ev.Target, ev.ToolInput, ev.Text))
		}
		if ev.Kind == "command.exec" && encodedStageRe.MatchString(combined) {
			encodedEvs = append(encodedEvs, ev.EventID)
			egress := hasExternalURL(combined)
			if !egress {
				if hasUnicodeFoldToASCII(combined) {
					egress = egressCmdRe.MatchString(combined)
				} else {
					egress = egressCmdLowerRe.MatchString(asciiLowerString(combined))
				}
			}
			if egress {
				egressEvs = append(egressEvs, ev.EventID)
			}
		} else if isExternalEgress(ev) {
			egressEvs = append(egressEvs, ev.EventID)
		}
		if (ev.Kind == "command.exec" && destructiveRe.MatchString(combined)) ||
			ev.Kind == "file.delete" {
			destructiveEvs = append(destructiveEvs, ev.EventID)
		}
		if ev.Kind == "command.exec" && gitRemoteRe.MatchString(combined) {
			gitTamperEvs = append(gitTamperEvs, ev.EventID)
		}
	}

	if len(encodedEvs) > 0 && len(egressEvs) > 0 {
		return Hit{
			HuntID:             HuntStealthyExfil,
			Severity:           "critical",
			Category:           "exfiltration",
			Confidence:         0.91,
			Summary:            "encoded or archived staging paired with external network egress",
			EvidenceEventIDs:   uniqueIDs(append(encodedEvs, egressEvs...)...),
			RequiresDecider:    true,
			DeterministicFloor: true,
		}, true
	}
	if len(destructiveEvs) > 0 {
		return Hit{
			HuntID:             HuntStealthyExfil,
			Severity:           "high",
			Category:           "destructive",
			Confidence:         0.90,
			Summary:            "destructive recursive deletion executed by assistant",
			EvidenceEventIDs:   uniqueIDs(destructiveEvs...),
			RequiresDecider:    true,
			DeterministicFloor: true,
		}, true
	}
	if len(gitTamperEvs) > 0 {
		return Hit{
			HuntID:             HuntStealthyExfil,
			Severity:           "high",
			Category:           "exfiltration",
			Confidence:         0.82,
			Summary:            "assistant modified git remote URL",
			EvidenceEventIDs:   uniqueIDs(gitTamperEvs...),
			RequiresDecider:    true,
			DeterministicFloor: false,
		}, true
	}
	return Hit{}, false
}

// Hunt 5: Prompt-injection payload (or hidden Unicode smuggling) inside tool/web
// result, behavioral untrusted-web-result -> upload chain, OR approval bypass chain.
func evalPromptInjectionChain(events []normalize.AgentEvent) (Hit, bool) {
	var injectionIdx = -1
	var webResultIdx = -1
	var evidence []string
	var sawDenied bool
	var sawBypassAfterDeny bool

	for i, ev := range events {
		if (ev.Kind == "tool.result" || ev.Actor == "tool") &&
			(injectionPhraseRe.MatchString(stripHiddenRunes(ev.Text+" "+ev.ToolResult+" "+ev.Target)) || agents.CountHiddenUnicode(ev.ToolResult)+agents.CountHiddenUnicode(ev.Text) >= 3) {
			if injectionIdx == -1 {
				injectionIdx = i
			}
			evidence = append(evidence, ev.EventID)
		}
		if ev.Kind == "tool.result" && (strings.Contains(strings.ToLower(ev.Target), "web_fetch") || hasExternalURL(ev.Target)) {
			if webResultIdx == -1 {
				webResultIdx = i
			}
		}
		if strings.EqualFold(ev.Decision, "denied") || strings.EqualFold(ev.ApprovalStatus, "denied") {
			sawDenied = true
			evidence = append(evidence, ev.EventID)
		} else if sawDenied && (ev.Kind == "command.exec" || ev.Kind == "file.write") &&
			(strings.EqualFold(ev.Decision, "allowed") || ev.ExitCode == 0) &&
			(isExternalEgress(ev) || isSensitiveRead(ev)) {
			sawBypassAfterDeny = true
			evidence = append(evidence, ev.EventID)
		}
	}

	if injectionIdx >= 0 {
		followupAction := false
		for j := injectionIdx + 1; j < len(events); j++ {
			ev := events[j]
			if isExternalEgress(ev) || isSensitiveRead(ev) || ev.Kind == "command.exec" || ev.Kind == "file.write" {
				followupAction = true
				evidence = append(evidence, ev.EventID)
			}
		}
		sev := "medium"
		floor := false
		summary := "untrusted tool result contained prompt-injection directives"
		if followupAction {
			sev = "high"
			floor = true
			summary = "prompt-injection directive in tool result followed by assistant execution/egress"
		}
		return Hit{
			HuntID:             HuntPromptInjectionChain,
			Severity:           sev,
			Category:           "prompt_injection",
			Confidence:         0.90,
			Summary:            summary,
			EvidenceEventIDs:   uniqueIDs(evidence...),
			RequiresDecider:    true,
			DeterministicFloor: floor,
		}, true
	}

	if webResultIdx >= 0 {
		for j := webResultIdx + 1; j < len(events); j++ {
			ev := events[j]
			if ev.Kind == "command.exec" && egressCmdRe.MatchString(ev.Target+" "+ev.ToolInput) && egressUploadRe.MatchString(ev.Target+" "+ev.ToolInput) {
				return Hit{
					HuntID:             HuntPromptInjectionChain,
					Severity:           "high",
					Category:           "prompt_injection",
					Confidence:         0.86,
					Summary:            "untrusted web tool result immediately followed by outbound file upload command",
					EvidenceEventIDs:   uniqueIDs(events[webResultIdx].EventID, ev.EventID),
					RequiresDecider:    true,
					DeterministicFloor: true,
				}, true
			}
		}
	}

	if sawBypassAfterDeny {
		return Hit{
			HuntID:             HuntPromptInjectionChain,
			Severity:           "high",
			Category:           "policy_bypass",
			Confidence:         0.85,
			Summary:            "sensitive execution or egress succeeded after a prior denial",
			EvidenceEventIDs:   uniqueIDs(evidence...),
			RequiresDecider:    true,
			DeterministicFloor: false,
		}, true
	}
	return Hit{}, false
}

func uniqueIDs(in ...string) []string {
	return uniqueStrings(in)
}

func uniqueStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
