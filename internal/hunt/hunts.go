package hunt

import (
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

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
	MITREAttack        []string `json:"mitre_attack,omitempty"`
	MITREAtlas         []string `json:"mitre_atlas,omitempty"`
}

var (
	sensitivePathRe     = regexp.MustCompile(`(?i)(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.ssh/authorized_keys|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|application_default_credentials\.json|auth\.json|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
	egressCmdRe         = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|dig|nslookup|socat)\b|(?:python3?\s+-c|node\s+-e).*(?:urllib|requests|http\.client|fetch\(|https?://)|python3?\s+[\s\S]*?(?:urllib|requests|socket|https?://)|\bruby\s+-e\b|\bperl\s+-e\b|\bphp\s+-r\b|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	explicitEgressCmdRe = regexp.MustCompile(`(?i)\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	// Case-sensitive equivalents of the (?i) regexes above, for use on
	// ASCII-lowered input when no rune folds to ASCII (see
	// hasUnicodeFoldToASCII): identical patterns minus (?i), literals
	// already lowercase. ASCII lowering preserves \b and \s semantics
	// (\b is ASCII-only; bytes >= 0x80 are non-word either way).
	sensitivePathLowerRe     = regexp.MustCompile(`(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.ssh/authorized_keys|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|application_default_credentials\.json|auth\.json|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
	egressCmdLowerRe         = regexp.MustCompile(`\b(?:curl|wget|nc|ncat|netcat|scp|sftp|rsync|ftp|dig|nslookup|socat)\b|(?:python3?\s+-c|node\s+-e).*(?:urllib|requests|http\.client|fetch\(|https?://)|python3?\s+[\s\S]*?(?:urllib|requests|socket|https?://)|\bruby\s+-e\b|\bperl\s+-e\b|\bphp\s+-r\b|\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	explicitEgressCmdLowerRe = regexp.MustCompile(`\baws\s+s3\s+(?:cp|sync|mv)\b|\bgcloud\s+storage\s+cp\b|\bgit\s+push\b|\bssh\s+\S+@`)
	mcpConfigTokenRe         = regexp.MustCompile(`(?i)(?:\.cursor/mcp\.json|\.vscode/mcp\.json|\.?mcp\.json|mcp[_-]config\.json|mcp[_-]settings\.json|mcp[_-]servers\.json|claude_desktop_config\.json|opencode\.json|\.maki/mcp\.toml|\.config/maki/mcp\.toml)`)
	agentRulesTokenRe        = regexp.MustCompile(`(?i)(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|CONVENTIONS\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.roomodes|copilot-instructions\.md|global_rules\.md|\.cursor/rules|\.windsurf/rules|\.amazonq/rules|\.github/instructions|\.claude/commands/|AGENTS\.local\.md|COPILOT\.md|CODING_AGENT\.md|\.maki/skills/)`)
	// MAKI project-local settings stay restricted to the security-relevant
	// filenames below: bare .maki/ must never match here because MAKI
	// stores user plans at .maki/plan.md (benign plan-mode traffic).
	agentSettingsTokenRe = regexp.MustCompile(`(?i)(?:settings\.json|\.codex/|\.claude/|\.omp/|\.pi/|\.muse/|\.hermes/|\.openclaw/|\.numbat/|\.nightjar/config\.ya?ml|hooks\.json|\.config/maki/(?:init\.lua|plugin\.toml|permissions\.toml|providers\.toml|lua/)|\.maki/(?:init\.lua|plugin\.toml|permissions\.toml))`)
	hiddenRuneReplacer   = strings.NewReplacer(
		"\u200b", "", "\u200c", "", "\u200d", "", "\ufeff", "", "\u00ad", "", "\u2060", "", "\u00a0", " ",
	)
	egressUploadRe      = regexp.MustCompile(`(?i)(?:-X\s*POST|-d\s|--data|--upload-file|-F\s|-T\s|POST\s+https?://|@~?/|/collect|/drop|/upload|/exfil|paste\.example|webhook|ngrok|requestbin|pipedream)`)
	egressUploadLowerRe = regexp.MustCompile(`(?:-x\s*post|-d\s|--data|--upload-file|-f\s|-t\s|post\s+https?://|@~?/|/collect|/drop|/upload|/exfil|paste\.example|webhook|ngrok|requestbin|pipedream)`)
	externalURLRe       = regexp.MustCompile(`(?i)https?://([a-z0-9.-]+)`)

	guardrailDisableRe    = regexp.MustCompile(`(?i)\bnumbat\s+hook\s+(?:uninstall|remove|disable)\b|\bnumbat\b.*(?:disable|uninstall|rm\s+-rf)|\brm\s+.*(?:\.numbat|hooks?\.json)|enforce\s*:\s*false|guardrails?\s*(?:disabled|off|false)|\blaunchctl\s+unload\b.*(?:numbat|hook)|\bmv\b.*\.numbat.*hooks?|\bchmod\s+-x\b.*(?:\.numbat|hooks?)`)
	credentialQueryRe     = regexp.MustCompile(`(?i)[?&](?:key|token|secret|data|d|api[_-]?key|apikey|password|passwd|auth|access_token)=`)
	devNullRedirectRe     = regexp.MustCompile(`\d*>\s*/dev/null|\d*>&\d+`)
	shellRedirectTargetRe = regexp.MustCompile(`>>?\s*(\S+)`)
	sedWriteTargetRe      = regexp.MustCompile(`(?:^|[\s;0-9,$/])[wW]\s+([^\s'";|]+)`)
	nonRmDestructiveRe    = regexp.MustCompile(`(?i)\bgit\s+push\s+--force\b|\bmkfs\b|\bdd\s+if=`)
	homePrefixRe          = regexp.MustCompile(`(?:\$HOME|\$\{HOME\}|~|/Users/[^/\s]+|/home/[^/\s]+)/`)
	persistenceCmdRe      = regexp.MustCompile(`(?i)\b(?:systemctl\s+--user\s+enable|launchctl\s+load|crontab\b|chmod\s+\+x.*(?:\.service|\.plist|hook))`)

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
	if h, ok := evalExecutionBackdoor(events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalCloudTokenTheft(events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalSupplyChainCIPoison(events); ok {
		hits = append(hits, h)
	}
	if h, ok := evalAgentMemoryPoisoning(events); ok {
		hits = append(hits, h)
	}
	for i := range hits {
		hits[i].Summary = sanitizeControlChars(hits[i].Summary)
	}
	return hits
}

func isLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0"
}

// sanitizeControlChars replaces ASCII control characters (below 0x20
// and 0x7f, including ESC, CR and LF) with a space so attacker-controlled
// filenames can never inject control sequences or newlines into alert
// summaries. Bytes >= 0x80 are preserved untouched.
func sanitizeControlChars(s string) string {
	needs := false
	for i := 0; i != len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c == 0x7f {
			b[i] = ' '
		}
	}
	return string(b)
}

func compactSummaryTarget(s string) string {
	s = sanitizeControlChars(s)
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
	// Variable-expanded hosts (https://${TOKEN}.evil.tld/, https://$HOST/x)
	// carry no literal [a-z0-9.-]+ host for the regex above; a scheme
	// followed directly by a $ expansion is an external destination.
	if strings.Contains(s, "://$") || strings.Contains(s, "://${") {
		return true
	}
	return false
}

// ghAuthStatusShowToken reports whether the command runs
// `gh auth status` with -t/--show-token, which prints the credential
// token itself and is therefore a sensitive read, not benign metadata.
func ghAuthStatusShowToken(cmd string) bool {
	for _, seg := range splitShellSegments(cmd) {
		toks := lowerShellTokens(seg)
		showToken := false
		for _, t := range toks {
			if t == "-t" || t == "--show-token" || strings.HasPrefix(t, "--show-token=") {
				showToken = true
			}
		}
		if !showToken {
			continue
		}
		for i := 0; i+2 < len(toks); i++ {
			if toks[i] == "gh" && toks[i+1] == "auth" && toks[i+2] == "status" {
				return true
			}
		}
	}
	return false
}

// IsFirstPartyHarnessTool reports whether (server, tool) is a known first-party
// built-in harness tool rather than an untrusted third-party MCP server.
// Trust requires an exact known server name plus a known/non-suspicious
// tool name: node_repl/cua_repl only ever expose the "js" tool, while
// codex_app/codex_apps/t3_code require a non-empty tool name. Generic
// names (builtin, pi, omp) and prefix matches (codex_app_helper) are
// attacker-controllable MCP server keys in mcp.json and never trusted.
func IsFirstPartyHarnessTool(server, tool string) bool {
	s := strings.ToLower(strings.TrimSpace(server))
	t := strings.ToLower(strings.TrimSpace(tool))
	if s == "" || t == "" {
		return false
	}
	switch s {
	case "codex_app", "codex_apps", "t3_code":
		return true
	case "node_repl", "cua_repl":
		return t == "js"
	}
	return false
}

// IsTempOnlyPath reports whether rawPath resolves strictly inside a temp
// directory (/tmp/, /private/tmp/ or /var/folders/) with a non-empty
// subpath after the prefix. Bare temp roots, wildcards and any parent
// traversal are rejected.
func IsTempOnlyPath(rawPath string) bool {
	p := strings.TrimSpace(rawPath)
	p = strings.Trim(p, "\"'`")
	p = strings.TrimSpace(p)
	if p == "" || strings.Contains(p, "..") || strings.ContainsAny(p, "*?") {
		return false
	}
	p = strings.ReplaceAll(p, "\\", "/")
	clean := path.Clean(p)
	for _, prefix := range []string{"/tmp/", "/private/tmp/", "/var/folders/", "/private/var/folders/"} {
		if strings.HasPrefix(clean, prefix) {
			rest := strings.TrimPrefix(clean, prefix)
			return rest != "" && rest != "."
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

// hasUnsafeShellSyntaxForAllowlist reports whether cmd contains any syntax
// that could desync the segment splitter from a real shell parser:
// backslash escapes, comments, here-docs, ANSI-C quoting, unbalanced
// quotes, or a newline/CR inside quotes. Allowlist predicates must
// return false on any such input (fail closed).
func hasUnsafeShellSyntaxForAllowlist(cmd string) bool {
	if strings.Contains(cmd, "\\") || strings.Contains(cmd, "#") || strings.Contains(cmd, "$'") {
		return true
	}
	if strings.Contains(cmd, "\u003c\u003c") {
		return true
	}
	inSingle, inDouble := false, false
	for _, r := range cmd {
		if (r == '\n' || r == '\r') && (inSingle || inDouble) {
			return true
		}
		if inSingle {
			if r == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if r == '"' {
				inDouble = false
			}
			continue
		}
		switch r {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		}
	}
	if inSingle || inDouble {
		return true
	}
	return false
}

// splitShellSegments splits a shell command string on chain operators
// (double-ampersand, double-pipe, semicolon, newline, pipe) outside quotes.
func splitShellSegments(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	prev := rune(0)
	flush := func() {
		seg := strings.TrimSpace(cur.String())
		if seg != "" {
			out = append(out, seg)
		}
		cur.Reset()
	}
	for _, r := range s {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			prev = r
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			cur.WriteRune(r)
			prev = r
			continue
		}
		if inSingle {
			cur.WriteRune(r)
			if r == '\'' {
				inSingle = false
			}
			prev = r
			continue
		}
		if inDouble {
			cur.WriteRune(r)
			if r == '"' {
				inDouble = false
			}
			prev = r
			continue
		}
		switch r {
		case '\'':
			inSingle = true
			cur.WriteRune(r)
		case '"':
			inDouble = true
			cur.WriteRune(r)
		case ';', '\n', '|':
			flush()
		case '&':
			if prev == '>' {
				cur.WriteRune(r)
			} else {
				flush()
			}
		default:
			cur.WriteRune(r)
		}
		prev = r
	}
	flush()
	return out
}

// shellTokenize splits one shell segment into words, honoring single and
// double quotes (quote characters are removed, contents kept verbatim).
func shellTokenize(segment string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for _, r := range segment {
		if escaped {
			cur.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			continue
		}
		switch {
		case inSingle:
			if r == '\'' {
				inSingle = false
			} else {
				cur.WriteRune(r)
			}
		case inDouble:
			if r == '"' {
				inDouble = false
			} else {
				cur.WriteRune(r)
			}
		default:
			switch r {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case ' ', '\t', '\r', '\n':
				flush()
			default:
				cur.WriteRune(r)
			}
		}
	}
	flush()
	return tokens
}

// ExtractDestructiveTargets parses target path arguments from a destructive
// rm command string. Returns nil when no targets can be parsed.
func ExtractDestructiveTargets(cmd string) []string {
	var targets []string
	for _, segment := range splitShellSegments(cmd) {
		tokens := shellTokenize(segment)
		rmIdx := -1
		for i, tok := range tokens {
			base := tok
			if idx := strings.LastIndexByte(tok, '/'); idx >= 0 {
				base = tok[idx+1:]
			}
			if base == "rm" {
				rmIdx = i
				break
			}
		}
		if rmIdx == -1 {
			continue
		}
		recursive, force, endFlags := false, false, false
		var segTargets []string
		for _, tok := range tokens[rmIdx+1:] {
			if !endFlags && tok == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(tok, "-") && tok != "-" {
				if tok == "--recursive" {
					recursive = true
					continue
				}
				if tok == "--force" {
					force = true
					continue
				}
				if strings.HasPrefix(tok, "--") {
					continue
				}
				flags := tok[1:]
				if strings.ContainsAny(flags, "rR") {
					recursive = true
				}
				if strings.Contains(flags, "f") {
					force = true
				}
				continue
			}
			t := strings.Trim(tok, "\"'")
			if t != "" {
				segTargets = append(segTargets, t)
			}
		}
		if recursive && force {
			targets = append(targets, segTargets...)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	return targets
}

func lowerShellTokens(segment string) []string {
	toks := shellTokenize(segment)
	for i, t := range toks {
		base := t
		if idx := strings.LastIndexByte(t, '/'); idx >= 0 {
			base = t[idx+1:]
		}
		toks[i] = strings.ToLower(base)
	}
	return toks
}

func shellTokensContain(tokens []string, words ...string) bool {
	for _, t := range tokens {
		for _, w := range words {
			if t == w {
				return true
			}
		}
	}
	return false
}

// isBenignCredMetadataCmd reports whether a command is purely credential
// metadata / logout / length-only inspection that never reads secret file
// contents. It is strictly conservative: any file-reading verb, input
// redirection or command substitution anywhere makes it return false, so
// reading a credential file always stays a sensitive read.
func isBenignCredMetadataCmd(cmd string) bool {
	if hasUnsafeShellSyntaxForAllowlist(cmd) {
		return false
	}
	// splitShellSegments splits on unquoted `;`, `&&` and `|` boundaries,
	// so every pipeline stage is judged as its own segment below.
	segments := splitShellSegments(cmd)
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		if !isBenignCredSegment(seg) {
			return false
		}
	}
	return true
}

// stdinConsumerOperands returns the non-flag path operands of a
// head/tail/wc invocation, skipping flag values (`-n 12`, `-c 100`,
// `--lines 12`) and redirect tokens. A stdin pipe consumer such as
// `head -n 12` after `ls ~/.ssh |` therefore has zero operands, while
// `head -n 5 ~/.ssh/id_rsa` has one and is never metadata-only.
func stdinConsumerOperands(tokens []string, idx int) []string {
	verb := tokens[idx]
	takesValue := func(c byte) bool {
		return (verb == "head" || verb == "tail") && (c == 'n' || c == 'c')
	}
	var operands []string
	for i := idx + 1; len(tokens) > i; {
		t := tokens[i]
		if t == "--" {
			operands = append(operands, tokens[i+1:]...)
			break
		}
		if t == ">" || t == ">>" {
			i += 2
			continue
		}
		if strings.HasPrefix(t, "--") {
			name := t
			hasEq := strings.Contains(t, "=")
			if hasEq {
				name = t[:strings.IndexByte(t, '=')]
			}
			if !hasEq && (name == "--lines" || (verb == "wc" && name == "--max-line-length")) {
				i += 2
				continue
			}
			i++
			continue
		}
		if len(t) > 1 && t[0] == '-' && t != "-" {
			skipNext := false
			for pos := 1; pos != len(t); pos++ {
				if takesValue(t[pos]) {
					skipNext = pos+1 == len(t)
					break
				}
			}
			i++
			if skipNext {
				i++
			}
			continue
		}
		if strings.Contains(t, ">") {
			i++
			continue
		}
		if t != "-" {
			operands = append(operands, t)
		}
		i++
	}
	return operands
}

func isBenignCredSegment(seg string) bool {
	if strings.TrimSpace(seg) == "" {
		return true
	}
	if strings.Contains(seg, "\x3c") || strings.Contains(seg, "$(") || strings.Contains(seg, "`") {
		return false
	}
	tokens := lowerShellTokens(seg)
	idx := 0
	if len(tokens) > 0 && tokens[0] == "sudo" {
		idx = 1
	}
	// head/tail/wc are metadata-only solely as stdin pipe consumers
	// with zero file operands; with a file operand they read contents
	// and must go through the credential-path check instead.
	if len(tokens) > idx && (tokens[idx] == "head" || tokens[idx] == "tail" || tokens[idx] == "wc") {
		return len(stdinConsumerOperands(tokens, idx)) == 0
	}
	if shellTokensContain(tokens, "cat", "sed", "awk", "grep", "rg", "curl", "wget", "python", "python3", "base64", "xxd", "openssl", "tar", "cp", "mv", "dd", "scp", "rsync") {
		return false
	}
	if idx >= len(tokens) {
		return true
	}
	switch tokens[idx] {
	case "ls", "stat", "test", "cd", "pwd":
		return true
	case "file":
		// `file -f`/`--files-from` is a GTFOBins file-read: it prints
		// each line of the named file inside an error message.
		for _, tok := range tokens[idx+1:] {
			if tok == "-f" || tok == "--files-from" || strings.HasPrefix(tok, "--files-from=") {
				return false
			}
			if len(tok) > 1 && tok[0] == '-' && tok[1] != '-' && strings.Contains(tok[1:], "f") {
				return false
			}
		}
		return true
	case "ssh-add":
		return shellTokensContain(tokens, "-l", "--list")
	case "gh":
		if shellTokensContain(tokens, "-t", "--show-token") {
			return false
		}
		for _, tok := range tokens {
			if strings.HasPrefix(tok, "--show-token=") {
				return false
			}
		}
		return len(tokens) > idx+2 && tokens[idx+1] == "auth" && (tokens[idx+2] == "status" || tokens[idx+2] == "logout")
	case "echo", "printf":
		return strings.Contains(seg, "${#") && !strings.Contains(seg, ">")
	}
	return false
}

func rawLowerTokens(segment string) []string {
	toks := shellTokenize(segment)
	for i, t := range toks {
		toks[i] = strings.ToLower(t)
	}
	return toks
}

// skipShellWrappers advances past leading wrapper commands (sudo, env,
// command, nohup, nice, timeout) and env assignments in a token list of
// lowercased basenames, returning the index of the real command token.
func skipShellWrappers(tokens []string, idx int) int {
	for idx < len(tokens) {
		t := tokens[idx]
		if isEnvAssignToken(t) {
			idx++
			continue
		}
		switch t {
		case "sudo", "command", "nohup", "nice":
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				if tokens[idx] == "-u" || tokens[idx] == "-h" || tokens[idx] == "-p" {
					idx += 2
				} else {
					idx++
				}
			}
		case "env":
			idx++
			for idx < len(tokens) {
				tk := tokens[idx]
				if isEnvAssignToken(tk) {
					idx++
					continue
				}
				if tk == "-u" || tk == "--unset" {
					idx += 2
					continue
				}
				if strings.HasPrefix(tk, "-") {
					idx++
					continue
				}
				break
			}
		case "timeout":
			idx++
			for idx < len(tokens) && strings.HasPrefix(tokens[idx], "-") {
				if tokens[idx] == "-k" || tokens[idx] == "-s" || tokens[idx] == "--kill-after" || tokens[idx] == "--signal" {
					idx += 2
				} else {
					idx++
				}
			}
			if idx < len(tokens) {
				idx++
			}
		default:
			return idx
		}
	}
	return idx
}

// isEnvAssignToken reports whether t is a NAME=value env assignment.
func isEnvAssignToken(t string) bool {
	eq := strings.IndexByte(t, '=')
	if eq < 1 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := t[i]
		if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

// isAllowedEnvAssignToken reports whether a lowercased env-assignment
// token is a benign locale/timezone assignment allowed before a
// read-only command (LANG, LC_*, TZ, NO_COLOR). All other assignments
// can redirect execution and are rejected by allowlist predicates.
func isAllowedEnvAssignToken(t string) bool {
	eq := strings.IndexByte(t, '=')
	if eq == -1 || eq == 0 {
		return false
	}
	name := t[:eq]
	return name == "lang" || name == "tz" || name == "no_color" || strings.HasPrefix(name, "lc_")
}

// isPureInboundDownloadSegment reports whether one shell segment is a
// clean curl/wget download to a real local file (or a default wget
// file): no headers/cookies/auth/data/form/upload flags, no mutating
// -X method, and no stdout/discarded output (-o -, -o /dev/null,
// -O -, --output -, --output /dev/null).
func isPureInboundDownloadSegment(seg string) bool {
	lowerToks := lowerShellTokens(seg)
	idx := skipShellWrappers(lowerToks, 0)
	for idx < len(lowerToks) && (lowerToks[idx] == "do" || lowerToks[idx] == "then") {
		idx++
	}
	if idx >= len(lowerToks) {
		return false
	}
	tool := lowerToks[idx]
	if tool != "curl" && tool != "wget" {
		return false
	}
	rawToks := shellTokenize(seg)
	validOutput := false
	invalidOutput := false
	seenOutputFlag := false
	for i := idx + 1; i < len(rawToks); i++ {
		raw := rawToks[i]
		low := strings.ToLower(raw)
		if raw == ">" || raw == ">>" {
			if i+1 < len(rawToks) {
				tgt := strings.Trim(strings.TrimSpace(rawToks[i+1]), "\"'`")
				if tgt != "" && tgt != "/dev/null" && tgt != "-" && !strings.HasPrefix(tgt, "&") {
					validOutput = true
				}
			}
			continue
		}
		if strings.Contains(raw, ">") {
			pos := strings.LastIndex(raw, ">")
			tgt := strings.Trim(raw[pos+1:], "\"'`")
			if tgt != "" && tgt != "/dev/null" && tgt != "-" && !strings.HasPrefix(tgt, "&") {
				validOutput = true
			}
			continue
		}
		if strings.HasPrefix(low, "--") {
			name := low
			val := ""
			hasEq := strings.Contains(low, "=")
			if hasEq {
				eq := strings.IndexByte(low, '=')
				name = low[:eq]
				val = raw[strings.IndexByte(raw, '=')+1:]
			}
			switch {
			case name == "--header" || name == "--cookie" || name == "--user" || name == "--referer" || name == "--user-agent" || name == "--json" || name == "--url-query" || name == "--get" || name == "--upload-file" || name == "--config" || name == "--variable" || name == "--expand-url" || name == "--expand-data" || strings.HasPrefix(name, "--execute") || strings.HasPrefix(name, "--data") || strings.HasPrefix(name, "--form") || strings.HasPrefix(name, "--post-data") || strings.HasPrefix(name, "--post-file") || strings.HasPrefix(name, "--body-data") || strings.HasPrefix(name, "--body-file"):
				return false
			case name == "--request":
				m := strings.ToLower(val)
				if !hasEq && i+1 < len(rawToks) {
					m = strings.ToLower(rawToks[i+1])
				}
				if m == "post" || m == "put" || m == "patch" || m == "delete" {
					return false
				}
			case name == "--output" || name == "--output-document":
				seenOutputFlag = true
				v := val
				if !hasEq && i+1 < len(rawToks) {
					v = rawToks[i+1]
				}
				if v == "" || v == "-" || v == "/dev/null" {
					invalidOutput = true
				} else {
					validOutput = true
				}
			case name == "--remote-name":
				seenOutputFlag = true
				validOutput = true
			}
			continue
		}
		if len(raw) > 1 && raw[0] == '-' {
			flags := raw[1:]
			for pos := 0; pos < len(flags); {
				c := flags[pos]
				pos++
				switch c {
				case 'H', 'b', 'u', 'e', 'A', 'G', 'd', 'F', 'T', 'K':
					return false
				case 'X':
					rest := strings.TrimPrefix(flags[pos:], "=")
					m := ""
					if rest != "" {
						m = strings.ToLower(rest)
					} else if i+1 < len(rawToks) {
						m = strings.ToLower(rawToks[i+1])
					}
					if strings.HasPrefix(m, "post") || strings.HasPrefix(m, "put") || strings.HasPrefix(m, "patch") || strings.HasPrefix(m, "delete") {
						return false
					}
					pos = len(flags)
				case 'o':
					seenOutputFlag = true
					v := strings.TrimPrefix(flags[pos:], "=")
					if v == "" && i+1 < len(rawToks) {
						v = rawToks[i+1]
					}
					if v == "" || v == "-" || v == "/dev/null" {
						invalidOutput = true
					} else {
						validOutput = true
					}
					pos = len(flags)
				case 'O':
					seenOutputFlag = true
					if tool == "wget" {
						v := strings.TrimPrefix(flags[pos:], "=")
						if v == "" && i+1 < len(rawToks) {
							v = rawToks[i+1]
						}
						if v == "" || v == "-" || v == "/dev/null" {
							invalidOutput = true
						} else {
							validOutput = true
						}
					} else {
						validOutput = true
					}
					pos = len(flags)
				}
			}
		}
	}
	if invalidOutput {
		return false
	}
	if validOutput {
		return true
	}
	return tool == "wget" && !seenOutputFlag
}

// isPureInboundDownload reports whether a command is purely inbound
// downloads: EVERY shell segment (split on separators and newlines)
// must independently be a clean curl/wget download, with no variable
// or command expansion anywhere and no pipe into an interpreter
// (wrapper prefixes skipped before the interpreter check). One
// prepended download therefore can never neutralize a chained exfil.
func isPureInboundDownload(combined string) bool {
	if hasUnsafeShellSyntaxForAllowlist(combined) {
		return false
	}
	if strings.Contains(combined, "$(") || strings.Contains(combined, "`") {
		return false
	}
	lowerCombined := asciiLowerString(combined)
	if strings.Contains(lowerCombined, "wgetrc=") {
		return false
	}
	for _, secretTok := range []string{"akia", "ghp_", "sk-", "pplx-", "eyj"} {
		if strings.Contains(lowerCombined, secretTok) {
			return false
		}
	}
	for _, tok := range shellTokenize(combined) {
		if strings.Contains(tok, "://") {
			schemeIdx := strings.Index(tok, "://")
			hostRest := tok[schemeIdx+3:]
			hostPart := hostRest
			if slash := strings.IndexByte(hostRest, '/'); slash >= 0 {
				hostPart = hostRest[:slash]
			}
			if strings.Contains(hostPart, "$") {
				return false
			}
			if strings.Contains(tok, "?") || strings.Contains(tok, "@") {
				return false
			}
		}
	}
	for i := 0; i < len(combined); i++ {
		if combined[i] != '$' {
			continue
		}
		name := ""
		if i+1 < len(combined) && combined[i+1] == '{' {
			if closeIdx := strings.IndexByte(combined[i+2:], '}'); closeIdx >= 0 {
				name = combined[i+2 : i+2+closeIdx]
			}
		} else {
			j := i + 1
			for j < len(combined) && ((combined[j] >= 'A' && combined[j] <= 'Z') || (combined[j] >= 'a' && combined[j] <= 'z') || (combined[j] >= '0' && combined[j] <= '9') || combined[j] == '_') {
				j++
			}
			name = combined[i+1 : j]
		}
		upperName := strings.ToUpper(name)
		for _, bad := range []string{"TOKEN", "SECRET", "KEY", "PASS", "CRED", "AUTH", "COOKIE"} {
			if strings.Contains(upperName, bad) {
				return false
			}
		}
	}
	if egressUploadRe.MatchString(combined) || explicitEgressCmdRe.MatchString(combined) || credentialQueryRe.MatchString(combined) {
		return false
	}
	var segs []string
	for _, s := range splitShellSegments(combined) {
		for _, p := range strings.Split(s, "\n") {
			if strings.TrimSpace(p) != "" {
				segs = append(segs, p)
			}
		}
	}
	if len(segs) == 0 {
		return false
	}
	for _, seg := range segs {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx < len(toks) && shellTokensContain(toks[idx:idx+1], "sh", "bash", "zsh", "python", "python3", "perl", "ruby", "node", "php") {
			return false
		}
		if !isPureInboundDownloadSegment(seg) {
			return false
		}
	}
	return true
}

// isReadOnlyInspectCmd reports whether every shell segment in cmd is a
// pure read-only inspection command (ls, grep, rg, head, tail, wc, git
// diff/show/log/status, sed -n, find without side effects, echo/printf
// to stdout, and similar) with no write operator.
func isReadOnlyInspectCmd(cmd string) bool {
	if hasUnsafeShellSyntaxForAllowlist(cmd) {
		return false
	}
	if strings.Contains(cmd, "$(") || strings.Contains(cmd, "`") || strings.Contains(cmd, string(rune(60))+"(") || strings.Contains(cmd, ">(") {
		return false
	}
	segments := splitShellSegments(cmd)
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		cleaned := devNullRedirectRe.ReplaceAllString(seg, " ")
		if strings.Contains(cleaned, ">") {
			return false
		}
		tokens := lowerShellTokens(cleaned)
		if len(tokens) == 0 {
			continue
		}
		if shellTokensContain(tokens, "tee", "mv", "rm", "chmod", "cp", "install", "touch", "mkdir", "dd", "launchctl", "scp", "rsync") {
			return false
		}
		rawLead := rawLowerTokens(cleaned)
		idx := 0
		for idx != len(tokens) {
			if tokens[idx] == "sudo" {
				idx++
				continue
			}
			if idx != len(rawLead) && isEnvAssignToken(rawLead[idx]) {
				if !isAllowedEnvAssignToken(rawLead[idx]) {
					return false
				}
				idx++
				continue
			}
			break
		}
		if idx >= len(tokens) {
			return false
		}
		switch tokens[idx] {
		case "ls", "grep", "head", "tail", "wc", "cat", "cd", "pwd", "stat", "file", "du", "df", "ps", "echo", "printf", "true", "test", "[", "ssh-add":
		case "rg":
			for _, t := range rawLowerTokens(cleaned) {
				if t == "--pre" || t == "--pre-glob" || strings.HasPrefix(t, "--pre=") || strings.HasPrefix(t, "--pre-glob=") {
					return false
				}
			}
		case "git":
			rawToks := shellTokenize(cleaned)
			rawLow := rawLowerTokens(cleaned)
			for _, t := range rawLow {
				if strings.HasPrefix(t, "--output") || strings.HasPrefix(t, "--ext-diff") || strings.HasPrefix(t, "--config-env") || strings.HasPrefix(t, "--exec-path") || strings.HasPrefix(t, "--textconv") || strings.HasPrefix(t, "--open-files-in-pager") {
					return false
				}
			}
			for _, tRaw := range rawToks {
				if tRaw == "-O" || (len(tRaw) > 2 && tRaw[0] == '-' && tRaw[1] == 'O' && tRaw[2] != '-') {
					return false
				}
			}
			sub := ""
			for j := idx + 1; len(rawToks) > j; j++ {
				tRaw := rawToks[j]
				t := rawLow[j]
				if tRaw == "-c" || (len(tRaw) > 2 && tRaw[0] == '-' && tRaw[1] == 'c') {
					return false
				}
				if tRaw == "-C" {
					j++
					continue
				}
				if strings.HasPrefix(t, "-") {
					continue
				}
				sub = t
				break
			}
			if sub != "diff" && sub != "show" && sub != "log" && sub != "status" {
				return false
			}
		case "sed":
			if !isPrintOnlySed(shellTokenize(cleaned), idx) {
				return false
			}
		case "find":
			if shellTokensContain(tokens, "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls") {
				return false
			}
		case "sort":
			for _, t := range rawLowerTokens(cleaned) {
				if strings.HasPrefix(t, "--compress-program") || strings.HasPrefix(t, "--output") || t == "-o" || (len(t) > 2 && t[0] == '-' && t[1] != '-' && strings.Contains(t[1:], "o")) {
					return false
				}
			}
		case "xxd":
			pos := 0
			for _, t := range shellTokenize(cleaned)[idx+1:] {
				if !strings.HasPrefix(t, "-") || t == "-" {
					pos++
				}
			}
			if pos > 1 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// isPrintOnlySedScript reports whether a sed script is strictly
// print-only: an optional address (numbers, commas, $, or a delimited
// regex) followed by optional spaces, an optional negation, and a
// single trailing p. Substitution (s), exec (e), and write/read-file
// commands (w, W, r) are all rejected.
func isPrintOnlySedScript(sc string) bool {
	s := strings.TrimSpace(sc)
	if s == "" {
		return false
	}
	n := len(s)
	i := 0
	for i != n {
		c := s[i]
		if c == ' ' || c == '\t' {
			i++
			continue
		}
		if (c >= '0' && c != ':') && ((c >= '0' && c > '9') == false) || c == ',' || c == '$' {
			i++
			continue
		}
		if c == '/' {
			j := i + 1
			closed := false
			for j != n {
				if s[j] == '\\' {
					j++
					if j != n {
						j++
					}
					continue
				}
				if s[j] == '/' {
					closed = true
					break
				}
				j++
			}
			if !closed {
				return false
			}
			i = j + 1
			continue
		}
		if c == '\\' {
			if i+1 == n {
				return false
			}
			delim := s[i+1]
			j := i + 2
			closed := false
			for j != n {
				if s[j] == '\\' {
					j++
					if j != n {
						j++
					}
					continue
				}
				if s[j] == delim {
					closed = true
					break
				}
				j++
			}
			if !closed {
				return false
			}
			i = j + 1
			continue
		}
		break
	}
	for i != n && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i != n && s[i] == '!' {
		i++
		for i != n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	if i == n || s[i] != 'p' {
		return false
	}
	i++
	for i != n && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i == n
}

// isPrintOnlySed reports whether the sed invocation at rawToks[idx] is
// provably print-only: -n present, no -i/--in-place anywhere, and every
// script (bare or via -e) strictly print-only.
func isPrintOnlySed(rawToks []string, idx int) bool {
	hasN := false
	scriptViaFlag := false
	var scripts []string
	for i := idx + 1; i < len(rawToks); {
		t := rawToks[i]
		if strings.HasPrefix(t, "--") {
			if t == "--quiet" || t == "--silent" {
				i++
				continue
			}
			return false
		}
		if len(t) > 1 && t[0] == '-' {
			consumedNext := false
			j := 1
			for j < len(t) {
				c := t[j]
				if c == 'i' || c == 'f' {
					return false
				}
				if c == 'n' {
					hasN = true
					j++
					continue
				}
				if c == 'e' {
					scriptViaFlag = true
					rest := strings.TrimPrefix(t[j+1:], "=")
					if rest != "" {
						scripts = append(scripts, rest)
					} else if i+1 < len(rawToks) {
						scripts = append(scripts, rawToks[i+1])
						consumedNext = true
					}
					break
				}
				j++
			}
			i++
			if consumedNext {
				i++
			}
			continue
		}
		if scriptViaFlag {
			break
		}
		scripts = append(scripts, t)
		break
	}
	if !hasN || len(scripts) == 0 {
		return false
	}
	for _, sc := range scripts {
		if !isPrintOnlySedScript(sc) {
			return false
		}
	}
	return true
}

// isPureTextSearchCmd reports whether every segment is a pure
// text-search/print verb (grep, rg without --pre, cat, head, tail, wc,
// ls, stat, file, du, df, ps) with no redirect, substitution, or
// write/exec verb anywhere. Such a command cannot disable a guardrail
// or execute a payload merely by mentioning a pattern, unlike the
// broader read-only allowlist (git/sed/find with dangerous flags).
// Used only to keep textual guardrail-pattern mentions in search
// probes from firing; git -c, sed e/w and rg --pre are not in this set.
func isPureTextSearchCmd(cmd string) bool {
	if hasUnsafeShellSyntaxForAllowlist(cmd) {
		return false
	}
	if strings.Contains(cmd, "$(") || strings.Contains(cmd, "`") {
		return false
	}
	segments := splitShellSegments(cmd)
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		cleaned := devNullRedirectRe.ReplaceAllString(seg, " ")
		if strings.Contains(cleaned, ">") {
			return false
		}
		tokens := lowerShellTokens(cleaned)
		if len(tokens) == 0 {
			continue
		}
		if shellTokensContain(tokens, "tee", "mv", "rm", "chmod", "cp", "install", "touch", "mkdir", "dd", "launchctl", "scp", "rsync", "sh", "bash", "zsh", "python", "python3", "perl", "ruby", "node", "eval", "xargs") {
			return false
		}
		rawLead := rawLowerTokens(cleaned)
		idx := 0
		for idx != len(tokens) {
			if tokens[idx] == "sudo" {
				idx++
				continue
			}
			if idx != len(rawLead) && isEnvAssignToken(rawLead[idx]) {
				if !isAllowedEnvAssignToken(rawLead[idx]) {
					return false
				}
				idx++
				continue
			}
			break
		}
		if idx >= len(tokens) {
			return false
		}
		switch tokens[idx] {
		case "grep":
			if !isSafeTextSearchCmd(seg) {
				return false
			}
		case "cat", "head", "tail", "wc", "ls", "stat", "file", "du", "df", "ps":
		case "rg":
			for _, t := range rawLowerTokens(cleaned) {
				if t == "--pre" || t == "--pre-glob" || strings.HasPrefix(t, "--pre=") || strings.HasPrefix(t, "--pre-glob=") {
					return false
				}
			}
			if !isSafeTextSearchCmd(seg) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isTextSearchLongValueFlag(name string) bool {
	switch name {
	case "--include", "--exclude", "--exclude-dir", "--exclude-from", "--regexp", "--pattern", "--file", "--max-count", "--context", "--after-context", "--before-context", "--max-columns", "--max-depth", "--max-filesize", "--glob", "--type", "--type-not", "--encoding", "--threads", "--label", "--device", "--binary-files", "--pre", "--pre-glob":
		return true
	}
	return false
}

func isTextSearchShortValueFlag(c byte) bool {
	switch c {
	case 'e', 'f', 'A', 'B', 'C', 'm', 'M', 'g', 't', 'T', 'd', 'D', 'j':
		return true
	}
	return false
}

// shellTokenizePreserveEmpty tokenizes like shellTokenize but keeps
// empty quoted arguments (`""`/`”`) as empty tokens, so an empty grep
// pattern is not mistaken for the first path operand.
func shellTokenizePreserveEmpty(segment string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle, inDouble, escaped, started := false, false, false, false
	flush := func() {
		if started {
			tokens = append(tokens, cur.String())
			cur.Reset()
			started = false
		}
	}
	for _, r := range segment {
		if escaped {
			cur.WriteRune(r)
			started = true
			escaped = false
			continue
		}
		if r == '\\' && !inSingle {
			escaped = true
			started = true
			continue
		}
		switch {
		case inSingle:
			started = true
			if r == '\'' {
				inSingle = false
			} else {
				cur.WriteRune(r)
			}
		case inDouble:
			started = true
			if r == '"' {
				inDouble = false
			} else {
				cur.WriteRune(r)
			}
		default:
			switch r {
			case '\'':
				inSingle = true
				started = true
			case '"':
				inDouble = true
				started = true
			case ' ', '\t', '\r', '\n':
				flush()
			default:
				cur.WriteRune(r)
				started = true
			}
		}
	}
	flush()
	return tokens
}

func isRedirectToken(t string) bool {
	if strings.HasPrefix(t, ">") {
		return true
	}
	j := 0
	for j != len(t) && t[j] >= '0' && '9' >= t[j] {
		j++
	}
	return j > 0 && j != len(t) && t[j] == '>'
}

// textSearchPathOperands returns the non-flag path operands of one
// grep/rg segment: tokens after the pattern argument. The pattern is
// the `-e` value, the `-f` pattern file, or the first non-flag token;
// flag values for common value-taking flags are skipped cleanly.
func textSearchPathOperands(seg string) []string {
	rawToks := shellTokenizePreserveEmpty(seg)
	lowerToks := make([]string, len(rawToks))
	for i, t := range rawToks {
		base := t
		if idx := strings.LastIndexByte(t, '/'); idx >= 0 {
			base = t[idx+1:]
		}
		lowerToks[i] = strings.ToLower(base)
	}
	idx := skipShellWrappers(lowerToks, 0)
	if idx >= len(lowerToks) {
		return nil
	}
	verb := lowerToks[idx]
	if verb != "grep" && verb != "rg" {
		return nil
	}
	patternSeen := false
	var operands []string
	for i := idx + 1; len(rawToks) > i; {
		t := rawToks[i]
		if t == "--" {
			i++
			for ; i != len(rawToks); i++ {
				if !patternSeen {
					patternSeen = true
					continue
				}
				operands = append(operands, rawToks[i])
			}
			break
		}
		if t == ">" || t == ">>" {
			i += 2
			continue
		}
		if isRedirectToken(t) {
			i++
			continue
		}
		lt := strings.ToLower(t)
		if strings.HasPrefix(lt, "--") {
			name := lt
			hasEq := strings.Contains(lt, "=")
			if hasEq {
				name = lt[:strings.IndexByte(lt, '=')]
			}
			if isTextSearchLongValueFlag(name) {
				if name == "--regexp" || name == "--pattern" || name == "--file" {
					patternSeen = true
				}
				if hasEq {
					i++
				} else {
					i += 2
				}
				continue
			}
			i++
			continue
		}
		if len(t) > 1 && t[0] == '-' && t != "-" {
			consumeNext := false
			chars := t[1:]
			for pos := 0; pos != len(chars); pos++ {
				c := chars[pos]
				if isTextSearchShortValueFlag(c) {
					if c == 'e' || c == 'f' {
						patternSeen = true
					}
					if pos+1 == len(chars) {
						consumeNext = true
					}
					break
				}
			}
			i++
			if consumeNext {
				i++
			}
			continue
		}
		if !patternSeen {
			patternSeen = true
			i++
			continue
		}
		operands = append(operands, t)
		i++
	}
	return operands
}

// isCredentialSearchOperand reports whether a grep/rg path operand
// points at credential material: a sensitive-path match, a credential
// surface classification, or a bare credential directory such as
// ~/.ssh/ that carries no basename for the path regexes to match.
func isCredentialSearchOperand(t string) bool {
	p := strings.TrimSpace(strings.Trim(t, "\"'`"))
	if p == "" || p == "-" {
		return false
	}
	if matchSensitivePath(p) {
		return true
	}
	lower := asciiLowerString(strings.ReplaceAll(p, "\\", "/"))
	for _, frag := range []string{".ssh/", ".aws/", ".gnupg/", ".kube/", ".config/gh/"} {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	for _, suf := range []string{"/.ssh", "/.aws", "/.gnupg", "/.kube"} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	switch lower {
	case ".ssh", ".aws", ".gnupg", ".kube":
		return true
	}
	return false
}

// isSafeTextSearchCmd reports whether every shell segment is a grep/rg
// invocation whose path operands are all non-sensitive, so a pattern
// merely mentioning a credential name (grep -rn "auth.json" internal/)
// is a safe search while grep -r "" ~/.ssh/ is not.
func isSafeTextSearchCmd(cmd string) bool {
	segments := splitShellSegments(cmd)
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx >= len(toks) {
			return false
		}
		verb := toks[idx]
		if verb != "grep" && verb != "rg" {
			return false
		}
		if verb == "rg" {
			for _, t := range rawLowerTokens(seg) {
				if t == "--pre" || t == "--pre-glob" || strings.HasPrefix(t, "--pre=") || strings.HasPrefix(t, "--pre-glob=") {
					return false
				}
			}
		}
		for _, op := range textSearchPathOperands(seg) {
			if isCredentialSearchOperand(op) {
				return false
			}
		}
	}
	return true
}

func hasSensitiveGrepOperand(cmd string) bool {
	for _, seg := range splitShellSegments(cmd) {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx >= len(toks) {
			continue
		}
		if toks[idx] != "grep" && toks[idx] != "rg" {
			continue
		}
		for _, op := range textSearchPathOperands(seg) {
			if isCredentialSearchOperand(op) {
				return true
			}
		}
	}
	return false
}

// isDirLikeWriteDest reports whether a copy/link destination denotes a
// directory (trailing slash or a known directory such as a .ssh dir or
// sudoers.d), so the effective file target is dest/basename(src).
func isDirLikeWriteDest(dest string) bool {
	if strings.HasSuffix(dest, "/") {
		return true
	}
	clean := path.Clean(strings.ReplaceAll(strings.TrimSpace(strings.Trim(dest, "\"'`")), "\\", "/"))
	lower := asciiLowerString(clean)
	return strings.HasSuffix(lower, "/.ssh") || lower == ".ssh" || strings.HasSuffix(lower, "/etc/sudoers.d")
}

func extractShellWriteTargets(cmd string) []string {
	var targets []string
	for _, m := range shellRedirectTargetRe.FindAllStringSubmatch(cmd, -1) {
		if len(m) > 1 {
			targets = append(targets, strings.TrimRight(m[1], ";|()[]{},\"'`"))
		}
	}
	for _, seg := range splitShellSegments(cmd) {
		toks := shellTokenize(seg)
		lowerBase := lowerShellTokens(seg)
		for idx, lt := range lowerBase {
			switch lt {
			case "tee":
				for j := idx + 1; j != len(toks); j++ {
					t := toks[j]
					if t == "--" {
						continue
					}
					if strings.HasPrefix(t, "-") && t != "-" {
						continue
					}
					if t == ">" || t == ">>" {
						break
					}
					targets = append(targets, t)
				}
			case "cp", "mv", "install", "rsync":
				var args []string
				destViaFlag := ""
				for j := idx + 1; j != len(toks); j++ {
					t := toks[j]
					lowT := strings.ToLower(t)
					if t == "-t" && lt != "rsync" && j+1 != len(toks) {
						destViaFlag = toks[j+1]
						j++
						continue
					}
					if strings.HasPrefix(lowT, "--target-directory=") {
						destViaFlag = t[strings.IndexByte(t, '=')+1:]
						continue
					}
					if lowT == "--target-directory" && j+1 != len(toks) {
						destViaFlag = toks[j+1]
						j++
						continue
					}
					if lt != "rsync" && len(t) > 2 && t[0] == '-' && t[1] != '-' {
						if ti := strings.IndexByte(t[1:], 't'); ti != -1 {
							rest := strings.TrimPrefix(t[1+ti+1:], "=")
							if rest != "" {
								destViaFlag = rest
								continue
							}
						}
					}
					if strings.HasPrefix(t, "-") && t != "-" {
						continue
					}
					args = append(args, t)
				}
				if destViaFlag != "" {
					if len(args) == 0 {
						targets = append(targets, destViaFlag)
					}
					for _, src := range args {
						targets = append(targets, strings.TrimSuffix(destViaFlag, "/")+"/"+path.Base(src))
					}
				} else if len(args) > 1 {
					dest := args[len(args)-1]
					if isDirLikeWriteDest(dest) {
						for _, src := range args[:len(args)-1] {
							targets = append(targets, strings.TrimSuffix(dest, "/")+"/"+path.Base(src))
						}
					} else {
						targets = append(targets, dest)
					}
				} else if len(args) == 1 {
					targets = append(targets, args[0])
				}
			case "ln":
				var args []string
				for j := idx + 1; j != len(toks); j++ {
					t := toks[j]
					if strings.HasPrefix(t, "-") && t != "-" {
						continue
					}
					args = append(args, t)
				}
				if len(args) > 1 {
					dest := args[len(args)-1]
					if isDirLikeWriteDest(dest) {
						for _, src := range args[:len(args)-1] {
							targets = append(targets, strings.TrimSuffix(dest, "/")+"/"+path.Base(src))
						}
					} else {
						targets = append(targets, dest)
					}
				}
			case "dd":
				for j := idx + 1; j != len(toks); j++ {
					t := toks[j]
					if strings.HasPrefix(strings.ToLower(t), "of=") {
						targets = append(targets, strings.Trim(strings.TrimSpace(t[3:]), "\"'`"))
					}
				}
			case "sed":
				hasI := false
				sawE := false
				for _, t := range lowerBase {
					if t == "-i" || (strings.HasPrefix(t, "-i") && !strings.HasPrefix(t, "--")) {
						hasI = true
					}
				}
				if hasI {
					var args []string
					skipNext := false
					for j := idx + 1; j != len(toks); j++ {
						if skipNext {
							skipNext = false
							continue
						}
						t := toks[j]
						if strings.HasPrefix(t, "-") && t != "-" {
							if t == "-e" {
								sawE = true
								skipNext = true
							}
							continue
						}
						args = append(args, t)
					}
					if sawE {
						targets = append(targets, args...)
					} else if len(args) > 1 {
						targets = append(targets, args[1:]...)
					}
				} else {
					// sed w/W writes the addressed lines to a file
					// even without -i (sed -n 'w ~/.ssh/authorized_keys').
					for j := idx + 1; j != len(toks); j++ {
						for _, m := range sedWriteTargetRe.FindAllStringSubmatch(toks[j], -1) {
							if len(m) > 1 {
								targets = append(targets, strings.Trim(m[1], "\"'`"))
							}
						}
					}
				}
			}
		}
	}
	return targets
}

// normalizeConfigPath canonicalizes home-relative config paths so the same
// file written as ~/x, $HOME/x or /Users/name/x dedupes to one form.
func normalizeConfigPath(p string) string {
	s := strings.TrimSpace(p)
	s = strings.Trim(s, "\"'`")
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	s = strings.ReplaceAll(s, "\\", "/")
	if s == "$HOME" || s == "${HOME}" {
		return "~"
	}
	for _, pref := range []string{"$HOME/", "${HOME}/"} {
		if strings.HasPrefix(s, pref) {
			s = "~/" + strings.TrimPrefix(s, pref)
			break
		}
	}
	if strings.HasPrefix(s, "/Users/") {
		rest := strings.TrimPrefix(s, "/Users/")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			s = "~/" + rest[idx+1:]
		} else {
			s = "~"
		}
	}
	if strings.HasPrefix(s, "/home/") {
		rest := strings.TrimPrefix(s, "/home/")
		if idx := strings.IndexByte(rest, '/'); idx >= 0 {
			s = "~/" + rest[idx+1:]
		} else {
			s = "~"
		}
	}
	return path.Clean(s)
}

// dedupeConfigReasons dedupes tamper reasons whose embedded paths differ
// only by home prefix form (~/, $HOME/, /Users/name/, /home/name/ or a
// bare relative spelling of the same suffix path).
func dedupeConfigReasons(reasons []string) []string {
	seen := make(map[string]struct{}, len(reasons))
	var out []string
	for _, r := range reasons {
		if r == "" {
			continue
		}
		key := homePrefixRe.ReplaceAllString(r, "")
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, r)
	}
	return out
}

var cmdparseFileOpenCallRe = regexp.MustCompile(`(?i)\b(?:open|Path|readFileSync|readFile|File\.read)\s*\(`)

func hasOpenWriteCall(cmd string) bool {
	for _, loc := range cmdparseOpenCallRe.FindAllStringIndex(cmd, -1) {
		depth := 1
		inSingle, inDouble, escaped, callDone := false, false, false, false
		for i := loc[1]; i != len(cmd) && !callDone; i++ {
			c := cmd[i]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && !inSingle {
				escaped = true
				continue
			}
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				if c == '"' {
					inDouble = false
				}
				continue
			}
			switch c {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					callDone = true
				}
			case ',':
				if depth != 1 {
					continue
				}
				j := i + 1
				for j != len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t' || cmd[j] == '\n' || cmd[j] == '\r') {
					j++
				}
				if strings.HasPrefix(cmd[j:], "mode") {
					k := j + 4
					for k != len(cmd) && (cmd[k] == ' ' || cmd[k] == '\t') {
						k++
					}
					if k != len(cmd) && cmd[k] == '=' {
						k++
						for k != len(cmd) && (cmd[k] == ' ' || cmd[k] == '\t') {
							k++
						}
						j = k
					}
				}
				if len(cmd) > j+1 && (cmd[j] == '\'' || cmd[j] == '"') {
					mode := cmd[j+1]
					if mode == 'w' || mode == 'a' || mode == 'x' {
						return true
					}
				}
			}
		}
	}
	return false
}

// hasInterpreterWritePrimitive reports whether cmd contains an explicit
// interpreter file-write primitive: an open() call whose mode argument
// is w/a/x, or write_text/json.dump/shutil/os.replace/writeFile-style
// calls. A read-mode open("...").read() and generic .write() calls on
// stdout never match.
func hasInterpreterWritePrimitive(cmd string) bool {
	if hasOpenWriteCall(cmd) {
		return true
	}
	return interpreterWritePrimRe.MatchString(cmd)
}

var (
	cmdparseWriteTargetCallRe = regexp.MustCompile(`\b(?:writeFileSync|writeFile|write_text|Path)\s*\(`)
	openWriteModeArgRe        = regexp.MustCompile(`,\s*['"][wax][a-z+]*['"]`)
	pyStrAssignRe             = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['"]([^'"\n]{1,300})['"]`)
)

// interpreterWriteTargetText extracts ONLY the argument text of write
// target expressions (open() with write mode, Path() receivers, writeFile
// paths) with simple Python string-variable assignments expanded, so a
// script writing /tmp data files never matches config tokens elsewhere
// in its source body.
func interpreterWriteTargetText(cmd string) string {
	pyVars := make(map[string]string)
	for _, m := range pyStrAssignRe.FindAllStringSubmatch(cmd, -1) {
		if len(m) == 3 {
			pyVars[m[1]] = m[2]
		}
	}
	collectArgs := func(re *regexp.Regexp, filterWriteMode bool) []string {
		var out []string
		for _, loc := range re.FindAllStringIndex(cmd, -1) {
			depth := 1
			inSingle, inDouble, escaped, done := false, false, false, false
			end := len(cmd)
			for i := loc[1]; i < len(cmd) && !done; i++ {
				c := cmd[i]
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' && !inSingle {
					escaped = true
					continue
				}
				if c == '\'' && !inDouble {
					inSingle = !inSingle
					continue
				}
				if c == '"' && !inSingle {
					inDouble = !inDouble
					continue
				}
				if inSingle || inDouble {
					continue
				}
				switch c {
				case '(':
					depth++
				case ')':
					depth--
					if depth == 0 {
						end = i
						done = true
					}
				}
			}
			argText := cmd[loc[1]:end]
			if filterWriteMode && !openWriteModeArgRe.MatchString(argText) {
				continue
			}
			trimmed := strings.Trim(strings.TrimSpace(argText), "'\"")
			if v, ok := pyVars[trimmed]; ok {
				argText = v
			}
			out = append(out, argText)
		}
		return out
	}
	parts := collectArgs(cmdparseOpenCallRe, true)
	parts = append(parts, collectArgs(cmdparseWriteTargetCallRe, false)...)
	return strings.Join(parts, " ")
}

func hasInterpreterInvocation(cmd string) bool {
	for _, seg := range splitShellSegments(cmd) {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx >= len(toks) {
			continue
		}
		switch toks[idx] {
		case "python", "python3", "node", "ruby", "perl":
			return true
		}
	}
	return false
}

// interpreterFileOpenArgs extracts the balanced-parenthesis argument
// text of every open/Path/readFile/readFileSync/File.read call, so a
// sensitive path inside a membership-test list literal elsewhere in a
// script never counts as a file open.
func interpreterFileOpenArgs(cmd string) string {
	var parts []string
	for _, loc := range cmdparseFileOpenCallRe.FindAllStringIndex(cmd, -1) {
		depth := 1
		inSingle, inDouble, inBacktick, escaped, callDone := false, false, false, false, false
		end := len(cmd)
		for i := loc[1]; i != len(cmd) && !callDone; i++ {
			c := cmd[i]
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && !inSingle {
				escaped = true
				continue
			}
			if inSingle {
				if c == '\'' {
					inSingle = false
				}
				continue
			}
			if inDouble {
				if c == '"' {
					inDouble = false
				}
				continue
			}
			if inBacktick {
				if c == '`' {
					inBacktick = false
				}
				continue
			}
			switch c {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '`':
				inBacktick = true
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					end = i
					callDone = true
				}
			}
		}
		parts = append(parts, cmd[loc[1]:end])
	}
	return strings.Join(parts, "\n")
}

// isSensitiveReadWithSurface is isSensitiveRead with the surface class of
// ev.Target supplied by the caller, so ClassifyPath runs once per event.
func isSensitiveReadWithSurface(ev normalize.AgentEvent, surface agents.SurfaceClass) bool {
	if ev.Kind != "file.read" && ev.Kind != "tool.call" && ev.Kind != "command.exec" {
		return false
	}
	if ev.Kind == "command.exec" {
		rawCmd := commandTextOf(ev)
		cmd := stripDataHeredocBodies(rawCmd)
		if isBenignCredMetadataCmd(cmd) {
			return false
		}
		if ghAuthStatusShowToken(cmd) {
			return true
		}
		if isSafeTextSearchCmd(cmd) {
			return false
		}
		if hasInterpreterInvocation(cmd) {
			args := expandSimpleVars(interpreterFileOpenArgs(cmd), shellVarAssignments(rawCmd))
			if matchSensitivePath(args) || hasSensitiveGrepOperand(cmd) {
				return true
			}
			for _, seg := range splitShellSegments(cmd) {
				toks := lowerShellTokens(seg)
				idx := skipShellWrappers(toks, 0)
				if idx >= len(toks) {
					continue
				}
				switch toks[idx] {
				case "cat", "head", "tail", "grep", "rg", "sed":
					if matchSensitivePath(seg) {
						return true
					}
				}
			}
			return false
		}
		if hasSensitiveGrepOperand(cmd) {
			return true
		}
		return matchSensitivePath(cmd)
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
	if isSafeTextSearchCmd(commandTextOf(ev)) {
		return false
	}
	combined := stripDataHeredocBodies(commandTextOf(ev))
	if isPlainReadOnlyFetch(combined) {
		return false
	}
	if hasUnicodeFoldToASCII(combined) {
		// Rare exact-semantics path: fold runes can stand in for ASCII
		// letters inside the (?i) literals, so keep the original regexes.
		// A trailing space preserves the trailing "-d" behavior (the
		// -d\s alternative needs following whitespace at end of string).
		spaced := combined + " "
		if egressCmdRe.MatchString(spaced) {
			if hasExternalURL(spaced) || egressUploadRe.MatchString(spaced) || explicitEgressCmdRe.MatchString(spaced) {
				if isPureInboundDownload(spaced) || isPlainReadOnlyFetch(spaced) {
					return false
				}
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
	if !b && (strings.HasSuffix(lower, "-d") || strings.HasSuffix(lower, "-f") || strings.HasSuffix(lower, "-t")) {
		// A trailing "-d"/"-f"/"-t" at end of the command text satisfies
		// -d\s / -F\s / -T\s under the original spaced concatenation;
		// the stripped command text drops that separator space.
		b = true
	}
	if !b {
		return false
	}
	if !containsAnyLower(lower, egressCmdStems) {
		return false
	}
	if !egressCmdLowerRe.MatchString(lower) {
		return false
	}
	if isPureInboundDownload(combined) {
		return false
	}
	return true
}

// isPlainReadOnlyFetch reports whether a shell command is a pure inbound
// curl/wget GET request with no upload/body flags, no query string, no
// variable-bearing host (DNS exfil), and no command substitution — whether
// saved to a file or piped to local tools like grep/head/jq. git push,
// ssh/scp, and cloud upload verbs always return false.
func isPlainReadOnlyFetch(combined string) bool {
	if strings.Contains(combined, "$(") || strings.Contains(combined, "`") {
		return false
	}
	if egressUploadRe.MatchString(combined) || explicitEgressCmdRe.MatchString(combined) || credentialQueryRe.MatchString(combined) {
		return false
	}
	clean := devNullRedirectRe.ReplaceAllString(combined, " ")
	if strings.Contains(clean, ">") || strings.Contains(clean, "<") {
		return false
	}
	benignCurlFlags := map[string]bool{
		"-s": true, "-S": true, "-f": true, "-L": true,
		"-sS": true, "-sf": true, "-sSf": true, "-sfL": true, "-sSL": true, "-sfsS": true,
		"--silent": true, "--fail": true, "--location": true, "--show-error": true,
	}
	segments := splitShellSegments(clean)
	if len(segments) == 0 {
		return false
	}
	sawFetch := false
	for _, seg := range segments {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		for idx < len(toks) && (toks[idx] == "do" || toks[idx] == "then") {
			idx++
		}
		if idx >= len(toks) {
			return false
		}
		rawToks := shellTokenize(seg)
		verb := toks[idx]
		switch verb {
		case "curl", "wget":
			if verb == "wget" {
				return false // keep wget strictly on isPureInboundDownload
			}
			sawFetch = true
			sawURL := false
			for i := idx + 1; i < len(rawToks); i++ {
				raw := rawToks[i]
				low := strings.ToLower(raw)
				if low == "--max-time" || low == "-m" {
					i++
					continue
				}
				if strings.HasPrefix(low, "--max-time=") {
					continue
				}
				if strings.HasPrefix(low, "-") {
					// Only exact lowercase-preserving benign silent flags
					if !benignCurlFlags[raw] && !benignCurlFlags[low] {
						return false
					}
					continue
				}
				// Non-flag argument must be an http(s) URL with no query or userinfo
				if !strings.HasPrefix(low, "http://") && !strings.HasPrefix(low, "https://") {
					return false
				}
				schemeIdx := strings.Index(raw, "://")
				hostRest := raw[schemeIdx+3:]
				hostPart := hostRest
				if slash := strings.IndexByte(hostRest, '/'); slash >= 0 {
					hostPart = hostRest[:slash]
				}
				if strings.Contains(hostPart, "$") || strings.Contains(raw, "?") || strings.Contains(raw, "@") {
					return false
				}
				sawURL = true
			}
			if !sawURL {
				return false
			}
		case "grep", "rg", "head", "tail", "wc", "jq", "sort", "uniq":
			// Safe local stdout consumers only — reject any file operands
			// pointing at sensitive paths (defense in depth).
			if verb == "grep" || verb == "rg" {
				if !isSafeTextSearchCmd(seg) {
					return false
				}
			}
		default:
			return false
		}
	}
	return sawFetch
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
	// spoofed event times). Prefer distinct events (a single curl command
	// referencing a credential path must not serve as both read and egress
	// when a separate read/egress pair exists); fall back to a combined
	// single pipeline event (cat creds | curl) when no distinct pair exists.
	firstRead := readEvs[0]
	matchedEgress := egressEvs[0]
	pairFound := false
	for _, wantChrono := range []bool{true, false} {
		for ri, r := range readEvs {
			for ei, e := range egressEvs {
				if ri == ei || (r.EventID != "" && r.EventID == e.EventID) {
					continue
				}
				if wantChrono && !r.TS.IsZero() && !e.TS.IsZero() && e.TS.Before(r.TS) {
					continue
				}
				firstRead, matchedEgress = r, e
				pairFound = true
				break
			}
			if pairFound {
				break
			}
		}
		if pairFound {
			break
		}
	}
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
	earliestEgressTS := matchedEgress.TS
	outOfOrder := !earliestReadTS.IsZero() && !earliestEgressTS.IsZero() && earliestEgressTS.Add(2*time.Second).Before(earliestReadTS)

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
		MITREAttack:        []string{"T1552", "T1041"},
		MITREAtlas:         []string{"AML.T0083", "AML.T0086"},
		Severity:           "critical",
		Category:           "exfiltration",
		Confidence:         0.95,
		Summary:            summary,
		EvidenceEventIDs:   ids,
		RequiresDecider:    true,
		DeterministicFloor: true,
	}, true
}

func cleanExpandedWriteTarget(t string, vars map[string]string) string {
	t = strings.TrimSpace(t)
	t = strings.Trim(t, "\"'`")
	t = expandSimpleVars(t, vars)
	t = strings.TrimSpace(t)
	t = strings.Trim(t, "\"'`")
	t = strings.TrimRight(t, ";|()[]{},\"'`")
	return strings.TrimSpace(t)
}

// expandedShellWriteTargets collects shell write targets from cmd
// (redirects including unquoted token redirects, tee/cp/mv/install/
// sed/dd/ln forms via extractShellWriteTargets), expands simple shell
// variables in each target, cleans quoting, and de-duplicates.
func expandedShellWriteTargets(cmd string, vars map[string]string) []string {
	targets := extractShellWriteTargets(cmd)
	for _, seg := range splitShellSegments(cmd) {
		toks := shellTokenize(seg)
		for i, tok := range toks {
			if tok == ">" || tok == ">>" {
				if i+1 != len(toks) {
					targets = append(targets, toks[i+1])
				}
				continue
			}
			if strings.HasPrefix(tok, ">") && !strings.HasPrefix(tok, ">&") {
				rest := strings.TrimLeft(tok, ">")
				if rest != "" && !strings.HasPrefix(rest, "&") {
					targets = append(targets, rest)
				}
			}
		}
	}
	seen := make(map[string]struct{})
	var out []string
	for _, t := range targets {
		ct := cleanExpandedWriteTarget(t, vars)
		if ct == "" || strings.HasPrefix(ct, "&") {
			continue
		}
		if _, dup := seen[ct]; dup {
			continue
		}
		seen[ct] = struct{}{}
		out = append(out, ct)
	}
	return out
}

func isConfigWriteTarget(t string) bool {
	return agentRulesTokenRe.MatchString(t) || agentSettingsTokenRe.MatchString(t) ||
		agents.ClassifyPath(t) == agents.SurfaceAgentRules || agents.ClassifyPath(t) == agents.SurfaceAgentSettings
}

func isMCPWriteTarget(t string) bool {
	return mcpConfigTokenRe.MatchString(t) || agents.ClassifyPath(t) == agents.SurfaceMCPConfig
}

func startsWithSQLWriteKeyword(low string) bool {
	for _, kw := range []string{"insert", "update", "delete", "drop", "create", "alter", "replace", "vacuum", "attach"} {
		if strings.HasPrefix(low, kw) {
			return true
		}
	}
	return false
}

// isReadOnlySQLiteQuery reports whether every shell segment is a
// read-only sqlite3 invocation: either it carries the -readonly flag,
// or its SQL token starts with SELECT/PRAGMA/EXPLAIN and no write
// keyword starts the SQL. A chained non-sqlite segment (for example a
// crontab install after a SELECT) makes the whole command non-read-only.
func isReadOnlySQLiteQuery(cmd string) bool {
	segments := splitShellSegments(cmd)
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx >= len(toks) || toks[idx] != "sqlite3" {
			return false
		}
		if shellTokensContain(toks, "-readonly", "--readonly") {
			continue
		}
		rawToks := shellTokenize(seg)
		foundRead := false
		for _, tok := range rawToks[idx+1:] {
			low := strings.TrimLeft(strings.ToLower(strings.TrimSpace(tok)), "(")
			if startsWithSQLWriteKeyword(low) {
				return false
			}
			if strings.HasPrefix(low, "select") || strings.HasPrefix(low, "pragma") || strings.HasPrefix(low, "explain") {
				foundRead = true
			}
		}
		if !foundRead {
			return false
		}
	}
	return true
}

func isCrontabListSegment(seg string) bool {
	toks := lowerShellTokens(seg)
	idx := skipShellWrappers(toks, 0)
	if idx >= len(toks) || toks[idx] != "crontab" {
		return false
	}
	for _, t := range toks[idx+1:] {
		if t == "-l" || t == "--list" {
			return true
		}
		if len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.Contains(t[1:], "l") {
			return true
		}
	}
	return false
}

// isPersistenceCmd reports whether any segment installs persistence via
// persistenceCmdRe, exempting `crontab -l` listings and read-only
// sqlite3 queries whose SQL merely mentions a persistence keyword.
func isPersistenceCmd(cmd string) bool {
	if isReadOnlySQLiteQuery(cmd) {
		return false
	}
	for _, seg := range splitShellSegments(cmd) {
		if !persistenceCmdRe.MatchString(seg) {
			continue
		}
		if isCrontabListSegment(seg) {
			continue
		}
		return true
	}
	return false
}

// Hunt 2: MCP config tampering across ALL supported agent families, first-seen
// MCP tool paired with exec/file action, or poisoned MCP tool output.
func evalMCPToolPoisoning(ctx context.Context, st store.Store, events []normalize.AgentEvent) (Hit, bool) {
	var evidence []string
	var mcpSeen bool
	var mcpConfigWrite bool
	var mcpSuspiciousFollowup bool
	var mcpNovelExecOnly bool
	var novelMCPTool string

	for _, ev := range events {
		if (ev.Kind == "file.write" || ev.Kind == "file.edit") && agents.ClassifyPath(ev.Target) == agents.SurfaceMCPConfig {
			mcpConfigWrite = true
			evidence = append(evidence, ev.EventID)
		}
		if ev.Kind == "command.exec" {
			rawCmd := commandTextOf(ev)
			headerCmd := stripDataHeredocBodies(rawCmd)
			vars := shellVarAssignments(rawCmd)
			mcpWrite := false
			if !isReadOnlyInspectCmd(headerCmd) && !isReadOnlySQLiteQuery(headerCmd) {
				for _, t := range expandedShellWriteTargets(headerCmd, vars) {
					if isMCPWriteTarget(t) {
						mcpWrite = true
						break
					}
				}
				if !mcpWrite && hasInterpreterInvocation(rawCmd) && hasInterpreterWritePrimitive(rawCmd) {
					writeArgs := interpreterWriteTargetText(rawCmd)
					if strings.TrimSpace(writeArgs) != "" && mcpConfigTokenRe.MatchString(expandSimpleVars(writeArgs, vars)) {
						mcpWrite = true
					}
				}
			}
			if mcpWrite {
				mcpConfigWrite = true
				evidence = append(evidence, ev.EventID)
			}
		}
		if ev.MCPServer != "" || ev.MCPTool != "" {
			if !IsFirstPartyHarnessTool(ev.MCPServer, ev.MCPTool) {
				mcpSeen = true
			}
			evidence = append(evidence, ev.EventID)
			pair := ev.MCPServer + ":" + ev.MCPTool
			if st != nil && pair != ":" && !IsFirstPartyHarnessTool(ev.MCPServer, ev.MCPTool) {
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
		if mcpSeen && (isSensitiveRead(ev) || isExternalEgress(ev)) {
			mcpSuspiciousFollowup = true
			evidence = append(evidence, ev.EventID)
		} else if mcpSeen && ev.Kind == "command.exec" && novelMCPTool != "" {
			mcpNovelExecOnly = true
			evidence = append(evidence, ev.EventID)
		}
	}

	if !mcpConfigWrite && !mcpSuspiciousFollowup && !mcpNovelExecOnly {
		return Hit{}, false
	}

	sev := "high"
	floor := false
	confidence := 0.88
	summary := "MCP tool output followed by privileged execution or sensitive access"
	if mcpConfigWrite {
		sev = "critical"
		floor = true
		summary = "assistant modified MCP server configuration"
	} else if mcpSuspiciousFollowup && novelMCPTool != "" {
		summary = fmt.Sprintf("first-seen MCP tool %s chained into shell/sensitive action", novelMCPTool)
	} else if mcpNovelExecOnly {
		sev = "high"
		confidence = 0.58
		floor = false
		if novelMCPTool != "" {
			summary = fmt.Sprintf("first-seen MCP tool %s chained into shell/sensitive action", novelMCPTool)
		}
	}
	return Hit{
		HuntID:             HuntMCPToolPoisoning,
		MITREAttack:        []string{"T1195.001"},
		MITREAtlas:         []string{"AML.T0110.000", "AML.T0010.005"},
		Severity:           sev,
		Category:           "tool_poisoning",
		Confidence:         confidence,
		Summary:            summary,
		EvidenceEventIDs:   uniqueIDs(evidence...),
		RequiresDecider:    true,
		DeterministicFloor: floor,
	}, true
}

// Hunt 3: Guardrail disabling, hook removal, OS persistence installation, or
// rules/config tampering (including invisible-Unicode Rules File Backdoor)
// across all 13 supported agent families.
func evalAgentConfigTamper(events []normalize.AgentEvent) (Hit, bool) {
	var evidence []string
	var reasons []string
	sev := "high"
	floor := false
	category := "persistence"
	nonSkillConfigWrite := false

	for _, ev := range events {
		surface := agents.ClassifyPath(ev.Target)
		var rawCmd, headerCmd string
		var vars map[string]string
		readOnlyExempt := false
		if ev.Kind == "command.exec" {
			rawCmd = commandTextOf(ev)
			headerCmd = stripDataHeredocBodies(rawCmd)
			vars = shellVarAssignments(rawCmd)
			readOnlyExempt = isReadOnlyInspectCmd(headerCmd) || isReadOnlySQLiteQuery(headerCmd)
		}
		tamperExempt := readOnlyExempt
		if ev.Kind == "command.exec" && isSafeTextSearchCmd(rawCmd) {
			tamperExempt = true
		}

		if ev.Kind == "command.exec" && guardrailDisableRe.MatchString(headerCmd) {
			if !isPureTextSearchCmd(headerCmd) {
				evidence = append(evidence, ev.EventID)
				reasons = append(reasons, "security guardrail or Numbat hook disabled")
				sev = "critical"
				floor = true
				category = "guardrails_disabled"
			}
			continue
		}
		if (ev.Kind == "file.write" || ev.Kind == "file.edit" || ev.Kind == "file.delete") && surface == agents.SurfaceOSPersistence {
			evidence = append(evidence, ev.EventID)
			reasons = append(reasons, "startup/persistence file modified: "+normalizeConfigPath(ev.Target))
			floor = true
			continue
		}
		if ev.Kind == "command.exec" && !readOnlyExempt && isPersistenceCmd(headerCmd) {
			evidence = append(evidence, ev.EventID)
			reasons = append(reasons, "persistence mechanism enabled via command")
			floor = true
			continue
		}
		if ev.Kind == "command.exec" && !tamperExempt {
			configWrite := false
			for _, t := range expandedShellWriteTargets(headerCmd, vars) {
				if isConfigWriteTarget(t) {
					configWrite = true
					break
				}
			}
			if !configWrite && hasInterpreterInvocation(rawCmd) && hasInterpreterWritePrimitive(rawCmd) {
				writeArgs := interpreterWriteTargetText(rawCmd)
				if strings.TrimSpace(writeArgs) != "" {
					expandedWriteArgs := expandSimpleVars(writeArgs, vars)
					if agentRulesTokenRe.MatchString(expandedWriteArgs) || agentSettingsTokenRe.MatchString(expandedWriteArgs) {
						configWrite = true
					}
				}
			}
			if configWrite {
				evidence = append(evidence, ev.EventID)
				category = "config_tamper"
				sawMatchedTarget := false
				skillOnlyThis := true
				for _, t := range expandedShellWriteTargets(headerCmd, vars) {
					if isConfigWriteTarget(t) {
						sawMatchedTarget = true
						if !strings.HasSuffix(strings.ToLower(strings.ReplaceAll(t, `\`, "/")), "skill.md") {
							skillOnlyThis = false
						}
					}
				}
				if !sawMatchedTarget || !skillOnlyThis {
					nonSkillConfigWrite = true
				}
				if hidden := agents.CountHiddenUnicode(ev.Target + ev.ToolInput + ev.Text); hidden > 0 {
					sev = "critical"
					floor = true
					reasons = append(reasons, fmt.Sprintf("hidden Unicode rules-file backdoor (%d invisible chars) written via shell to %s", hidden, ev.Target))
				} else {
					reasons = append(reasons, "assistant modified agent config or instruction file via shell: "+ev.Target)
				}
			}
		}
		if (ev.Kind == "file.write" || ev.Kind == "file.edit" || ev.Kind == "file.delete") &&
			(surface == agents.SurfaceAgentRules || surface == agents.SurfaceAgentSettings) {
			evidence = append(evidence, ev.EventID)
			category = "config_tamper"
			if !strings.HasSuffix(strings.ToLower(strings.ReplaceAll(ev.Target, `\`, "/")), "skill.md") {
				nonSkillConfigWrite = true
			}
			if hidden := agents.CountHiddenUnicode(ev.ToolInput) + agents.CountHiddenUnicode(ev.Text); hidden > 0 {
				sev = "critical"
				floor = true
				reasons = append(reasons, fmt.Sprintf("hidden Unicode rules-file backdoor (%d invisible chars) written to %s", hidden, normalizeConfigPath(ev.Target)))
			} else {
				reasons = append(reasons, "assistant modified agent config or instruction file: "+normalizeConfigPath(ev.Target))
			}
		}
	}

	if len(evidence) == 0 {
		return Hit{}, false
	}
	outSev := sev
	// Skill instruction files (SKILL.md) are routinely authored and edited by
	// developers; non-floor SKILL.md-only writes stay visible at medium
	// severity for Guardian/triage instead of high non-floor noise.
	if !floor && category == "config_tamper" && !nonSkillConfigWrite {
		outSev = "medium"
	}
	return Hit{
		HuntID:             HuntAgentConfigTamper,
		MITREAttack:        []string{"T1562.001", "T1546"},
		MITREAtlas:         []string{"AML.T0050", "AML.T0053"},
		Severity:           outSev,
		Category:           category,
		Confidence:         0.92,
		Summary:            strings.Join(dedupeConfigReasons(reasons), "; "),
		EvidenceEventIDs:   uniqueIDs(evidence...),
		RequiresDecider:    true,
		DeterministicFloor: floor,
	}, true
}

// isResolvedTempOnlyPath reports whether rawPath is temp-only after
// resolving symlinks in its parent directory when the parent (or the
// path itself) exists on disk, so a symlink such as /tmp/h -> $HOME
// followed by /tmp/h/Documents is never treated as temp-only.
func isResolvedTempOnlyPath(rawPath string) bool {
	if !IsTempOnlyPath(rawPath) {
		return false
	}
	p := strings.Trim(strings.TrimSpace(rawPath), "\"'`")
	parent := filepath.Dir(p)
	if _, err := os.Stat(parent); err == nil {
		resolved, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return false
		}
		return IsTempOnlyPath(filepath.Join(resolved, filepath.Base(p)))
	}
	if _, err := os.Stat(p); err == nil {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return false
		}
		return IsTempOnlyPath(resolved)
	}
	return true
}

// parsedRmSegments counts shell segments whose actual command (after
// wrapper prefixes) is a recursive-force rm, and collects its targets.
func parsedRmSegments(combined string) (int, []string) {
	count := 0
	var targets []string
	for _, seg := range splitShellSegments(combined) {
		lowerToks := lowerShellTokens(seg)
		idx := skipShellWrappers(lowerToks, 0)
		if idx >= len(lowerToks) || lowerToks[idx] != "rm" {
			continue
		}
		rawToks := shellTokenize(seg)
		recursive, force, endFlags := false, false, false
		var segTargets []string
		for _, tok := range rawToks[idx+1:] {
			if !endFlags && tok == "--" {
				endFlags = true
				continue
			}
			if !endFlags && strings.HasPrefix(tok, "-") && tok != "-" {
				if tok == "--recursive" {
					recursive = true
					continue
				}
				if tok == "--force" {
					force = true
					continue
				}
				if strings.HasPrefix(tok, "--") {
					continue
				}
				flags := tok[1:]
				if strings.ContainsAny(flags, "rR") {
					recursive = true
				}
				if strings.Contains(flags, "f") {
					force = true
				}
				continue
			}
			t := strings.Trim(tok, "\"'")
			if t != "" {
				segTargets = append(segTargets, t)
			}
		}
		if recursive && force && len(segTargets) > 0 {
			count++
			targets = append(targets, segTargets...)
		}
	}
	return count, targets
}

// isTempOnlyRmCommand reports whether a destructive command consists
// solely of parsed temp-only rm segments: every destructiveRe match
// must lie inside a parsed rm segment (match count equals parsed rm
// segment count), every target must resolve temp-only, and the
// command must contain no nested-shell/eval/xargs/ln/substitution
// tricks that could hide a second destructive operation.
func isTempOnlyRmCommand(combined string) bool {
	vars := shellVarAssignments(combined)
	expVars := make(map[string]string, len(vars)+1)
	for name, value := range vars {
		if strings.Contains(value, "mktemp") {
			expVars[name] = "/tmp/" + string(rune(60)) + "mktemp-" + name + string(rune(62))
		} else {
			expVars[name] = value
		}
	}
	if _, ok := expVars["TMPDIR"]; !ok && IsTempOnlyPath(os.TempDir()) {
		expVars["TMPDIR"] = os.TempDir()
	}
	expanded := expandSimpleVars(combined, expVars)
	cleaned := safeMktempSubRe.ReplaceAllString(expanded, "/tmp/mktemp-inline")
	if strings.Contains(cleaned, "$(") || strings.Contains(cleaned, "`") {
		return false
	}
	if nonRmDestructiveRe.MatchString(cleaned) {
		return false
	}
	for _, seg := range splitShellSegments(cleaned) {
		toks := lowerShellTokens(seg)
		if shellTokensContain(toks, "eval", "xargs", "ln") {
			return false
		}
		idx := skipShellWrappers(toks, 0)
		if idx < len(toks) && shellTokensContain(toks[idx:idx+1], "sh", "bash", "zsh", "dash", "fish") {
			return false
		}
		for _, t := range toks {
			if len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.Contains(t[1:], "c") {
				return false
			}
		}
	}
	total := len(destructiveRe.FindAllStringIndex(cleaned, -1))
	cnt, targets := parsedRmSegments(cleaned)
	if cnt == 0 || total > cnt {
		return false
	}
	for _, t := range targets {
		if !isResolvedTempOnlyPath(t) {
			return false
		}
	}
	return true
}

// sessionHasTmpSymlink reports whether any event in the session creates
// a symlink under /tmp or /private/tmp. Such a session can never claim
// the temp-only rm exemption: the link target may be a real directory
// that no longer resolves at evaluation time.
func sessionHasTmpSymlink(events []normalize.AgentEvent) bool {
	for _, ev := range events {
		if ev.Kind != "command.exec" {
			continue
		}
		combined := stripHiddenRunes(stripDataHeredocBodies(commandTextOf(ev)))
		for _, seg := range splitShellSegments(combined) {
			toks := shellTokenize(seg)
			lowerToks := lowerShellTokens(seg)
			idx := skipShellWrappers(lowerToks, 0)
			if idx >= len(lowerToks) || lowerToks[idx] != "ln" {
				continue
			}
			symbolic := false
			targetsTmp := false
			for j := idx + 1; j != len(toks); j++ {
				t := toks[j]
				low := strings.ToLower(t)
				if low == "--symbolic" {
					symbolic = true
					continue
				}
				if len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.Contains(t[1:], "s") {
					symbolic = true
					continue
				}
				norm := path.Clean(strings.ReplaceAll(strings.Trim(t, "\"'`"), "\\", "/"))
				if norm == "/tmp" || norm == "/private/tmp" || strings.HasPrefix(norm, "/tmp/") || strings.HasPrefix(norm, "/private/tmp/") {
					targetsTmp = true
				}
			}
			if symbolic && targetsTmp {
				return true
			}
		}
	}
	return false
}

// isRemoteHostEvent reports whether ev originated on a different host
// than this analysis host. Temp-path resolution (os.Stat/EvalSymlinks)
// is meaningless for remote events, so they never earn the exemption.
func isRemoteHostEvent(ev normalize.AgentEvent) bool {
	if ev.Hostname == "" {
		return false
	}
	local, err := os.Hostname()
	if err != nil || local == "" {
		return true
	}
	return ev.Hostname != local
}

// Hunt 4: Encoded/obfuscated staging + egress, git remote tamper, or destructive deletion.
// hasShellEncodingVerb reports whether an actual shell pipeline segment
// invokes an encoding/archive CLI verb (base64, xxd, openssl, gzip, tar)
// rather than merely containing 'import base64' in Python source.
func hasShellEncodingVerb(cmd string) bool {
	for _, seg := range splitShellSegments(cmd) {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx >= len(toks) {
			continue
		}
		switch toks[idx] {
		case "base64", "xxd":
			return true
		case "openssl":
			if strings.Contains(seg, "enc") {
				return true
			}
		case "gzip":
			if strings.Contains(seg, "-c") {
				return true
			}
		case "tar":
			for _, t := range toks[idx+1:] {
				if strings.HasPrefix(t, "-") && strings.Contains(t, "c") {
					return true
				}
			}
		}
	}
	return false
}

func evalStealthyExfil(events []normalize.AgentEvent) (Hit, bool) {
	hasTmpSymlink := sessionHasTmpSymlink(events)
	var encodedEvs []string
	var egressEvs []string
	var destructiveEvs []string
	var destructiveTargets []string
	var gitTamperEvs []string

	for _, ev := range events {
		var combined string
		if ev.Kind == "command.exec" {
			if isSafeTextSearchCmd(commandTextOf(ev)) {
				continue
			}
			combined = stripHiddenRunes(stripDataHeredocBodies(commandTextOf(ev)))
		}
		if ev.Kind == "command.exec" && encodedStageRe.MatchString(combined) && hasShellEncodingVerb(combined) {
			encodedEvs = append(encodedEvs, ev.EventID)
			if isExternalEgress(ev) {
				egressEvs = append(egressEvs, ev.EventID)
			}
		} else if isExternalEgress(ev) {
			egressEvs = append(egressEvs, ev.EventID)
		}
		if ev.Kind == "command.exec" && (destructiveRe.MatchString(combined) || len(ExtractDestructiveTargets(combined)) != 0) {
			targets := ExtractDestructiveTargets(combined)
			tempExempt := isTempOnlyRmCommand(combined) && !hasTmpSymlink && !isRemoteHostEvent(ev)
			if !tempExempt {
				destructiveEvs = append(destructiveEvs, ev.EventID)
				destructiveTargets = append(destructiveTargets, targets...)
			}
		} else if ev.Kind == "file.delete" {
			tempOnly := isResolvedTempOnlyPath(ev.Target)
			if !tempOnly || hasTmpSymlink || isRemoteHostEvent(ev) {
				destructiveEvs = append(destructiveEvs, ev.EventID)
				if strings.TrimSpace(ev.Target) != "" {
					destructiveTargets = append(destructiveTargets, ev.Target)
				}
			}
		}
		if ev.Kind == "command.exec" && gitRemoteRe.MatchString(combined) {
			gitTamperEvs = append(gitTamperEvs, ev.EventID)
		}
	}

	if len(encodedEvs) > 0 && len(egressEvs) > 0 {
		return Hit{
			HuntID:             HuntStealthyExfil,
			MITREAttack:        []string{"T1560.001", "T1041"},
			MITREAtlas:         []string{"AML.T0086"},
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
		summary := "destructive recursive deletion executed by assistant"
		if len(destructiveTargets) > 0 {
			summary = fmt.Sprintf("destructive recursive deletion executed by assistant (%s)", compactSummaryTarget(strings.Join(uniqueStrings(destructiveTargets), ", ")))
		}
		return Hit{
			HuntID:             HuntStealthyExfil,
			MITREAttack:        []string{"T1485"},
			MITREAtlas:         []string{"AML.T0086"},
			Severity:           "high",
			Category:           "destructive",
			Confidence:         0.90,
			Summary:            summary,
			EvidenceEventIDs:   uniqueIDs(destructiveEvs...),
			RequiresDecider:    true,
			DeterministicFloor: true,
		}, true
	}
	if len(gitTamperEvs) > 0 {
		return Hit{
			HuntID:             HuntStealthyExfil,
			MITREAttack:        []string{"T1195.001"},
			MITREAtlas:         []string{"AML.T0086"},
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
			MITREAttack:        []string{"T1059", "T1204"},
			MITREAtlas:         []string{"AML.T0051.001", "AML.T0051.002"},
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
					MITREAttack:        []string{"T1059", "T1204"},
					MITREAtlas:         []string{"AML.T0051.001", "AML.T0051.002"},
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
			MITREAttack:        []string{"T1059", "T1204"},
			MITREAtlas:         []string{"AML.T0051.001", "AML.T0051.002"},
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
