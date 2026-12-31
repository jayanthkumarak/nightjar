// Package redact scrubs secrets, credentials, and excluded paths from
// telemetry before anything leaves the local machine or enters an LLM prompt.
package redact

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

type patternSpec struct {
	label string
	re    *regexp.Regexp
	// group > 0 redacts only that capture group, preserving the key name.
	group int
}

var secretPatterns = []patternSpec{
	// Multi-line PEM private keys must run first so they aren't partially eaten.
	{
		label: "PEM_KEY",
		re:    regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	},
	// AWS access keys & secret keys.
	{
		label: "AWS_KEY",
		re:    regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
	},
	{
		label: "AWS_SECRET",
		re:    regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws_session_token)\s*[:=]\s*["']?([A-Za-z0-9/+=]{24,})["']?`),
		group: 1,
	},
	// GitHub tokens.
	{
		label: "GITHUB_TOKEN",
		re:    regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	},
	// Perplexity / Anthropic / OpenAI / Stripe keys.
	{
		label: "API_KEY",
		re:    regexp.MustCompile(`\b(?:pplx-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-(?:live|test)_[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9]{20,})\b`),
	},
	// Slack tokens.
	{
		label: "SLACK_TOKEN",
		re:    regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`),
	},
	// Google API keys.
	{
		label: "GOOGLE_KEY",
		re:    regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
	},
	// JWT tokens (3 base64url segments starting with eyJ).
	{
		label: "JWT",
		re:    regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b`),
	},
	// Authorization Bearer / Basic headers.
	{
		label: "AUTH_HEADER",
		re:    regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+([A-Za-z0-9._~+/=-]{12,})`),
		group: 1,
	},
	// URL embedded credentials for any scheme (https://user:pass@host,
	// postgres://user:pass@host, redis://:pass@host).
	{
		label: "URL_CRED",
		re:    regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@]*:[^/\s@]+)@`),
		group: 1,
	},
	// Generic env/config secret assignments.
	{
		label: "GENERIC_SECRET",
		re:    regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|db_pass|pgpassword)\s*[:=]\s*["']?([^\s"';,&]{8,})["']?`),
		group: 1,
	},
}

// base64CandidateRe matches standalone base64 blobs long enough to encode a secret.
// Note: do NOT use a trailing \b after `={0,2}` because `=` is a non-word char.
var base64CandidateRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)

// Scrubber scrubs secrets with session-scoped deterministic aliases so
// read->egress correlation survives redaction while leaking zero literal bytes.
type Scrubber struct {
	mu          sync.Mutex
	ignorePaths []string
	aliases     map[string]string
	counters    map[string]int
	redactions  int
}

// NewScrubber creates a Scrubber with optional directory exclusion prefixes.
func NewScrubber(ignorePaths []string) *Scrubber {
	norm := make([]string, 0, len(ignorePaths))
	for _, p := range ignorePaths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		expanded := expandPath(p)
		// NJ-RT-19: "." / "/" entries would match everything (substring
		// hazard); ignore them entirely.
		if expanded == "." || expanded == "/" || expanded == "" {
			continue
		}
		norm = append(norm, expanded)
	}
	return &Scrubber{
		ignorePaths: norm,
		aliases:     make(map[string]string),
		counters:    make(map[string]int),
	}
}

func expandPath(p string) string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		switch {
		case p == "~" || p == "$HOME" || p == "${HOME}":
			p = home
		case strings.HasPrefix(p, "~/"):
			p = filepath.Join(home, p[2:])
		case strings.HasPrefix(p, "$HOME/"):
			p = filepath.Join(home, p[len("$HOME/"):])
		case strings.HasPrefix(p, "${HOME}/"):
			p = filepath.Join(home, p[len("${HOME}/"):])
		}
	}
	return filepath.Clean(p)
}

// canonicalPath expands p and resolves symlinks when the path or its
// deepest existing ancestor can be resolved, rejoining any unresolved
// remainder so non-existent leaves under a symlinked tree still match.
func canonicalPath(p string) string {
	expanded := expandPath(p)
	if resolved, err := filepath.EvalSymlinks(expanded); err == nil {
		return filepath.Clean(resolved)
	}
	cur := expanded
	var remainder []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(expanded)
		}
		remainder = append([]string{filepath.Base(cur)}, remainder...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Clean(filepath.Join(append([]string{resolved}, remainder...)...))
		}
	}
}

func hasPathPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return strings.EqualFold(s[:len(prefix)], prefix)
}

// slashPath normalizes both separators to "/" so unix-style candidates
// ("/vault/secret", "$HOME/Vault/secret" after home expansion) still match
// ignores stored in OS form ("\\vault" on Windows) and vice versa. On unix
// the separator is already "/", so this is a no-op for ordinary paths.
func slashPath(p string) string {
	return strings.ReplaceAll(p, "\\", "/")
}

// isDegenerateIgnore reports whether p would match (nearly) every path if
// used as an ignore entry: empty, ".", slash/backslash roots, UNC roots,
// and Windows drive roots such as "C:", "C:/", or `C:\`.
func isDegenerateIgnore(p string) bool {
	switch p {
	case "", ".", "/", "\\", "//", "\\\\":
		return true
	}
	if (len(p) == 2 || (len(p) == 3 && (p[2] == '/' || p[2] == '\\'))) &&
		p[1] == ':' && strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", rune(p[0])) {
		return true
	}
	return false
}

// embeddedPathRe finds absolute paths inside free text, so unclean paths
// compare equal to an ignored clean path.
var embeddedPathRe = regexp.MustCompile("/[^\\s\"'`;|&<>(),]*")

// ShouldIgnore reports whether either projectPath or target falls inside an
// operator-configured excluded path.
func (s *Scrubber) ShouldIgnore(paths ...string) bool {
	if s == nil || len(s.ignorePaths) == 0 {
		return false
	}
	home, _ := os.UserHomeDir()
	expandEmbedded := func(c string) string {
		if home == "" {
			return c
		}
		c = strings.ReplaceAll(c, "${HOME}/", home+"/")
		c = strings.ReplaceAll(c, "$HOME/", home+"/")
		c = strings.ReplaceAll(c, "~/", home+"/")
		return c
	}
	for _, candidate := range paths {
		if candidate == "" {
			continue
		}
		candidateExpanded := expandEmbedded(candidate)
		exp := expandPath(candidateExpanded)
		canon := canonicalPath(candidateExpanded)
		lower := strings.ToLower(candidateExpanded)
		cleaned := lower
		if strings.Contains(lower, "/.") || strings.Contains(lower, "//") {
			cleaned = embeddedPathRe.ReplaceAllStringFunc(lower, filepath.Clean)
		}
		slashExp := slashPath(exp)
		slashCanon := slashPath(canon)
		slashCandidate := slashPath(candidate)
		slashLower := slashPath(lower)
		slashCleaned := slashPath(cleaned)
		for _, ig := range s.ignorePaths {
			// NJ-RT-19 dot-guard: skip degenerate entries entirely.
			if isDegenerateIgnore(ig) {
				continue
			}
			igCanon := canonicalPath(ig)
			if isDegenerateIgnore(igCanon) {
				continue
			}
			if strings.EqualFold(exp, ig) || strings.EqualFold(canon, igCanon) {
				return true
			}
			if hasPathPrefixFold(exp, ig+string(os.PathSeparator)) || hasPathPrefixFold(canon, igCanon+string(os.PathSeparator)) {
				return true
			}
			// Slash-normalized equality/prefix/substring checks: on
			// Windows filepath.Clean turns "/vault" into "\\vault", so
			// unix-style candidates must also be compared in "/" form
			// (and vice versa). The dot/root guards above apply to the
			// slash forms too: "/" would substring-match nearly all text.
			if slashIg := slashPath(ig); !isDegenerateIgnore(slashIg) {
				if strings.EqualFold(slashExp, slashIg) || hasPathPrefixFold(slashExp, slashIg+"/") ||
					strings.Contains(slashCandidate, slashIg) ||
					strings.Contains(slashLower, strings.ToLower(slashIg)) ||
					strings.Contains(slashCleaned, strings.ToLower(slashIg)) {
					return true
				}
			}
			if slashIgCanon := slashPath(igCanon); !isDegenerateIgnore(slashIgCanon) {
				if strings.EqualFold(slashCanon, slashIgCanon) || hasPathPrefixFold(slashCanon, slashIgCanon+"/") ||
					strings.Contains(slashCandidate, slashIgCanon) ||
					strings.Contains(slashLower, strings.ToLower(slashIgCanon)) ||
					strings.Contains(slashCleaned, strings.ToLower(slashIgCanon)) {
					return true
				}
			}
			// Also match (case-insensitively) path substrings embedded in
			// free text/commands, e.g. `cat ~/Vault/x` or text-only paths.
			if ig != "" && (strings.Contains(candidate, ig) || strings.Contains(candidate, igCanon) ||
				strings.Contains(lower, strings.ToLower(ig)) || strings.Contains(lower, strings.ToLower(igCanon)) ||
				strings.Contains(cleaned, strings.ToLower(ig)) || strings.Contains(cleaned, strings.ToLower(igCanon))) {
				return true
			}
		}
	}
	return false
}

// ShouldIgnoreEvent reports whether ev touches an operator-ignored path in
// any of its path- or text-bearing fields (including Text-only mentions).
func (s *Scrubber) ShouldIgnoreEvent(ev normalize.AgentEvent) bool {
	if s == nil {
		return false
	}
	return s.ShouldIgnore(ev.ProjectPath, ev.Target, ev.ToolInput, ev.ToolResult, ev.Text)
}

// RedactionCount returns how many secret replacements this Scrubber has made.
func (s *Scrubber) RedactionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.redactions
}

func (s *Scrubber) aliasFor(label, literal string) string {
	sum := sha256.Sum256([]byte(literal))
	key := label + ":" + hex.EncodeToString(sum[:])

	s.mu.Lock()
	defer s.mu.Unlock()
	s.redactions++
	if existing, ok := s.aliases[key]; ok {
		return existing
	}
	s.counters[label]++
	alias := fmt.Sprintf("[REDACTED:%s_%d]", label, s.counters[label])
	s.aliases[key] = alias
	return alias
}

// Text scrubs literal and base64-encoded secrets from input, returning the
// redacted string and how many matches were replaced in this call.
func (s *Scrubber) Text(input string) (string, int) {
	// Shortest possible match across every secret pattern is URL_CRED
	// ("a://:b@", 7 bytes); the base64 pass needs a 24-char run. Inputs
	// shorter than that cannot match anything: return in O(1) with no
	// regex work and no mutex traffic. This covers most short metadata
	// fields ("file.read", "codex", "assistant", ...).
	if 6 >= len(input) {
		return input, 0
	}
	// applyPatterns tracks its own replacement count locally, so the
	// zero-match path takes no locks at all.
	out, n := s.applyPatterns(input)

	// Second pass: inspect remaining base64-looking blobs. If decoding yields
	// a secret (or any pattern match), redact the encoded blob using the same
	// deterministic alias as the underlying secret so plain->b64 exfil stays linked.
	// The regex needs a contiguous run of 24+ base64 characters; skip the
	// scan entirely when the text holds no such run (the common case).
	if hasBase64Run(out) {
		out = base64CandidateRe.ReplaceAllStringFunc(out, func(tok string) string {
			if strings.HasPrefix(tok, "[REDACTED:") {
				return tok
			}
			decoded, ok := decodeBase64(tok)
			if !ok || len(decoded) < 8 {
				return tok
			}
			if label, secret, matched := firstSecretMatch(decoded); matched {
				n++
				return s.aliasFor(label, secret) + "[B64]"
			}
			return tok
		})
	}
	return out, n
}

func (s *Scrubber) applyPatterns(input string) (string, int) {
	out := input
	count := 0
	// Lazily computed ASCII lowering of the current out, shared by the
	// case-insensitive patterns and recomputed only when out changes.
	var lower string
	lowerFor := ""
	lowerNonASCII := false
	getLower := func() (string, bool) {
		if lowerFor != out {
			lower, lowerNonASCII = asciiLower(out)
			lowerFor = out
		}
		return lower, lowerNonASCII
	}
	// mayMatch reports a strictly necessary condition for pattern idx
	// (secretPatterns order) to match out. Every check is a mathematical
	// necessary condition of its regex: a minimum length plus a literal
	// substring every match must contain. Case-insensitive patterns fall
	// back to running the regex when out holds non-ASCII bytes, where
	// (?i) Unicode folding could match beyond ASCII lowering, so the
	// pre-filter can never produce a false negative.
	mayMatch := func(idx int) bool {
		switch idx {
		case 0: // PEM_KEY: needs the BEGIN marker.
			return len(out) >= 40 && strings.Contains(out, "-----BEGIN ")
		case 1: // AWS_KEY: case-sensitive AKIA/ASIA/ABIA/ACCA prefix.
			return len(out) >= 20 && containsAnyStr(out, "AKIA", "ASIA", "ABIA", "ACCA")
		case 2: // AWS_SECRET: case-insensitive literal key names.
			if len(out) >= 40 {
				lo, na := getLower()
				return na || strings.Contains(lo, "aws_secret_access_key") || strings.Contains(lo, "aws_session_token")
			}
			return false
		case 3: // GITHUB_TOKEN: case-sensitive token prefixes.
			return len(out) >= 24 && containsAnyStr(out, "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_")
		case 4: // API_KEY: case-sensitive pplx-/sk-/rk_ prefixes.
			return len(out) >= 20 && containsAnyStr(out, "pplx-", "sk-", "rk_")
		case 5: // SLACK_TOKEN: case-sensitive xox prefix.
			return len(out) >= 14 && strings.Contains(out, "xox")
		case 6: // GOOGLE_KEY: case-sensitive AIza prefix.
			return len(out) >= 39 && strings.Contains(out, "AIza")
		case 7: // JWT: case-sensitive eyJ segment prefix.
			return len(out) >= 20 && strings.Contains(out, "eyJ")
		case 8: // AUTH_HEADER: case-insensitive Bearer/Basic.
			if len(out) >= 18 {
				lo, na := getLower()
				return na || strings.Contains(lo, "bearer") || strings.Contains(lo, "basic")
			}
			return false
		case 9: // URL_CRED: scheme separator and '@' are both required.
			return len(out) >= 7 && strings.Contains(out, "://") && strings.ContainsRune(out, '@')
		case 10: // GENERIC_SECRET: keyword fragment plus ':' or '='.
			if len(out) >= 14 {
				lo, na := getLower()
				if na {
					return true
				}
				if !containsAnyStr(lo, "key", "token", "secret", "pass") {
					return false
				}
				return strings.ContainsRune(lo, ':') || strings.ContainsRune(lo, '=')
			}
			return false
		}
		return true
	}
	for idx, spec := range secretPatterns {
		if !mayMatch(idx) {
			continue
		}
		if spec.group == 0 {
			out = spec.re.ReplaceAllStringFunc(out, func(m string) string {
				count++
				return s.aliasFor(spec.label, m)
			})
			continue
		}
		matches := spec.re.FindAllStringSubmatchIndex(out, -1)
		if len(matches) == 0 {
			continue
		}
		var b strings.Builder
		last := 0
		for _, idx := range matches {
			gs, ge := idx[spec.group*2], idx[spec.group*2+1]
			if gs < 0 || ge < 0 || gs < last {
				continue
			}
			val := out[gs:ge]
			if strings.HasPrefix(val, "[REDACTED:") {
				continue
			}
			b.WriteString(out[last:gs])
			count++
			b.WriteString(s.aliasFor(spec.label, val))
			last = ge
		}
		b.WriteString(out[last:])
		out = b.String()
	}
	return out, count
}

// asciiLower returns s with ASCII A-Z lowered and reports whether s holds
// any non-ASCII byte. Returns s unchanged when it has no uppercase ASCII.
func asciiLower(s string) (string, bool) {
	hasUpper, hasNonASCII := false, false
	for i := 0; i != len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			hasNonASCII = true
		} else if c >= 'A' && 'Z' >= c {
			hasUpper = true
		}
	}
	if !hasUpper {
		return s, hasNonASCII
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && 'Z' >= c {
			b[i] = c + 32
		}
	}
	return string(b), hasNonASCII
}

func containsAnyStr(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// hasBase64Run reports whether s holds a contiguous run of at least 24
// base64-alphabet bytes, the minimum base64CandidateRe can match.
func hasBase64Run(s string) bool {
	if 24 > len(s) {
		return false
	}
	run := 0
	for i := 0; i != len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && 'Z' >= c, c >= 'a' && 'z' >= c, c >= '0' && '9' >= c,
			c == '+', c == '/', c == '_', c == '-':
			run++
			if run >= 24 {
				return true
			}
		default:
			run = 0
		}
	}
	return false
}

func firstSecretMatch(s string) (label, literal string, ok bool) {
	for _, spec := range secretPatterns {
		if spec.group == 0 {
			if m := spec.re.FindString(s); m != "" {
				return spec.label, m, true
			}
			continue
		}
		if sub := spec.re.FindStringSubmatch(s); len(sub) > spec.group && sub[spec.group] != "" {
			return spec.label, sub[spec.group], true
		}
	}
	return "", "", false
}

func decodeBase64(tok string) (string, bool) {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		b, err := enc.DecodeString(tok)
		if err != nil || len(b) == 0 {
			continue
		}
		// Require mostly printable ASCII so random hashes don't falsely decode.
		printable := 0
		for _, c := range b {
			if c == '\n' || c == '\r' || c == '\t' || (c >= 32 && c <= 126) {
				printable++
			}
		}
		if float64(printable)/float64(len(b)) >= 0.85 {
			return string(b), true
		}
	}
	return "", false
}

// Event returns a redacted copy of ev with all free-text fields scrubbed and
// Raw cleared so unredacted bytes can never leak downstream.
func (s *Scrubber) Event(ev normalize.AgentEvent) normalize.AgentEvent {
	ev.ProjectPath, _ = s.Text(ev.ProjectPath)
	ev.MCPServer, _ = s.Text(ev.MCPServer)
	ev.MCPTool, _ = s.Text(ev.MCPTool)
	ev.Actor, _ = s.Text(ev.Actor)
	ev.Target, _ = s.Text(ev.Target)
	ev.Text, _ = s.Text(ev.Text)
	ev.ToolInput, _ = s.Text(ev.ToolInput)
	ev.ToolResult, _ = s.Text(ev.ToolResult)
	// Identity/metadata fields can carry pasted secrets too; scrub them
	// like free text. EventID and TS are correlation keys and stay intact.
	// Kind normal values (e.g. file.read) don't match secret patterns.
	ev.SessionID, _ = s.Text(ev.SessionID)
	ev.SessionTreeID, _ = s.Text(ev.SessionTreeID)
	ev.Agent, _ = s.Text(ev.Agent)
	ev.NumbatRuleID, _ = s.Text(ev.NumbatRuleID)
	ev.Decision, _ = s.Text(ev.Decision)
	ev.ApprovalStatus, _ = s.Text(ev.ApprovalStatus)
	ev.Kind, _ = s.Text(ev.Kind)
	ev.Raw = ""
	return ev
}
