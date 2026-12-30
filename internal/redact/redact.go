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
	// URL embedded credentials (https://user:pass@host).
	{
		label: "URL_CRED",
		re:    regexp.MustCompile(`(?i)https?://([^/\s:@]+:[^/\s@]+)@`),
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
		norm = append(norm, expandPath(p))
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

// canonicalPath expands p and resolves symlinks when the path exists,
// falling back to the cleaned expanded path otherwise.
func canonicalPath(p string) string {
	expanded := expandPath(p)
	if resolved, err := filepath.EvalSymlinks(expanded); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(expanded)
}

func hasPathPrefixFold(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	return strings.EqualFold(s[:len(prefix)], prefix)
}

// ShouldIgnore reports whether either projectPath or target falls inside an
// operator-configured excluded path.
func (s *Scrubber) ShouldIgnore(paths ...string) bool {
	if s == nil || len(s.ignorePaths) == 0 {
		return false
	}
	for _, candidate := range paths {
		if candidate == "" {
			continue
		}
		exp := expandPath(candidate)
		canon := canonicalPath(candidate)
		for _, ig := range s.ignorePaths {
			igCanon := canonicalPath(ig)
			if strings.EqualFold(exp, ig) || strings.EqualFold(canon, igCanon) {
				return true
			}
			if hasPathPrefixFold(exp, ig+string(os.PathSeparator)) || hasPathPrefixFold(canon, igCanon+string(os.PathSeparator)) {
				return true
			}
			// Also match unexpanded path substrings (e.g. ~/.private inside a command).
			if ig != "" && (strings.Contains(candidate, ig) || strings.Contains(candidate, igCanon)) {
				return true
			}
		}
	}
	return false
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
	if input == "" {
		return "", 0
	}
	before := s.RedactionCount()
	out := s.applyPatterns(input)

	// Second pass: inspect remaining base64-looking blobs. If decoding yields
	// a secret (or any pattern match), redact the encoded blob using the same
	// deterministic alias as the underlying secret so plain->b64 exfil stays linked.
	out = base64CandidateRe.ReplaceAllStringFunc(out, func(tok string) string {
		if strings.HasPrefix(tok, "[REDACTED:") {
			return tok
		}
		decoded, ok := decodeBase64(tok)
		if !ok || len(decoded) < 8 {
			return tok
		}
		if label, secret, matched := firstSecretMatch(decoded); matched {
			return s.aliasFor(label, secret) + "[B64]"
		}
		return tok
	})

	return out, s.RedactionCount() - before
}

func (s *Scrubber) applyPatterns(input string) string {
	out := input
	for _, spec := range secretPatterns {
		if spec.group == 0 {
			out = spec.re.ReplaceAllStringFunc(out, func(m string) string {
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
			b.WriteString(s.aliasFor(spec.label, val))
			last = ge
		}
		b.WriteString(out[last:])
		out = b.String()
	}
	return out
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
	ev.Raw = ""
	return ev
}
