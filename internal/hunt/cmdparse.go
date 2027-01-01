package hunt

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// commandTextOf extracts the clean shell command string for a command.exec
// event: ev.Target when it is non-empty and not a JSON command wrapper,
// otherwise the "command" field parsed from ToolInput JSON, falling back
// to ev.Target or ev.Text. ToolInput JSON and Text are never concatenated
// into shell text, so JSON syntax (braces, quotes, escaped newlines) and
// free-text previews cannot smuggle shell tokens into command matchers.
func commandTextOf(ev normalize.AgentEvent) string {
	target := ev.Target
	if target != "" && !strings.HasPrefix(strings.TrimSpace(target), "{") {
		return strings.TrimRight(target, " \t")
	}
	if strings.TrimSpace(ev.ToolInput) != "" {
		var payload struct {
			Command string `json:"command"`
		}
		if err := json.Unmarshal([]byte(ev.ToolInput), &payload); err == nil && payload.Command != "" {
			return strings.TrimRight(payload.Command, " \t")
		}
	}
	if target != "" {
		return strings.TrimRight(target, " \t")
	}
	return ev.Text
}

type dataHeredocSpec struct {
	delim  string
	dash   bool
	quoted bool
}

var cmdparseHeredocAtRe = regexp.MustCompile(`^\x3c\x3c(-)?[ \t]*(?:'([^'\r\n]+)'|"([^"\r\n]+)"|\\([^\s;|&<>()'"]+)|([^\s;|&<>()'"]+))(?:$|[ \t;|&<>])`)

func isShellCommentBoundary(s string, idx int) bool {
	if idx == 0 {
		return true
	}
	switch s[idx-1] {
	case ' ', '\t', ';', '&', '|', '(', '\n', '\r':
		return true
	}
	return false
}

func hasTrailingLineContinuation(line string) bool {
	trimmed := strings.TrimRight(line, " \t\r")
	if trimmed == "" || trimmed[len(trimmed)-1] != '\\' {
		return false
	}
	count := 0
	for i := len(trimmed) - 1; i >= 0 && trimmed[i] == '\\'; i-- {
		count++
	}
	return count%2 == 1
}

func hasUnbalancedQuotes(line string) bool {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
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
		if c == '#' && isShellCommentBoundary(line, i) {
			break
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		}
	}
	return inSingle || inDouble || escaped
}

// findHeredocOperators returns every heredoc operator (either form) that
// appears outside single quotes, double quotes, comments, and arithmetic
// ((...)) / $((...)) contexts in line.
func findHeredocOperators(line string) []dataHeredocSpec {
	var specs []dataHeredocSpec
	inSingle, inDouble, escaped := false, false, false
	arithDepth := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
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
		if c == '#' && arithDepth == 0 && isShellCommentBoundary(line, i) {
			break
		}
		if c == '(' && i+1 < len(line) && line[i+1] == '(' {
			arithDepth++
			i++
			continue
		}
		if c == ')' && arithDepth > 0 && i+1 < len(line) && line[i+1] == ')' {
			arithDepth--
			i++
			continue
		}
		if arithDepth > 0 {
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\x3c':
			if i+1 < len(line) && line[i+1] == '\x3c' {
				if i+2 < len(line) && line[i+2] == '\x3c' {
					i += 2
					continue
				}
				sub := line[i:]
				m := cmdparseHeredocAtRe.FindStringSubmatchIndex(sub)
				if m != nil {
					subVal := func(g int) string {
						if m[2*g] >= 0 && m[2*g+1] >= 0 {
							return sub[m[2*g]:m[2*g+1]]
						}
						return ""
					}
					delim := subVal(5)
					quoted := false
					endPos := m[1]
					switch {
					case subVal(2) != "":
						delim = subVal(2)
						quoted = true
					case subVal(3) != "":
						delim = subVal(3)
						quoted = true
					case subVal(4) != "":
						delim = subVal(4)
						quoted = true
					}
					// If the boundary match consumed a trailing separator character,
					// back up one byte so the outer loop sees that separator.
					if endPos > 0 && endPos <= len(sub) {
						last := sub[endPos-1]
						if last == ' ' || last == '\t' || last == ';' || last == '|' || last == '&' || last == '\x3c' || last == '>' {
							endPos--
						}
					}
					specs = append(specs, dataHeredocSpec{delim: delim, dash: subVal(1) == "-", quoted: quoted})
					i += endPos - 1
				}
			}
		}
	}
	return specs
}

func hasUnquotedPipeOperator(s string) bool {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i != len(s); i++ {
		c := s[i]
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
		case '|':
			if i+1 != len(s) && s[i+1] == '|' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

func hasUnquotedFileRedirect(s string) bool {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i != len(s); i++ {
		c := s[i]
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
		case '>':
			if i+1 != len(s) && s[i+1] == '&' {
				i++
				continue
			}
			return true
		}
	}
	return false
}

// splitChainSegmentsForHeredoc splits a header line on unquoted chain
// operators (`;`, `&&`, `||`, bare `&`) while keeping single `|` pipes
// inside their segment so the pipe check sees the whole pipeline.
func splitChainSegmentsForHeredoc(line string) []string {
	var out []string
	start := 0
	inSingle, inDouble, escaped := false, false, false
	flush := func(end int) {
		out = append(out, line[start:end])
	}
	for i := 0; i != len(line); i++ {
		c := line[i]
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
		case ';':
			flush(i)
			start = i + 1
		case '&':
			if i+1 != len(line) && line[i+1] == '&' {
				flush(i)
				start = i + 2
				i++
			} else if i != 0 && line[i-1] == '>' {
				// FD duplication such as 2>&1, not a separator.
				continue
			} else {
				flush(i)
				start = i + 1
			}
		case '|':
			if i+1 != len(line) && line[i+1] == '|' {
				flush(i)
				start = i + 2
				i++
			}
		}
	}
	flush(len(line))
	return out
}

func staticWriterVerb(seg string) (string, bool) {
	rawToks := shellTokenize(seg)
	toks := lowerShellTokens(seg)
	idx := skipShellWrappers(toks, 0)
	if idx >= len(toks) {
		return "", false
	}
	verb := strings.ToLower(rawToks[idx])
	if cut := strings.IndexAny(verb, ">\x3c"); cut > 0 {
		verb = verb[:cut]
	}
	if slash := strings.LastIndexByte(verb, '/'); slash >= 0 {
		verb = verb[slash+1:]
	}
	switch verb {
	case "cat", "tee", "printf", "echo":
		return verb, true
	}
	return verb, false
}

func teeHasFileArgument(seg string) bool {
	rawToks := shellTokenize(seg)
	lowerToks := lowerShellTokens(seg)
	idx := skipShellWrappers(lowerToks, 0)
	if idx >= len(lowerToks) || lowerToks[idx] != "tee" {
		return false
	}
	for j := idx + 1; len(rawToks) > j; j++ {
		t := rawToks[j]
		if t == "--" {
			return j+1 != len(rawToks)
		}
		if strings.HasPrefix(t, "-") && t != "-" {
			if t == "--output-error" {
				j++
			}
			continue
		}
		if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "\x3c") {
			continue
		}
		return true
	}
	return false
}

var heredocExecVerbs = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"csh": true, "tcsh": true, "fish": true,
	"source": true, ".": true, "eval": true, "exec": true, "chmod": true,
	"python": true, "python2": true, "python3": true,
	"node": true, "nodejs": true, "ruby": true, "perl": true,
	"php": true, "lua": true, "osascript": true, "pwsh": true, "powershell": true,
	"make": true, "gmake": true, "cmake": true, "ninja": true,
	"npm": true, "npx": true, "pnpm": true, "yarn": true, "bun": true,
	"go": true, "cargo": true, "pytest": true, "pip": true, "pip3": true,
	"uv": true, "poetry": true, "just": true, "rake": true,
	"gradle": true, "mvn": true, "bazel": true, "nix": true,
	"docker": true, "podman": true, "ansible": true, "ansible-playbook": true,
	"terraform": true, "tofu": true,
}

var heredocUnsafeExts = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".ksh": true, ".dash": true,
	".csh": true, ".fish": true,
	".py": true, ".pyw": true,
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".mts": true, ".cts": true,
	".rb": true, ".pl": true, ".pm": true, ".php": true, ".lua": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".command": true,
	".vbs": true, ".awk": true, ".sed": true,
	".go": true, ".rs": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true,
	".java": true, ".kt": true, ".swift": true, ".m": true, ".mm": true, ".cs": true,
	".scala": true, ".ex": true, ".exs": true, ".erl": true, ".hs": true, ".ml": true,
	".zig": true, ".nim": true, ".r": true, ".sql": true,
	".mk": true, ".cmake": true, ".gradle": true, ".nix": true, ".tf": true, ".hcl": true,
	".dockerfile": true,
}

var heredocUnsafeBasenames = map[string]bool{
	"makefile": true, "gnumakefile": true, "bsdmakefile": true,
	"dockerfile": true, "rakefile": true, "justfile": true, "gemfile": true, "vagrantfile": true,
	"cmakelists.txt": true, "meson.build": true, "build.bazel": true, "workspace": true, "workspace.bazel": true,
	"package.json": true, "package-lock.json": true, "pnpm-lock.yaml": true, "yarn.lock": true,
	"cargo.toml": true, "pyproject.toml": true, "setup.py": true, "setup.cfg": true,
	"go.mod": true, "go.sum": true, "requirements.txt": true, "pipfile": true,
	"composer.json": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	".bashrc": true, ".bash_profile": true, ".zshrc": true, ".zprofile": true, ".profile": true,
	".env": true, ".npmrc": true, ".pypirc": true, ".netrc": true, ".gitconfig": true,
}

func segmentCommandVerb(seg string) (rawCmd, verb string) {
	rawToks := shellTokenize(seg)
	toks := lowerShellTokens(seg)
	idx := skipShellWrappers(toks, 0)
	if idx >= len(toks) {
		return "", ""
	}
	rawCmd = rawToks[idx]
	v := strings.ToLower(rawCmd)
	if cut := strings.IndexAny(v, ">\x3c"); cut > 0 {
		v = v[:cut]
	}
	if slash := strings.LastIndexByte(v, '/'); slash >= 0 {
		v = v[slash+1:]
	}
	return rawCmd, v
}

func isHeredocExecVerb(verb string) bool {
	if heredocExecVerbs[verb] {
		return true
	}
	return strings.HasPrefix(verb, "python3.") || strings.HasPrefix(verb, "python2.")
}

// extractHeredocRedirectTargets extracts file redirect targets (> / >>) and
// tee file arguments from a static-writer heredoc segment.
func extractHeredocRedirectTargets(seg, verb string) []string {
	var targets []string
	// 1. Scan unquoted > / >> redirects, handling both attached (cat>/tmp/x)
	// and space-separated (cat > /tmp/x, 1> "/tmp/a b") forms.
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(seg); i++ {
		c := seg[i]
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
		case '>':
			j := i + 1
			if j < len(seg) && seg[j] == '&' {
				// FD duplication like 2>&1; skip &1 / &2, otherwise >&file is a redirect.
				if j+1 < len(seg) && (seg[j+1] == '1' || seg[j+1] == '2' || seg[j+1] == '-') {
					i = j + 1
					continue
				}
				j++
			} else if j < len(seg) && seg[j] == '>' {
				j++
			}
			for j < len(seg) && (seg[j] == ' ' || seg[j] == '\t') {
				j++
			}
			if j >= len(seg) {
				i = j
				continue
			}
			var tok strings.Builder
			q := byte(0)
			esc := false
			for j < len(seg) {
				ch := seg[j]
				if esc {
					tok.WriteByte(ch)
					esc = false
					j++
					continue
				}
				if ch == '\\' && q != '\'' {
					esc = true
					j++
					continue
				}
				if q != 0 {
					if ch == q {
						q = 0
					} else {
						tok.WriteByte(ch)
					}
					j++
					continue
				}
				if ch == '\'' || ch == '"' {
					q = ch
					j++
					continue
				}
				if ch == ' ' || ch == '\t' || ch == ';' || ch == '|' || ch == '&' || ch == '>' || ch == '\x3c' {
					break
				}
				tok.WriteByte(ch)
				j++
			}
			if s := strings.TrimSpace(tok.String()); s != "" {
				targets = append(targets, s)
			}
			i = j - 1
		}
	}

	// 2. For tee, also collect positional file arguments.
	if verb == "tee" {
		rawToks := shellTokenize(seg)
		lowerToks := lowerShellTokens(seg)
		idx := skipShellWrappers(lowerToks, 0)
		afterDashDash := false
		for j := idx + 1; j < len(rawToks); j++ {
			t := rawToks[j]
			if !afterDashDash {
				if t == "--" {
					afterDashDash = true
					continue
				}
				if strings.HasPrefix(t, "-") && t != "-" {
					if t == "--output-error" {
						j++
					}
					continue
				}
			}
			if t == "-" {
				continue
			}
			if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "\x3c") || strings.Contains(t, "\x3c\x3c") {
				if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" || t == "\x3c\x3c" || t == "\x3c\x3c-" {
					j++
				}
				continue
			}
			targets = append(targets, t)
		}
	}
	return targets
}

// isSafeHeredocTarget reports whether a heredoc write target is a plain
// non-executable data file outside agent/OS/credential/hook/bin/build surfaces.
func isSafeHeredocTarget(rawTarget string, vars map[string]string) bool {
	t := strings.TrimSpace(expandSimpleVars(rawTarget, vars))
	if t == "" || strings.Contains(t, "$") || strings.Contains(t, "`") {
		return false
	}
	baseLower := strings.ToLower(filepath.Base(t))
	if heredocUnsafeBasenames[baseLower] {
		return false
	}
	if heredocUnsafeExts[strings.ToLower(filepath.Ext(t))] {
		return false
	}
	switch agents.ClassifyPath(t) {
	case agents.SurfaceAgentRules,
		agents.SurfaceAgentSettings,
		agents.SurfaceMCPConfig,
		agents.SurfaceOSPersistence,
		agents.SurfaceCredential,
		agents.SurfaceAgentMemory,
		agents.SurfaceSupplyChain:
		return false
	}
	slash := strings.ToLower(strings.ReplaceAll(t, `\`, "/"))
	if strings.Contains(slash, "/.git/hooks/") || strings.HasSuffix(slash, "/.git/hooks") ||
		strings.HasSuffix(slash, "/.git/config") || strings.HasSuffix(slash, "/.nightjar/config.yaml") ||
		strings.Contains(slash, "/.github/workflows/") || strings.Contains(slash, ".github/workflows/") ||
		strings.HasSuffix(slash, "/.gitlab-ci.yml") || strings.Contains(slash, "/.circleci/") {
		return false
	}
	if strings.HasPrefix(slash, "/bin/") || strings.HasPrefix(slash, "/sbin/") ||
		strings.Contains(slash, "/bin/") || strings.Contains(slash, "/sbin/") {
		return false
	}
	return true
}

// markedHeredocsForLine reports whether every heredoc on the line is a
// pure static file-writer heredoc targeting a safe data file: the segment
// verb is cat/tee/printf/echo, the segment carries a real file redirect
// (or tee names a file), all targets are safe non-executable data paths,
// the line has no pipe, no trailing line continuation, no unbalanced
// quotes, and no other segment on the line invokes an
// interpreter/shell/build/executor.
func markedHeredocsForLine(line string, vars map[string]string) ([]dataHeredocSpec, []string, bool) {
	specs := findHeredocOperators(line)
	if len(specs) == 0 || hasUnquotedPipeOperator(line) || hasTrailingLineContinuation(line) || hasUnbalancedQuotes(line) {
		return specs, nil, false
	}
	saw := false
	var allTargets []string
	for _, seg := range splitChainSegmentsForHeredoc(line) {
		if len(findHeredocOperators(seg)) == 0 {
			for _, sub := range splitShellSegments(seg) {
				if _, v := segmentCommandVerb(sub); isHeredocExecVerb(v) {
					return specs, nil, false
				}
			}
			continue
		}
		saw = true
		verb, isStatic := staticWriterVerb(seg)
		if !isStatic {
			return specs, nil, false
		}
		if hasUnquotedPipeOperator(seg) {
			return specs, nil, false
		}
		if !hasUnquotedFileRedirect(seg) && !(verb == "tee" && teeHasFileArgument(seg)) {
			return specs, nil, false
		}
		targets := extractHeredocRedirectTargets(seg, verb)
		if len(targets) == 0 {
			return specs, nil, false
		}
		for _, t := range targets {
			if !isSafeHeredocTarget(t, vars) {
				return specs, nil, false
			}
			allTargets = append(allTargets, strings.TrimSpace(expandSimpleVars(t, vars)))
		}
	}
	return specs, allTargets, saw
}

func isHeredocTerminatorLine(line string, spec dataHeredocSpec) bool {
	if spec.dash {
		t := strings.TrimLeft(line, "\t")
		return strings.TrimRight(t, "\r") == spec.delim
	}
	return strings.TrimSpace(line) == spec.delim
}

func subsequentLinesHaveExec(lines []string, startIdx int, targets []string) bool {
	targetSet := make(map[string]bool, len(targets)*2)
	for _, t := range targets {
		norm := strings.TrimPrefix(filepath.Clean(t), "./")
		targetSet[t] = true
		targetSet[norm] = true
		targetSet["./"+norm] = true
	}
	var pending []dataHeredocSpec
	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		if len(pending) != 0 {
			if isHeredocTerminatorLine(line, pending[0]) {
				pending = pending[1:]
			}
			continue
		}
		for _, sub := range splitShellSegments(line) {
			rawCmd, v := segmentCommandVerb(sub)
			if isHeredocExecVerb(v) {
				return true
			}
			if rawCmd != "" && (targetSet[rawCmd] || targetSet[strings.TrimPrefix(filepath.Clean(rawCmd), "./")]) {
				return true
			}
		}
		if specs := findHeredocOperators(line); len(specs) > 0 {
			pending = append(pending, specs...)
		}
	}
	return false
}

func stripDataHeredocBodiesMode(cmd string, dropStrippedTerminators bool) string {
	if !strings.Contains(cmd, "\x3c\x3c") {
		return cmd
	}
	vars := shellVarAssignments(cmd)
	lines := strings.Split(cmd, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); {
		line := lines[i]
		specs, targets, marked := markedHeredocsForLine(line, vars)
		out = append(out, line)
		if len(specs) == 0 {
			i++
			continue
		}
		// Collect body + terminator lines for every heredoc opened on this header line.
		type specBlock struct {
			spec     dataHeredocSpec
			body     []string
			termLine string
			hasTerm  bool
		}
		blocks := make([]specBlock, len(specs))
		for k, sp := range specs {
			blocks[k].spec = sp
		}
		j := i + 1
		for k := 0; k < len(blocks) && j < len(lines); k++ {
			for j < len(lines) {
				bl := lines[j]
				j++
				if isHeredocTerminatorLine(bl, blocks[k].spec) {
					blocks[k].termLine = bl
					blocks[k].hasTerm = true
					break
				}
				blocks[k].body = append(blocks[k].body, bl)
			}
		}
		strip := marked
		if strip {
			for _, blk := range blocks {
				// Never strip an unterminated heredoc: a misparsed << or
				// delimiter mismatch could otherwise swallow trailing commands.
				if !blk.hasTerm {
					strip = false
					break
				}
				if !blk.spec.quoted {
					for _, bl := range blk.body {
						if strings.Contains(bl, "$(") || strings.Contains(bl, "`") {
							strip = false
							break
						}
					}
					if !strip {
						break
					}
				}
			}
		}
		if strip && subsequentLinesHaveExec(lines, j, targets) {
			strip = false
		}
		for _, blk := range blocks {
			if !strip {
				out = append(out, blk.body...)
			}
			if blk.hasTerm && !(strip && dropStrippedTerminators) {
				out = append(out, blk.termLine)
			}
		}
		i = j
	}
	return strings.Join(out, "\n")
}

// StripDataHeredocBodies removes heredoc body lines only for static
// file-writer commands (cat, tee, printf, echo) whose header line writes
// to a verified non-executable data file outside agent/OS/credential/hook/build
// surfaces, does NOT pipe into another command, does NOT chain into a
// shell/interpreter/build/executor on the same or later line, has every
// closing terminator line present, and (when the heredoc delimiter is
// unquoted) contains no shell command substitution ($(...) or backticks).
// The header line and delimiter terminator line are kept; all other
// heredocs are preserved verbatim.
func StripDataHeredocBodies(cmd string) string {
	return stripDataHeredocBodiesMode(cmd, false)
}

// StripDataHeredocBodiesAndTerminators behaves like StripDataHeredocBodies
// and additionally omits the closing delimiter terminator line ONLY for
// heredoc blocks whose bodies were actually stripped.
func StripDataHeredocBodiesAndTerminators(cmd string) string {
	return stripDataHeredocBodiesMode(cmd, true)
}

// HasUnsafeCommandSubstitution reports whether cmd contains unquoted or
// double-quoted backtick or $(...) shell substitution (excluding exact
// safe $(mktemp ...) temporary-path allocations). Single-quoted strings
// and backslash-escaped \$ / \` literals are ignored.
func HasUnsafeCommandSubstitution(cmd string) bool {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(cmd); i++ {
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
		if !inDouble && c == '#' && isShellCommentBoundary(cmd, i) {
			for i < len(cmd) && cmd[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = true
			continue
		}
		if c == '"' {
			inDouble = !inDouble
			continue
		}
		if c == '`' {
			return true
		}
		if c == '$' && i+1 < len(cmd) && cmd[i+1] == '(' {
			sub := cmd[i:]
			if loc := safeMktempSubRe.FindStringIndex(sub); loc != nil && loc[0] == 0 {
				i += loc[1] - 1
				continue
			}
			return true
		}
	}
	return false
}

func stripDataHeredocBodies(cmd string) string {
	return StripDataHeredocBodies(cmd)
}

var (
	cmdparseAssignRe       = regexp.MustCompile(`(?:^|[;\n]|&&|\|\|)[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)=(\$\([ \t]*mktemp(?:[ \t]+[^\s;|&()]+)*[ \t]*\)|"[^"\n$]*"|'[^'\n$]*'|[^\s;|&\n]+)`)
	cmdparseMktempValueRe  = regexp.MustCompile(`^\$\([ \t]*mktemp(?:[ \t]+[^\s;|&()]+)*[ \t]*\)$`)
	cmdparseVarTokenRe     = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
	safeMktempSubRe        = regexp.MustCompile(`\$\([ \t]*mktemp(?:[ \t]+[A-Za-z0-9_./\-]+)*[ \t]*\)`)
	interpreterWritePrimRe = regexp.MustCompile(`(?i)(?:\bwrite_text\s*\(|\bjson\.dump\s*\(|\bshutil\.(?:copy|move|copyfile|copy2|rmtree)\s*\(|\bos\.(?:replace|remove|unlink|rename)\s*\(|\bwriteFile(?:Sync)?\s*\(|\bfs\.write(?:File|FileSync|Sync)?\s*\(|\bFile\.write\s*\(|\bIO\.write\s*\()`)
	cmdparseOpenCallRe     = regexp.MustCompile(`(?i)\bopen\s*\(`)
)

// shellVarAssignments collects simple literal VAR=value assignments that
// appear at the start of a line or after a `;`/`&&`/`||` chain operator
// (an optional `export` prefix is allowed). Values are unquoted tokens
// without whitespace, semicolons or pipes, or quoted strings containing
// no `$`; `$(mktemp ...)` substitutions are kept verbatim, and any
// other command substitution or backtick value is rejected.
func shellVarAssignments(cmd string) map[string]string {
	assignments := make(map[string]string)
	if !strings.Contains(cmd, "=") {
		return assignments
	}
	for _, m := range cmdparseAssignRe.FindAllStringSubmatch(cmd, -1) {
		name, raw := m[1], m[2]
		var value string
		switch {
		case strings.HasPrefix(raw, "$("):
			if !cmdparseMktempValueRe.MatchString(raw) {
				continue
			}
			value = raw
		case len(raw) >= 2 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0]:
			if strings.Contains(raw, "$") || strings.Contains(raw, "`") {
				continue
			}
			value = raw[1 : len(raw)-1]
		default:
			if strings.Contains(raw, "$(") || strings.Contains(raw, "`") || strings.ContainsAny(raw, "\"'<>") {
				continue
			}
			value = raw
		}
		assignments[name] = value
	}
	return assignments
}

// expandSimpleVars replaces $VAR and ${VAR} tokens using vars, for up to
// three passes so values that themselves reference earlier variables
// resolve. Unknown variables are left untouched.
func expandSimpleVars(s string, vars map[string]string) string {
	if len(vars) == 0 || !strings.Contains(s, "$") {
		return s
	}
	out := s
	for pass := 0; pass != 3; pass++ {
		next := cmdparseVarTokenRe.ReplaceAllStringFunc(out, func(match string) string {
			sub := cmdparseVarTokenRe.FindStringSubmatch(match)
			name := sub[1]
			if name == "" {
				name = sub[2]
			}
			if v, ok := vars[name]; ok {
				return v
			}
			return match
		})
		if next == out {
			break
		}
		out = next
	}
	return out
}
