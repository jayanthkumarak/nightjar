package hunt

import (
	"encoding/json"
	"regexp"
	"strings"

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
	delim string
	dash  bool
}

var cmdparseHeredocAtRe = regexp.MustCompile(`^\x3c\x3c(-)?[ \t]*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

// findHeredocOperators returns every heredoc operator (either form) that
// appears outside single and double quotes in line.
func findHeredocOperators(line string) []dataHeredocSpec {
	var specs []dataHeredocSpec
	inSingle, inDouble, escaped := false, false, false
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
		case '\x3c':
			if i+1 != len(line) && line[i+1] == '\x3c' {
				if i+2 != len(line) && line[i+2] == '\x3c' {
					i += 2
					continue
				}
				m := cmdparseHeredocAtRe.FindStringSubmatch(line[i:])
				if m != nil {
					specs = append(specs, dataHeredocSpec{delim: m[2], dash: m[1] == "-"})
					i += len(m[0]) - 1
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

// markedHeredocsForLine reports whether every heredoc on the line is a
// pure static file-writer heredoc whose body is data, not code: the
// segment verb is cat/tee/printf/echo, the segment carries a real file
// redirect (or tee names a file), and the line has no pipe.
func markedHeredocsForLine(line string) ([]dataHeredocSpec, bool) {
	specs := findHeredocOperators(line)
	if len(specs) == 0 || hasUnquotedPipeOperator(line) {
		return specs, false
	}
	saw := false
	for _, seg := range splitChainSegmentsForHeredoc(line) {
		if len(findHeredocOperators(seg)) == 0 {
			continue
		}
		saw = true
		verb, isStatic := staticWriterVerb(seg)
		if !isStatic {
			return specs, false
		}
		if hasUnquotedPipeOperator(seg) {
			return specs, false
		}
		if !hasUnquotedFileRedirect(seg) && !(verb == "tee" && teeHasFileArgument(seg)) {
			return specs, false
		}
	}
	return specs, saw
}

func isHeredocTerminatorLine(line string, spec dataHeredocSpec) bool {
	if spec.dash {
		t := strings.TrimLeft(line, "\t")
		return strings.TrimRight(t, "\r") == spec.delim
	}
	return strings.TrimSpace(line) == spec.delim
}

// stripDataHeredocBodies removes heredoc body lines only for static
// file-writer commands (cat, tee, printf, echo) whose header line has a
// `>`/`>>` file redirect or a `tee` file argument, and does NOT pipe into another command. The header
// line (including the redirect target) and the delimiter terminator
// line are kept; interpreter and shell heredocs are never stripped.
func stripDataHeredocBodies(cmd string) string {
	if !strings.Contains(cmd, "\x3c\x3c") {
		return cmd
	}
	lines := strings.Split(cmd, "\n")
	out := make([]string, 0, len(lines))
	var pending []dataHeredocSpec
	for _, line := range lines {
		if len(pending) != 0 {
			if isHeredocTerminatorLine(line, pending[0]) {
				out = append(out, line)
				pending = pending[1:]
			}
			continue
		}
		out = append(out, line)
		if specs, marked := markedHeredocsForLine(line); marked {
			pending = append(pending, specs...)
		}
	}
	return strings.Join(out, "\n")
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
