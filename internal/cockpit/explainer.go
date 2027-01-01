package cockpit

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

// This file builds the prompt-parsed reviewer explainer: a smooth,
// deterministic, plain-English answer to "is this alert real, and why did
// it fire?" derived from the scrubbed session surface (captured prompts,
// the concrete triggering action, and lightweight capability flags) plus
// the Numbat/Guardian consensus. Nothing here calls an LLM, and every
// emitted string passes through the redact scrubber (and the
// ignore-path filter) first, so secrets and ignored-path content can
// never leak into the explainer.

// ---------------------------------------------------------------------------
// Session surface enrichment (called by buildSessionStoryInputs)
// ---------------------------------------------------------------------------

var (
	// enforceFalseRe matches enforce being switched off in any common
	// spelling: false, "false", 'false', 0, no, off.
	enforceFalseRe = regexp.MustCompile(`(?i)"?enforce"?\s*[:=]\s*(?:"false"|'false'|false|0|no|off)\b`)
	urlHostRe      = regexp.MustCompile(`https?://([^\s/"']+)`)
	// hookPathRe matches a concrete hook/guardrail config location: any
	// file under .numbat/ or a hooks.json anywhere.
	hookPathRe = regexp.MustCompile(`(?i)(?:\.numbat\b|hooks\.json)`)
	// hookRedirectRe matches a shell redirect (>: truncated/created file)
	// whose destination is a hook path.
	hookRedirectRe = regexp.MustCompile(`(?i)>>?\s*"?[^\s"']*(?:\.numbat\b|hooks\.json)`)
)

// enrichSessionStorySurface scans the kept (non-ignored) events once more
// to capture the lightweight capability surface the explainer needs:
// written paths, whether the session was read-only, whether an actual
// hook-disable command ran, whether credential files were touched,
// whether outbound uploads ran, and the triggering MCP tool. Prompts are
// never treated as actions here.
func enrichSessionStorySurface(scrubber *redact.Scrubber, kept []normalize.AgentEvent, out *sessionStoryInputs) {
	hasWrite := false
	hasDelete := false
	writtenSeen := make(map[string]struct{})
	for i := range kept {
		ev := &kept[i]
		if isUserPromptEvent(*ev) {
			continue
		}
		kind := ev.Kind
		isWriteKind := kind == "file.write" || kind == "file.edit" || kind == "file.modify" || kind == "file.create"
		isDeleteKind := kind == "file.delete" || kind == "file.remove"
		if isWriteKind {
			hasWrite = true
		}
		if isDeleteKind {
			hasWrite = true
			hasDelete = true
		}
		if (isWriteKind || isDeleteKind) && len(out.writtenPaths) > 11 {
			// At cap; skip path capture below but keep flag scan.
		} else if isWriteKind || isDeleteKind {
			candidate := strings.TrimSpace(ev.Target)
			if candidate == "" || isBareToolVerb(candidate) {
				candidate = extractToolInputPath(ev.ToolInput)
			}
			if hasShellOperators(candidate) {
				if toks := extractConcreteTargetTokens(candidate); len(toks) > 0 {
					candidate = toks[0]
				} else {
					candidate = ""
				}
			}
			if p := explainerScrubPath(scrubber, candidate); p != "" && !isBareToolVerb(p) && !explainerIgnored(scrubber, p) {
				if _, dup := writtenSeen[p]; !dup {
					writtenSeen[p] = struct{}{}
					out.writtenPaths = append(out.writtenPaths, p)
				}
			}
		}

		cats := storyCategories(*ev)
		if cats["credential"] {
			out.hasCredFileRead = true
		}
		if cats["egress"] && isExternalUploadEvent(*ev) {
			out.hasExternalUpload = true
		}
		if cats["destructive"] {
			hasDelete = true
			hasWrite = true
		}

		// Hook-disable capability is only credited to actual argv
		// commands (command.exec) or writes to hook/config paths —
		// never to prompt text, commit messages, or file content.
		if kind == "command.exec" || kind == "" {
			if isHookDisableText(ev.ToolInput + " " + ev.Target) {
				out.hasHookDisableCmd = true
			}
		}
		if isWriteKind || isDeleteKind {
			resolvedPath := strings.TrimSpace(ev.Target)
			if resolvedPath == "" || isBareToolVerb(resolvedPath) {
				resolvedPath = extractToolInputPath(ev.ToolInput)
			}
			if hookPathRe.MatchString(resolvedPath) {
				out.hasHookDisableCmd = true
			}
			if enforceFalseRe.MatchString(ev.ToolInput+" "+ev.Text) &&
				(storyConfigRe.MatchString(resolvedPath) || hookPathRe.MatchString(resolvedPath)) {
				out.hasHookDisableCmd = true
			}
		}

		if kind == "command.exec" {
			cmd := strings.TrimSpace(ev.ToolInput)
			if cmd == "" {
				cmd = strings.TrimSpace(ev.Target)
			}
			if cmd != "" && !isReadOnlyShellCommand(cmd) {
				hasWrite = true
			}
		}

		if out.triggerMCPTool == "" && (kind == "mcp.call" || strings.TrimSpace(ev.MCPTool) != "") {
			var tmp sessionStoryInputs
			applyTriggerEvent(scrubber, ev, &tmp)
			out.triggerMCPServer = tmp.triggerMCPServer
			out.triggerMCPTool = tmp.triggerMCPTool
		}
	}
	out.hasReadOnlyOnly = !hasWrite && !hasDelete && !out.hasExternalUpload && !out.hasHookDisableCmd
}

// explainerScrubPath scrubs a path-like string and caps it for display.
func explainerScrubPath(scrubber *redact.Scrubber, s string) string {
	clean := explainerScrub(scrubber, s)
	clean = collapseWhitespace(clean)
	clean = strings.Trim(clean, `"'`)
	return capRunesWord(clean, 300, false)
}

var bareToolVerbs = map[string]bool{
	"edit": true, "write": true, "read": true, "bash": true,
	"shell": true, "patch": true, "run": true, "exec": true,
}

// isBareToolVerb reports whether s is just a tool verb ("edit", "write",
// ...) with no concrete file target attached.
func isBareToolVerb(s string) bool {
	t := strings.ToLower(strings.TrimSpace(strings.Trim(s, `"'`)))
	return bareToolVerbs[t]
}

// isMultiWordShellTarget reports whether s looks like a raw shell command
// (whitespace-separated words or shell operators) rather than one target.
func isMultiWordShellTarget(s string) bool {
	t := strings.TrimSpace(s)
	if strings.ContainsAny(t, " \t\r\n") {
		return true
	}
	return strings.ContainsAny(t, "|;") || strings.Contains(t, "&&") || strings.Contains(t, "||")
}

// hasShellOperators reports whether s carries shell piping/redirect
// operators (mere spaces in a spaced path do not count).
func hasShellOperators(s string) bool {
	return strings.ContainsAny(s, "|;>\x3c") || strings.Contains(s, "&&") || strings.Contains(s, "||")
}

var concreteTargetExts = []string{
	".go", ".md", ".json", ".yaml", ".yml", ".sh", ".py",
	".ts", ".js", ".plist", ".env", ".ndjson",
}

// isConcretePathToken reports whether one whitespace-free token is a
// concrete path/URL token (slash, tilde, or known file extension).
func isConcretePathToken(tok string) bool {
	if tok == "" || strings.HasPrefix(tok, "-") || tok == "/dev/null" {
		return false
	}
	if isBareToolVerb(tok) || strings.ContainsAny(tok, "|;&>\x3c") {
		return false
	}
	if strings.HasPrefix(tok, "~") || strings.Contains(tok, "/") || strings.Contains(tok, "\\") {
		return true
	}
	low := strings.ToLower(tok)
	for _, ext := range concreteTargetExts {
		if strings.Contains(low, ext) {
			return true
		}
	}
	return false
}

// extractConcreteTargetTokens pulls only concrete path tokens and
// external URL hosts out of a multi-word shell command string.
func extractConcreteTargetTokens(s string) []string {
	var out []string
	seen := make(map[string]struct{})
	addTok := func(t string) {
		if t == "" {
			return
		}
		key := strings.ToLower(t)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, t)
	}
	for _, raw := range strings.Fields(s) {
		tok := strings.Trim(raw, "\"'`()[]{},;:|&")
		if tok == "" {
			continue
		}
		if isConcretePathToken(tok) {
			addTok(tok)
		}
		for _, h := range urlHosts(tok) {
			addTok(h)
		}
	}
	return out
}

var toolInputPathRes = []*regexp.Regexp{
	regexp.MustCompile(`"file_path"\s*:\s*"((?:\\.|[^"\\])*)"`),
	regexp.MustCompile(`"path"\s*:\s*"((?:\\.|[^"\\])*)"`),
	regexp.MustCompile(`"filePath"\s*:\s*"((?:\\.|[^"\\])*)"`),
	regexp.MustCompile(`"filepath"\s*:\s*"((?:\\.|[^"\\])*)"`),
}

// extractToolInputPath pulls file_path/path out of a JSON ToolInput blob.
// The caller must scrub and ignore-filter the result before display.
func extractToolInputPath(toolInput string) string {
	s := strings.TrimSpace(toolInput)
	if s == "" {
		return ""
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(s), &obj); err == nil {
		for _, key := range []string{"file_path", "path", "filePath", "filepath"} {
			raw, ok := obj[key]
			if !ok {
				continue
			}
			var v string
			if err := json.Unmarshal(raw, &v); err == nil && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	for _, re := range toolInputPathRes {
		m := re.FindStringSubmatch(s)
		if len(m) != 2 {
			continue
		}
		v := m[1]
		if unq, err := strconv.Unquote("\"" + v + "\""); err == nil {
			v = unq
		}
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// isHookDisableText reports whether s contains an actual argv hook-disable
// primitive: a numbat hook uninstall/remove/disable invocation, a launchctl
// unload of numbat, chmod -x on a hook path, or a write/move/truncate/
// symlink/redirect/unlink whose target is a .numbat/ path or hooks.json.
// Free text inside quotes (git commit -m "...", string literals, file
// content) never counts: generic phrases are matched only on the
// quote-stripped argv, and path-targeting verbs must lead a shell segment.
func isHookDisableText(s string) bool {
	low := strings.ToLower(s)
	// Detector-label phrases (hunt reason text, not free prose).
	for _, phrase := range []string{"guardrail or numbat hook disabled", "guardrails_disabled"} {
		if strings.Contains(low, phrase) {
			return true
		}
	}
	if isHookDisableArgv(s) {
		return true
	}
	// bash -c '...' / sh -c "..." payloads are argv again one level down.
	for _, seg := range splitShellSegments(s) {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		lead := shellBaseWord(strings.Trim(fields[0], `"'(`))
		if lead != "bash" && lead != "sh" && lead != "zsh" {
			continue
		}
		for _, q := range quotedShellStrings(seg) {
			if isHookDisableText(q) {
				return true
			}
		}
	}
	return false
}

// quotedShellStrings returns the contents of '...' and "..." spans in seg.
func quotedShellStrings(seg string) []string {
	var out []string
	for i := 0; i != len(seg); i++ {
		q := seg[i]
		if q != '\'' && q != '"' {
			continue
		}
		start := i + 1
		j := start
		for j != len(seg) && seg[j] != q {
			if q == '"' && seg[j] == '\\' {
				j++
			}
			j++
		}
		if j != len(seg) {
			out = append(out, seg[start:j])
			i = j
		}
	}
	return out
}

func isHookDisableArgv(s string) bool {
	// Path-targeting checks run on the raw text so quoted paths in real
	// argv (rm "~/.numbat/hooks.json") still count; the leading verb of
	// each segment must be the destructive verb, so prose inside quotes
	// or code strings cannot fire them.
	for _, variant := range []string{s, stripQuotedShell(s)} {
		for _, seg := range splitShellSegments(variant) {
			if hookDisableSegment(seg) {
				return true
			}
		}
	}
	return false
}

func hookDisableSegment(seg string) bool {
	low := strings.ToLower(seg)
	if hookRedirectRe.MatchString(low) {
		return true
	}
	fields := strings.Fields(low)
	i := 0
	for i != len(fields) {
		f := shellBaseWord(strings.Trim(fields[i], `"'(`))
		switch {
		case f == "sudo" || f == "time" || f == "command" || f == "nice" || f == "nohup":
			i++
		case f == "env":
			i++
			for i != len(fields) && ((strings.HasPrefix(fields[i], "-") && fields[i] != "-") || isEnvAssign(fields[i])) {
				i++
			}
		case isEnvAssign(fields[i]):
			i++
		default:
			goto lead
		}
	}
lead:
	if i == len(fields) {
		return false
	}
	cmd := shellBaseWord(strings.Trim(fields[i], `"'(`))
	args := fields[i+1:]
	argText := strings.Join(args, " ")
	targetsHookPath := hookPathRe.MatchString(low)
	switch cmd {
	case "numbat":
		for _, tok := range args {
			if tok == "uninstall" || tok == "remove" || tok == "disable" {
				return strings.Contains(argText, "hook")
			}
		}
	case "launchctl":
		if (strings.Contains(argText, "unload") || strings.Contains(argText, "disable")) && strings.Contains(low, "numbat") {
			return true
		}
	case "rm", "mv", "truncate", "ln", "cp", "install", "tee":
		if targetsHookPath {
			return true
		}
	case "chmod":
		for _, tok := range args {
			if isShortFlagGroup(tok, 'x') {
				return targetsHookPath || strings.Contains(low, "hooks")
			}
		}
	case ":":
		if strings.Contains(low, ">") && targetsHookPath {
			return true
		}
	case "sed", "perl", "python", "python3", "ruby", "ed":
		for _, tok := range args {
			if isShortFlagGroup(tok, 'i') || strings.HasPrefix(tok, "--in-place") || tok == "--in" {
				if targetsHookPath {
					return true
				}
			}
		}
		if targetsHookPath && enforceFalseRe.MatchString(low) {
			return true
		}
	}
	return false
}

// isShortFlagGroup reports whether tok is a combined short-flag token
// (e.g. "-Ei", "-rf") containing flag ch.
func isShortFlagGroup(tok string, ch rune) bool {
	if !(len(tok) >= 2) || tok[0] != '-' || strings.HasPrefix(tok, "--") {
		return false
	}
	return strings.ContainsRune(tok[1:], ch)
}

// isExternalUploadEvent refines the broad egress category into actual
// outbound upload / POST / non-local transfer activity. Localhost-only
// traffic does not count.
func isExternalUploadEvent(ev normalize.AgentEvent) bool {
	return isExternalUploadText(ev.ToolInput + " " + ev.Target + " " + ev.Text)
}

var egressCommandWords = map[string]bool{
	"curl": true, "wget": true, "scp": true, "sftp": true, "rsync": true,
	"nc": true, "ncat": true, "netcat": true, "socat": true,
}

var uploadFlagMarkers = []string{
	"--data", "--data-binary", "--data-raw", "--data-urlencode",
	"--form", "--upload-file", "-x post", "/upload", "/collect",
}

// isExternalUploadText reports whether command text performs an outbound
// transfer to a non-loopback host. Localhost decoys never suppress the
// check: markers and scheme-less hosts are evaluated independently.
func isExternalUploadText(text string) bool {
	combined := strings.ToLower(text)

	hasAnyHost := false
	hasRemoteHost := false
	for _, m := range urlHostRe.FindAllStringSubmatch(combined, -1) {
		if len(m) != 2 {
			continue
		}
		hasAnyHost = true
		if !isLocalHost(m[1]) {
			hasRemoteHost = true
		}
	}

	hasEgressCmd := false
	hasUploadMarker := false
	for _, marker := range uploadFlagMarkers {
		if strings.Contains(combined, marker) {
			hasUploadMarker = true
			break
		}
	}
	if !hasUploadMarker {
		for _, raw := range strings.Fields(combined) {
			tok := strings.Trim(raw, "\"'`()[]{},;:")
			if tok == "-d" || tok == "-f" || tok == "-t" || strings.HasPrefix(tok, "--data") {
				hasUploadMarker = true
				break
			}
		}
	}

	for _, raw := range strings.Fields(combined) {
		tok := strings.Trim(raw, "\"'`()[]{},;")
		word := shellBaseWord(strings.Trim(tok, "\"'`"))
		if egressCommandWords[word] || egressCommandWords[strings.TrimSuffix(word, ":")] {
			hasEgressCmd = true
		}
		if host, ok := schemeLessHostOfToken(tok); ok {
			hasAnyHost = true
			if !isLocalHost(host) {
				hasRemoteHost = true
			}
		}
	}

	// Host-signed upload services and push operations carry their remote
	// in configuration, so the marker alone is egress.
	for _, marker := range []string{"webhook", "ngrok", "requestbin", "aws s3", "git push"} {
		if strings.Contains(combined, marker) {
			return true
		}
	}
	if hasEgressCmd && hasRemoteHost {
		return true
	}
	if hasUploadMarker && hasEgressCmd && (!hasAnyHost || hasRemoteHost) {
		return true
	}
	if hasUploadMarker && hasRemoteHost {
		return true
	}
	if hasEgressCmd && !hasAnyHost && (storyContainsBoundedToken(combined, "nc") || storyContainsBoundedToken(combined, "ncat") || storyContainsBoundedToken(combined, "netcat") || storyContainsBoundedToken(combined, "socat")) {
		return true
	}
	return false
}

// schemeLessHostOfToken extracts a plausible host from one scheme-less
// token (evil.tk, evil.tk/path, user@evil.tk:path, [::1]:4444) and reports
// whether it looks like a network host at all. File paths, data-file
// arguments (@~/.aws/credentials) and variables are not hosts.
func schemeLessHostOfToken(tok string) (string, bool) {
	t := strings.Trim(tok, "\"'`()[]{},;")
	if t == "" || strings.HasPrefix(t, "-") || strings.ContainsAny(t, "$*?") {
		if strings.Contains(t, "@") && !strings.HasPrefix(t, "-") {
			// curl -d @file style tokens reach here with values; treat
			// only user@host shapes below.
		} else {
			return "", false
		}
	}
	host := t
	if idx := strings.LastIndex(host, "@"); idx != -1 {
		host = host[idx+1:]
	}
	if strings.HasPrefix(host, "[") {
		if end := strings.Index(host, "]"); end != -1 {
			return host[1:end], true
		}
		return "", false
	}
	if idx := strings.Index(host, "/"); idx != -1 {
		host = host[:idx]
	}
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || host == "~" || host == "." || host == ".." {
		return "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), true
	}
	if !strings.Contains(host, ".") {
		return "", false
	}
	labels := strings.Split(host, ".")
	for _, lab := range labels {
		if lab == "" {
			return "", false
		}
		for _, r := range lab {
			isAlnum := ('z' >= r && r >= 'a') || ('9' >= r && r >= '0') || r == '-'
			if !isAlnum {
				return "", false
			}
		}
	}
	// A dotted token whose final label is a known local file extension is
	// a filename, not a host (settings.json, archive.zip, id_rsa.pub).
	last := labels[len(labels)-1]
	switch last {
	case "json", "yaml", "yml", "md", "txt", "go", "py", "sh", "zip", "env", "pem", "key", "pub", "log", "ndjson", "toml", "cfg", "conf", "lock":
		return "", false
	}
	if len(last) == 1 {
		return "", false
	}
	return host, true
}

func isLocalHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	// Parse through net/url so userinfo (u.User), ports and IPv6 brackets
	// are stripped correctly: http://127.0.0.1@evil.tk/ has hostname
	// evil.tk, never a loopback. Scheme-less inputs get a dummy scheme.
	target := h
	if !strings.Contains(target, "://") {
		target = "http://" + target
	}
	u, err := url.Parse(target)
	hostname := ""
	if err == nil {
		hostname = u.Hostname()
	}
	if hostname == "" {
		// Manual fallback: drop userinfo, path, port and brackets.
		hostname = h
		if idx := strings.LastIndex(hostname, "@"); idx != -1 {
			hostname = hostname[idx+1:]
		}
		if idx := strings.Index(hostname, "/"); idx != -1 {
			hostname = hostname[:idx]
		}
		if strings.HasPrefix(hostname, "[") {
			if end := strings.Index(hostname, "]"); end != -1 {
				hostname = hostname[1:end]
			}
		} else if idx := strings.Index(hostname, ":"); idx != -1 {
			hostname = hostname[:idx]
		}
	}
	hostname = strings.TrimSuffix(strings.TrimSpace(hostname), ".")
	if strings.EqualFold(hostname, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(hostname); err == nil {
		return addr.IsLoopback()
	}
	return false
}

// urlHosts extracts hostnames from URL-ish tokens in s, with userinfo and
// ports stripped via net/url (returned lower-cased).
func urlHosts(s string) []string {
	var out []string
	for _, m := range urlHostRe.FindAllStringSubmatch(strings.ToLower(s), -1) {
		if len(m) != 2 {
			continue
		}
		host := hostnameOfHostToken(m[1])
		if host != "" {
			out = append(out, host)
		}
	}
	return out
}

func hostnameOfHostToken(token string) string {
	u, err := url.Parse("http://" + strings.TrimSpace(token))
	if err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	h := token
	if idx := strings.LastIndex(h, "@"); idx != -1 {
		h = h[idx+1:]
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end != -1 {
			return strings.ToLower(h[1:end])
		}
		return ""
	}
	if idx := strings.Index(h, ":"); idx != -1 {
		h = h[:idx]
	}
	return strings.ToLower(h)
}

// ---------------------------------------------------------------------------
// Scrubbing helpers (zero-leak discipline shared by every emitted string)
// ---------------------------------------------------------------------------

func explainerScrub(scrubber *redact.Scrubber, s string) string {
	if scrubber == nil {
		scrubber = redact.NewScrubber(nil)
	}
	clean, _ := scrubber.Text(s)
	clean = triage.SanitizeText(clean, 0)
	return strings.TrimSpace(clean)
}

func explainerIgnored(scrubber *redact.Scrubber, s string) bool {
	if scrubber == nil || strings.TrimSpace(s) == "" {
		return false
	}
	return scrubber.ShouldIgnore(s)
}

// explainerClean returns the scrubbed string, or "" when the string
// touches an ignored path (those must never reach the explainer).
func explainerClean(scrubber *redact.Scrubber, s string) string {
	if explainerIgnored(scrubber, s) {
		return ""
	}
	return explainerScrub(scrubber, s)
}

// ---------------------------------------------------------------------------
// Step A: session prompt classification and goal parsing
// ---------------------------------------------------------------------------

var harnessWrapperRes = []*regexp.Regexp{
	regexp.MustCompile("(?is)\u003cruntime_info\u003e.*?[\u003c]/runtime_info\u003e"),
	regexp.MustCompile("(?is)\u003csystem-notice\u003e.*?[\u003c]/system-notice\u003e"),
	regexp.MustCompile("(?is)\u003cEXTREMELY_IMPORTANT\u003e.*?[\u003c]/EXTREMELY_IMPORTANT\u003e"),
	regexp.MustCompile("(?is)\u003csend_user_message_question_reply\u003e.*?[\u003c]/send_user_message_question_reply\u003e"),
}

var anyHTMLTagRe = regexp.MustCompile("[\u003c]/?[a-zA-Z][^\u003e]*[\u003e]")

// stripHarnessWrappers removes harness boilerplate envelopes (including
// any superpowers bootstrap block) so the human or delegation ask that
// remains is what classification and goal parsing see.
func stripHarnessWrappers(s string) string {
	for _, re := range harnessWrapperRes {
		s = re.ReplaceAllString(s, " ")
	}
	s = anyHTMLTagRe.ReplaceAllString(s, " ")
	return s
}

// parseSessionPrompt classifies the session from its captured prompts and
// produces a crisp wrapper-stripped goal of at most 220 runes.
func parseSessionPrompt(prompts []string) (sessionType string, parsedGoal string) {
	first := ""
	for _, p := range prompts {
		if strings.TrimSpace(p) != "" {
			first = p
			break
		}
	}
	if first == "" {
		return "missing_prompt", ""
	}
	strippedFirst := stripHarnessWrappers(first)

	sessionType = "human_prompt"
	nonEmpty := 0
	for _, p := range prompts {
		if strings.TrimSpace(p) != "" {
			nonEmpty++
		}
	}
	if nonEmpty == 1 && strings.HasPrefix(strings.ToLower(strings.TrimSpace(strippedFirst)), "generate 0 to 3 hyperpersonalized suggestions") {
		sessionType = "system_suggestion"
	}
	if sessionType == "human_prompt" {
		trimmed := strings.TrimSpace(strippedFirst)
		lowerTrimmed := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lowerTrimmed, "complete assignment"),
			strings.HasPrefix(trimmed, "# Target"),
			strings.HasPrefix(trimmed, "# Goal"),
			strings.HasPrefix(trimmed, "You are Nightjar L2"),
			strings.HasPrefix(trimmed, "You are Nightjar L3"):
			sessionType = "subagent_delegation"
		}
	}

	goalSource := strippedFirst
	if sessionType == "subagent_delegation" {
		for _, p := range prompts {
			stripped := stripHarnessWrappers(p)
			idx := strings.Index(stripped, "# Goal")
			if idx == -1 {
				continue
			}
			section := stripped[idx+len("# Goal"):]
			if heading := strings.Index(section, "\n# "); heading > 0 {
				section = section[:heading]
			}
			if strings.TrimSpace(section) != "" {
				goalSource = section
				break
			}
		}
	}
	goal := shortPromptPreview(goalSource)
	if goal == "" {
		goal = capRunesWord(collapseWhitespace(stripHarnessWrappers(goalSource)), 220, true)
	}
	return sessionType, goal
}

// ---------------------------------------------------------------------------
// Step B: concrete action-verb classification
// ---------------------------------------------------------------------------

var readOnlyGitSubcommands = map[string]bool{
	"diff": true, "status": true, "log": true, "show": true, "blame": true,
	"ls-files": true, "grep": true, "rev-parse": true, "describe": true,
	"branch": true,
}

// readOnlyCommands is the strict allowlist for shell segments that cannot
// mutate anything. env (runs arbitrary commands), awk (system()) and sed
// (in-place / w / e commands) are deliberately absent; sed is admitted
// only through the print-only validator in isReadOnlySegment.
var readOnlyCommands = map[string]bool{
	"ls": true, "grep": true, "rg": true, "cat": true, "head": true, "tail": true,
	"wc": true, "stat": true, "file": true, "du": true, "df": true, "ps": true,
	"pwd": true, "diff": true, "cmp": true, "tree": true, "jq": true, "echo": true,
	"printf": true, "true": true, "find": true, "basename": true, "dirname": true,
	"realpath": true, "readlink": true, "sha256sum": true, "md5sum": true,
	"which": true, "type": true, "date": true, "hostname": true, "whoami": true,
	"id": true, "uname": true, "cd": true, "export": true, "set": true, "unset": true,
	"sort": true, "uniq": true, "cut": true, "tr": true,
	"rev": true, "tac": true, "nl": true, "fold": true, "strings": true, "xxd": true,
	"printenv": true, "sleep": true,
}

// shellQuotesBalanced reports whether every quote in cmd is closed on
// the same logical line. Backslash escapes are rejected by the caller
// before this scan, so a quote character always toggles state here.
func shellQuotesBalanced(cmd string) bool {
	inSingle, inDouble := false, false
	for i := 0; i != len(cmd); i++ {
		c := cmd[i]
		if inSingle {
			if c == '\n' {
				return false
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\n' {
				return false
			}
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
		}
	}
	return !inSingle && !inDouble
}

// shortFlagContains reports whether a single-dash token (case-preserved)
// contains flag ch, e.g. "-Osh" contains 'O'.
func shortFlagContains(tok string, ch rune) bool {
	if 2 > len(tok) || tok[0] != '-' || strings.HasPrefix(tok, "--") {
		return false
	}
	return strings.ContainsRune(tok[1:], ch)
}

// isReadOnlyShellCommand reports whether every segment of a shell command
// is a read-only inspection command with no write operator, no command
// substitution and no embedded second command line.
func isReadOnlyShellCommand(cmd string) bool {
	if strings.ContainsAny(cmd, "\n\r`\\#") || strings.Contains(cmd, "$(") ||
		strings.Contains(cmd, "$'") || strings.Contains(cmd, "\x3c\x3c") ||
		strings.Contains(cmd, "\x3c(") || strings.Contains(cmd, ">(") {
		return false
	}
	if !shellQuotesBalanced(cmd) {
		return false
	}
	segments := splitShellSegments(cmd)
	seen := false
	for _, seg := range segments {
		if strings.TrimSpace(seg) == "" {
			continue
		}
		seen = true
		if !isReadOnlySegment(seg) {
			return false
		}
	}
	return seen
}

func splitShellSegments(cmd string) []string {
	var out []string
	start := 0
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i != len(cmd); i++ {
		c := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\\':
			escaped = true
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ';':
			out = append(out, cmd[start:i])
			start = i + 1
		case '|':
			out = append(out, cmd[start:i])
			if i+1 != len(cmd) && cmd[i+1] == '|' {
				i++
			}
			start = i + 1
		case '&':
			if i != 0 && (cmd[i-1] == '>' || cmd[i-1] == '\x3c') {
				continue
			}
			if i+1 != len(cmd) && cmd[i+1] == '>' {
				continue
			}
			out = append(out, cmd[start:i])
			if i+1 != len(cmd) && cmd[i+1] == '&' {
				i++
			}
			start = i + 1
		}
	}
	out = append(out, cmd[start:])
	return out
}

var (
	shellRedirectDevNullRe = regexp.MustCompile(`\d*>>?\s*/dev/null\b|&>>?\s*/dev/null\b`)
	shellFdDupRe           = regexp.MustCompile(`\d*>&[12]\b`)
)

func stripQuotedShell(seg string) string {
	var b strings.Builder
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i != len(seg); i++ {
		c := seg[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			b.WriteByte(' ')
			continue
		}
		if inDouble {
			if escaped {
				escaped = false
				b.WriteByte(' ')
				continue
			}
			if c == '\\' {
				escaped = true
				b.WriteByte(' ')
				continue
			}
			if c == '"' {
				inDouble = false
			}
			b.WriteByte(' ')
			continue
		}
		if escaped {
			escaped = false
			b.WriteByte(' ')
			continue
		}
		switch c {
		case '\\':
			escaped = true
			b.WriteByte(' ')
		case '\'':
			inSingle = true
			b.WriteByte(' ')
		case '"':
			inDouble = true
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func shellWriteOperator(seg string) bool {
	tmp := stripQuotedShell(seg)
	tmp = shellRedirectDevNullRe.ReplaceAllString(tmp, " ")
	tmp = shellFdDupRe.ReplaceAllString(tmp, " ")
	return strings.Contains(tmp, ">")
}

func isReadOnlySegment(seg string) bool {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return true
	}
	if strings.HasPrefix(seg, "(") {
		seg = strings.TrimSpace(seg[1:])
	}
	seg = strings.TrimSuffix(seg, ")")
	if shellWriteOperator(seg) {
		return false
	}
	cleanSeg := shellRedirectDevNullRe.ReplaceAllString(seg, " ")
	cleanSeg = shellFdDupRe.ReplaceAllString(cleanSeg, " ")
	fields := tokenizeShellFields(cleanSeg)
	if len(fields) == 0 {
		return true
	}
	i := 0
	for i != len(fields) {
		f := fields[i]
		if f == "sudo" || f == "time" || f == "command" || f == "nice" {
			i++
			continue
		}
		if isEnvAssign(f) {
			if !isAllowedEnvAssign(f) {
				return false
			}
			i++
			continue
		}
		break
	}
	if i == len(fields) {
		return true
	}
	cmdWord := strings.ToLower(shellBaseWord(fields[i]))
	args := fields[i+1:]
	if cmdWord == "find" {
		for _, tok := range args {
			low := strings.ToLower(strings.Trim(tok, "\"'"))
			switch low {
			case "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls":
				return false
			}
			if strings.HasPrefix(low, "-fprintf") || strings.HasPrefix(low, "-fprint") {
				return false
			}
		}
		return true
	}
	if cmdWord == "sed" {
		return isPrintOnlySed(args)
	}
	if cmdWord == "awk" {
		return false
	}
	if cmdWord == "git" {
		for _, tok := range args {
			low := strings.ToLower(tok)
			if low == "-c" || (len(low) > 2 && strings.HasPrefix(low, "-c") && !strings.HasPrefix(low, "--")) ||
				strings.HasPrefix(low, "--config-env") || strings.HasPrefix(low, "--exec-path") ||
				strings.HasPrefix(low, "--ext-diff") || strings.HasPrefix(low, "--output") {
				return false
			}
			if shortFlagContains(tok, 'O') || strings.HasPrefix(low, "--open-files-in-pager") ||
				strings.HasPrefix(low, "--textconv") {
				return false
			}
		}
		if i+1 == len(fields) {
			return false
		}
		sub := strings.ToLower(fields[i+1])
		if sub == "branch" {
			// Plain listing is read-only; creating/deleting is not.
			for _, tok := range args {
				low := strings.ToLower(tok)
				if low == "-d" || low == "-D" || low == "-m" || low == "-c" ||
					low == "--delete" || low == "--move" || low == "--copy" {
					return false
				}
				if isShortFlagGroup(low, 'd') || isShortFlagGroup(low, 'm') {
					return false
				}
			}
			return true
		}
		return readOnlyGitSubcommands[sub]
	}
	if cmdWord == "sort" || cmdWord == "tree" {
		for _, tok := range args {
			low := strings.ToLower(tok)
			if low == "-o" || strings.HasPrefix(low, "--output") || isShortFlagGroup(low, 'o') {
				return false
			}
			if cmdWord == "sort" && strings.HasPrefix(low, "--compress") {
				return false
			}
		}
	}
	if cmdWord == "uniq" {
		positionals := 0
		skipNext := false
		for _, tok := range args {
			if skipNext {
				skipNext = false
				continue
			}
			low := strings.ToLower(tok)
			if strings.HasPrefix(low, "-") {
				if low == "-f" || low == "-s" || low == "-w" || low == "--skip-fields" || low == "--skip-chars" {
					skipNext = true
				}
				continue
			}
			positionals++
		}
		if positionals > 1 {
			return false
		}
	}
	if cmdWord == "xxd" {
		positionals := 0
		skipNext := false
		sawDashDash := false
		for _, tok := range args {
			if skipNext {
				skipNext = false
				continue
			}
			low := strings.ToLower(tok)
			if !sawDashDash && tok == "--" {
				sawDashDash = true
				continue
			}
			if !sawDashDash && len(tok) > 1 && tok[0] == '-' {
				if low == "--revert" || (isShortFlagGroup(low, 'r') && !strings.HasPrefix(low, "--")) {
					return false
				}
				if low == "-l" || low == "-s" || low == "-c" || low == "-g" ||
					low == "--length" || low == "--seek" || low == "--cols" || low == "--groupsize" {
					skipNext = true
				}
				continue
			}
			positionals++
			if positionals > 1 {
				return false
			}
		}
	}
	if cmdWord == "rg" {
		for _, tok := range args {
			if strings.HasPrefix(strings.ToLower(tok), "--pre") {
				return false
			}
		}
	}
	return readOnlyCommands[cmdWord]
}

// isPrintOnlySed admits sed only with -n and a strictly print-only script:
// every command letter must be p (no e/w/W/r/a/i/c substitutions writing
// anywhere), no -i/--in-place flag in any bundled form, no -f script file.
func isPrintOnlySed(args []string) bool {
	hasNoPrint := false
	var scripts []string
	sawDashDash := false
	for idx := 0; idx != len(args); idx++ {
		tok := args[idx]
		low := strings.ToLower(tok)
		if sawDashDash {
			continue
		}
		if tok == "--" {
			sawDashDash = true
			continue
		}
		if strings.HasPrefix(tok, "--") {
			if strings.HasPrefix(low, "--expression=") {
				scripts = append(scripts, tok[len("--expression="):])
				continue
			}
			if low == "--expression" {
				if idx+1 == len(args) {
					return false
				}
				scripts = append(scripts, args[idx+1])
				idx++
				continue
			}
			if low == "--quiet" || low == "--silent" {
				hasNoPrint = true
				continue
			}
			return false
		}
		if len(tok) > 1 && tok[0] == '-' {
			if isShortFlagGroup(low, 'i') || low == "-f" {
				return false
			}
			if strings.HasPrefix(low, "-f") && len(low) > 2 {
				return false
			}
			if isShortFlagGroup(low, 'n') {
				hasNoPrint = true
			}
			if isShortFlagGroup(low, 'e') {
				eq := strings.Index(tok, "=")
				if eq != -1 && eq+1 != len(tok) {
					scripts = append(scripts, tok[eq+1:])
				} else if idx+1 != len(args) {
					scripts = append(scripts, args[idx+1])
					idx++
				}
				continue
			}
			continue
		}
		if len(scripts) == 0 {
			scripts = append(scripts, tok)
		}
	}
	if !hasNoPrint || len(scripts) == 0 {
		return false
	}
	for _, script := range scripts {
		if !isPrintOnlySedScript(script) {
			return false
		}
	}
	return true
}

// isPrintOnlySedScript validates one sed script: addresses plus only the
// p command, separated by semicolons. Regex addresses /.../ are skipped
// whole so letters inside patterns never masquerade as commands.
func isPrintOnlySedScript(script string) bool {
	s := strings.Trim(strings.TrimSpace(script), `"'`)
	if s == "" {
		return false
	}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		j := 0
		for j != len(part) {
			c := part[j]
			if c == '/' {
				j++
				for j != len(part) && part[j] != '/' {
					if part[j] == '\\' {
						j++
					}
					j++
				}
				if j != len(part) {
					j++
				}
				continue
			}
			if ('9' >= c && c >= '0') || c == ',' || c == '$' || c == '!' || c == '~' || c == '+' {
				j++
				continue
			}
			break
		}
		if j == len(part) {
			return false
		}
		if part[j] == 's' || part[j] == 'e' || part[j] == 'w' || part[j] == 'W' || part[j] == 'r' {
			return false
		}
		if part[j] != 'p' {
			return false
		}
		if strings.TrimSpace(part[j+1:]) != "" {
			return false
		}
	}
	return true
}

// isAllowedEnvAssign reports whether an env-assign prefix is one of the
// inert locale/timezone variables. Every other assignment (GIT_*,
// LD_PRELOAD, RIPGREP_CONFIG_PATH, ...) can redirect execution or
// config loading for the following command and is rejected.
func isAllowedEnvAssign(f string) bool {
	eq := strings.Index(f, "=")
	if 1 > eq {
		return false
	}
	key := f[:eq]
	return key == "LANG" || key == "TZ" || key == "NO_COLOR" || strings.HasPrefix(key, "LC_")
}

func isEnvAssign(f string) bool {
	eq := strings.Index(f, "=")
	if eq == -1 || eq == 0 {
		return false
	}
	for _, r := range f[:eq] {
		isAlpha := ('Z' >= r && r >= 'A') || ('z' >= r && r >= 'a') || ('9' >= r && r >= '0')
		if !(r == '_' || isAlpha) {
			return false
		}
	}
	return true
}

func shellBaseWord(word string) string {
	word = strings.ReplaceAll(strings.TrimSpace(word), "\\", "/")
	if idx := strings.LastIndex(word, "/"); idx != -1 {
		return word[idx+1:]
	}
	return word
}

func hasHuntID(ea EnrichedAlert, id string) bool {
	for _, h := range ea.HuntIDs {
		if strings.EqualFold(strings.TrimSpace(h), id) {
			return true
		}
	}
	return strings.Contains(strings.ToLower(ea.Reason), strings.ToLower(id))
}

// collectDestructiveTargets parses destructive rm targets from the
// triggering action (and the preferred destructive event when different).
func collectDestructiveTargets(trig TriggerBreakdown, surf sessionSurfaceSummary) []string {
	var out []string
	seen := make(map[string]struct{})
	for _, src := range []string{trig.Action, surf.destructiveAction} {
		for _, t := range hunt.ExtractDestructiveTargets(src) {
			t = strings.Trim(strings.TrimSpace(t), `"'`)
			if t == "" {
				continue
			}
			key := strings.ToLower(t)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, t)
		}
	}
	return out
}

func isWriteVerbContext(surf sessionSurfaceSummary, action string) bool {
	switch surf.triggerKind {
	case "file.write", "file.edit", "file.modify", "file.create", "file.delete", "file.remove":
		return true
	}
	if action != "" && shellWriteOperator(action) {
		return true
	}
	return false
}

// alertHookDisable reports whether one concrete alert trigger (kind +
// action + target) is itself a hook-disable capability, scoped to that
// alert rather than the whole session.
func alertHookDisable(kind, action, target string) bool {
	if isHookDisableText(action + " " + target) {
		return true
	}
	switch kind {
	case "file.write", "file.edit", "file.modify", "file.create", "file.delete", "file.remove":
		return hookPathRe.MatchString(target)
	}
	return false
}

// matchAlertTriggerCandidate picks the stored session event that best
// corresponds to this alert (its hunt IDs, Numbat rules, and preferred
// action/target), so one alert's trigger kind and MCP tool are never
// borrowed from a different alert in the same session.
func matchAlertTriggerCandidate(ea EnrichedAlert, prefAction, prefTarget string, surf sessionSurfaceSummary) (*alertTriggerCandidate, bool) {
	bestScore := 0
	var best *alertTriggerCandidate
	for i := range surf.triggerCandidates {
		cand := &surf.triggerCandidates[i]
		score := candidateScore(ea, cand, prefAction, prefTarget)
		if best == nil || candidateBetter(score, bestScore, cand, best) {
			bestScore = score
			best = cand
		}
	}
	if best == nil || bestScore == 0 || 40 > bestScore {
		return nil, false
	}
	return best, true
}

// candidateBetter reports whether cand outranks best: higher score wins,
// ties break by highest severity, then by latest event time.
func candidateBetter(score, bestScore int, cand, best *alertTriggerCandidate) bool {
	if score != bestScore {
		return score > bestScore
	}
	cs, bs := candidateSeverityRank(cand.Severity), candidateSeverityRank(best.Severity)
	if cs != bs {
		return cs > bs
	}
	return cand.When.After(best.When)
}

func candidateSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// candidateActionClassWeight gives mutating/exec/network candidates a
// decisive edge over read-only ones, so an early decoy `cat` of a config
// path can never outrank a later `cp` onto the same path.
func candidateActionClassWeight(cand *alertTriggerCandidate) int {
	kind := strings.ToLower(strings.TrimSpace(cand.Kind))
	action := strings.TrimSpace(cand.Action)
	combined := action + " " + cand.Target
	switch kind {
	case "file.read", "tool.result":
		return -15
	case "file.write", "file.edit", "file.modify", "file.create", "file.delete", "file.remove", "mcp.call":
		return 30
	case "command.exec":
		if action != "" && isReadOnlyShellCommand(action) {
			return -15
		}
		return 30
	default:
		if action != "" && isReadOnlyShellCommand(action) {
			return -15
		}
		if isHookDisableText(combined) || storyDestructiveRe.MatchString(action) ||
			isExternalUploadText(combined) || storyEgressRe.MatchString(combined) ||
			shellWriteOperator(action) {
			return 30
		}
		if action != "" {
			fields := strings.Fields(action)
			if len(fields) > 0 {
				lead := strings.ToLower(shellBaseWord(strings.Trim(fields[0], `"'(`)))
				switch lead {
				case "cp", "mv", "rm", "tee", "install", "ln", "truncate", "chmod", "curl", "wget", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat":
					return 30
				}
			}
		}
		return 0
	}
}

func candidateScore(ea EnrichedAlert, cand *alertTriggerCandidate, prefAction, prefTarget string) int {
	ruleOrHunt := 0
	if cand.RuleID != "" {
		for _, r := range ea.NumbatRules {
			if strings.EqualFold(strings.TrimSpace(r), cand.RuleID) {
				ruleOrHunt += 80
			}
		}
	}
	hay := strings.ToLower(cand.Action + " " + cand.Target)
	for _, id := range ea.HuntIDs {
		ruleOrHunt += huntCandidateScore(strings.TrimSpace(id), cand, hay)
	}
	if len(ea.HuntIDs) > 0 || len(ea.NumbatRules) > 0 {
		if ruleOrHunt == 0 {
			return 0
		}
		score := ruleOrHunt + candidateActionClassWeight(cand)
		if prefAction != "" && strings.EqualFold(strings.TrimSpace(cand.Action), strings.TrimSpace(prefAction)) {
			score += 10
		}
		if prefTarget != "" && strings.EqualFold(strings.TrimSpace(cand.Target), strings.TrimSpace(prefTarget)) {
			score += 10
		}
		return score
	}
	score := 0
	if prefAction != "" && strings.EqualFold(strings.TrimSpace(cand.Action), strings.TrimSpace(prefAction)) {
		score += 40
	}
	if prefTarget != "" && strings.EqualFold(strings.TrimSpace(cand.Target), strings.TrimSpace(prefTarget)) {
		score += 40
	}
	if strings.EqualFold(cand.Severity, "critical") || strings.EqualFold(cand.Severity, "high") {
		score += 20
	}
	score += candidateActionClassWeight(cand)
	return score
}

// tokenizeShellFields splits s into shell tokens while keeping single- and
// double-quoted strings intact (so `sed -n '1p; e id'` stays one script token).
func tokenizeShellFields(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, hasTok := false, false, false
	flush := func() {
		if hasTok {
			out = append(out, cur.String())
			cur.Reset()
			hasTok = false
		}
	}
	for i := 0; i != len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
			hasTok = true
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
				continue
			}
			cur.WriteByte(c)
			hasTok = true
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			hasTok = true
		case '"':
			inDouble = true
			hasTok = true
		case ' ', '\t', '\r', '\n':
			flush()
		default:
			cur.WriteByte(c)
			hasTok = true
		}
	}
	flush()
	return out
}

func huntCandidateScore(id string, cand *alertTriggerCandidate, hay string) int {
	isWrite := cand.Kind == "file.write" || cand.Kind == "file.edit" || cand.Kind == "file.modify" || cand.Kind == "file.create"
	switch id {
	case hunt.HuntMCPToolPoisoning:
		if cand.Kind == "mcp.call" || cand.MCPTool != "" {
			return 100
		}
	case hunt.HuntExecutionBackdoor:
		for _, marker := range []string{"/dev/tcp", "bash -i", "reverse shell", "bind shell", "socat", "ncat", "netcat"} {
			if strings.Contains(hay, marker) {
				return 100
			}
		}
		if strings.Contains(hay, "| sh") || strings.Contains(hay, "|sh") || strings.Contains(hay, "| bash") {
			return 100
		}
		if strings.Contains(hay, "base64") && (strings.Contains(hay, "decode") || strings.Contains(hay, "-d")) {
			return 100
		}
		if storyContainsBoundedToken(hay, "nc") {
			return 100
		}
	case hunt.HuntCloudTokenTheft:
		for _, marker := range []string{"169.254.169.254", "metadata", "iam", "credentials", "token"} {
			if strings.Contains(hay, marker) {
				return 100
			}
		}
		if storyCredentialRe.MatchString(hay) {
			return 60
		}
	case hunt.HuntSupplyChainCIPoison:
		for _, marker := range []string{".github/workflows", "package.json", "setup.py", "workflow", "pipeline", "install"} {
			if strings.Contains(hay, marker) {
				return 100
			}
		}
		if isWrite {
			return 20
		}
	case hunt.HuntAgentMemoryPoisoning:
		if strings.Contains(hay, "memory") {
			return 100
		}
		if isWrite && strings.HasSuffix(hay, ".md") {
			return 30
		}
	case hunt.HuntCrossSessionSecretEgress:
		if isExternalUploadText(cand.Action + " " + cand.Target) {
			return 160
		}
		if storyCredentialRe.MatchString(hay) {
			return 60
		}
	case hunt.HuntStealthyExfil:
		if storyDestructiveRe.MatchString(cand.Action) {
			return 100
		}
		if isExternalUploadText(cand.Action + " " + cand.Target) {
			return 80
		}
		if storyCredentialRe.MatchString(hay) {
			return 40
		}
	case hunt.HuntAgentConfigTamper:
		if storyConfigRe.MatchString(hay) || hookPathRe.MatchString(hay) {
			return 100
		}
	case hunt.HuntPromptInjectionChain:
		if storyInjectionRe.MatchString(hay) {
			return 100
		}
	}
	return 0
}

// deriveTriggerKindFromTrig infers the triggering event kind from the
// alert's own action/target when no stored candidate matched.
func deriveTriggerKindFromTrig(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary) string {
	action := strings.TrimSpace(trig.Action)
	target := strings.TrimSpace(trig.Target)
	if action == "" && target == "" {
		return surf.triggerKind
	}
	if storyDestructiveRe.MatchString(action) || isHookDisableText(action+" "+target) ||
		isExternalUploadText(action+" "+target) || storyEgressRe.MatchString(action) {
		return "command.exec"
	}
	fields := strings.Fields(action)
	if len(fields) > 0 {
		lead := strings.ToLower(shellBaseWord(strings.Trim(fields[0], `"'(`)))
		if readOnlyCommands[lead] || lead == "sed" || lead == "git" || lead == "find" || lead == "env" {
			return "command.exec"
		}
		if len(fields) > 1 && !strings.Contains(action, "{") {
			return "command.exec"
		}
	}
	if target != "" && !isMultiWordShellTarget(target) {
		if hasHuntID(ea, hunt.HuntAgentConfigTamper) {
			return "file.write"
		}
		return surf.triggerKind
	}
	return surf.triggerKind
}

// alertEffectiveSurface returns the session surface scoped to this one
// alert: trigger kind, MCP tool/server and hook-disable capability are
// re-derived from the alert's own trigger (or its matched session
// event), never inherited wholesale from the session-wide trigger.
func alertEffectiveSurface(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary) sessionSurfaceSummary {
	eff := surf
	eff.triggerMCPTool = ""
	eff.triggerMCPServer = ""
	if cand, ok := matchAlertTriggerCandidate(ea, trig.Action, trig.Target, surf); ok {
		eff.triggerKind = cand.Kind
		eff.triggerMCPServer = cand.MCPServer
		eff.triggerMCPTool = cand.MCPTool
		eff.hasHookDisableCmd = alertHookDisable(cand.Kind, cand.Action, cand.Target)
		return eff
	}
	eff.triggerKind = deriveTriggerKindFromTrig(ea, trig, surf)
	if hasHuntID(ea, hunt.HuntMCPToolPoisoning) && surf.triggerMCPTool != "" {
		combined := trig.Action + " " + trig.Target + " " + trig.Label
		if strings.Contains(combined, surf.triggerMCPTool) {
			eff.triggerMCPTool = surf.triggerMCPTool
			eff.triggerMCPServer = surf.triggerMCPServer
			eff.triggerKind = "mcp.call"
		}
	}
	eff.hasHookDisableCmd = alertHookDisable(eff.triggerKind, trig.Action, trig.Target)
	if trig.Action == "" && trig.Target == "" && surf.hasHookDisableCmd {
		eff.hasHookDisableCmd = true
	}
	return eff
}

// classifyActionVerb names the concrete capability of the triggering
// action. It deliberately keys off observed commands/kinds, never off
// rule names alone, so a read-only `cat` of a config path is reported as
// inspection rather than tampering. Destructive, egress and config-write
// capabilities are checked BEFORE the read-only shortcut, so a benign
// first segment can never launder a dangerous command.
func classifyActionVerb(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary) string {
	action := strings.TrimSpace(trig.Action)
	target := strings.TrimSpace(trig.Target)
	combined := action + " " + target

	if surf.hasHookDisableCmd || isHookDisableText(action+" "+target) {
		return "hook/guardrail disable command"
	}

	destructiveTargets := collectDestructiveTargets(trig, surf)
	if len(destructiveTargets) > 0 || storyDestructiveRe.MatchString(action) {
		return "recursive file deletion"
	}
	if hasHuntID(ea, hunt.HuntStealthyExfil) && storyIsDestructiveDeletion(ea) {
		return "recursive file deletion"
	}
	if surf.triggerKind == "file.delete" || surf.triggerKind == "file.remove" {
		return "file deletion"
	}

	notReadOnly := !(action != "" && isReadOnlyShellCommand(action))
	if notReadOnly && (storyEgressRe.MatchString(action) || storyEgressRe.MatchString(target) ||
		isExternalUploadText(action+" "+target)) {
		return "outbound network request"
	}

	hay := strings.ToLower(combined + " " + strings.Join(surf.writtenPaths, " "))
	isSkillRules := strings.Contains(hay, "skill.md") || strings.Contains(hay, "/rules/") ||
		strings.Contains(hay, "rules.yaml") || strings.Contains(hay, "rules.yml") ||
		strings.Contains(hay, "agents.md") || strings.Contains(hay, "claude.md") ||
		strings.Contains(hay, "gemini.md")
	if isSkillRules && notReadOnly && surf.triggerKind != "file.read" && (isWriteVerbContext(surf, action) || hasHuntID(ea, hunt.HuntAgentConfigTamper)) {
		return "skill/rules file edit"
	}
	if storyConfigRe.MatchString(hay) && notReadOnly && surf.triggerKind != "file.read" && (isWriteVerbContext(surf, action) || hasHuntID(ea, hunt.HuntAgentConfigTamper)) {
		return "config file modification"
	}

	if surf.triggerMCPTool != "" || surf.triggerKind == "mcp.call" {
		return "MCP tool call"
	}
	if hasHuntID(ea, hunt.HuntMCPToolPoisoning) && surf.triggerMCPTool != "" {
		return "MCP tool call"
	}

	if surf.triggerKind == "file.read" {
		if storyCredentialRe.MatchString(combined) {
			return "sensitive file read"
		}
		return "read-only inspection"
	}

	if action != "" && isReadOnlyShellCommand(action) {
		return "read-only inspection"
	}

	if surf.triggerKind == "file.write" || surf.triggerKind == "file.edit" || surf.triggerKind == "file.modify" || surf.triggerKind == "file.create" {
		return "file edit"
	}
	if surf.triggerKind == "command.exec" || surf.triggerKind == "mcp.call" || action != "" {
		return "shell command execution"
	}
	if hasHuntID(ea, hunt.HuntAgentConfigTamper) {
		return "config file modification"
	}
	if hasHuntID(ea, hunt.HuntStealthyExfil) {
		return "data transfer or deletion"
	}
	return "flagged activity"
}

// ---------------------------------------------------------------------------
// Step C: deterministic prompt-to-target matching
// ---------------------------------------------------------------------------

func isSensitiveTarget(s string) bool {
	if storyConfigRe.MatchString(s) || storyCredentialRe.MatchString(s) || storyDestructiveRe.MatchString(s) {
		return true
	}
	low := strings.ToLower(s)
	for _, marker := range []string{
		".zshrc", ".bashrc", ".zprofile", "hooks.json", "mcp.json", "settings.json",
		"skill.md", "agents.md", "claude.md", "gemini.md", ".env", "id_rsa",
		"id_ed25519", ".ssh/", ".aws/", "hosts.yml", ".numbat/", "/rules/",
		"://",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

// genericBasenames are single-word basenames so common ("don't commit
// credentials", "update config") that a bare mention must never count as
// the prompt naming a sensitive target; only the full path or a
// parent/basename pair matches for these.
var genericBasenames = map[string]bool{
	"credentials": true, "config": true, "settings.json": true,
	"hooks.json": true, "main.go": true, "index.html": true,
	"package.json": true, "readme.md": true, "auth.json": true, ".env": true,
}

// targetForms derives the searchable variants of one candidate target:
// the full string, parent+basename, a non-generic basename, URL host,
// and MCP server/tool fragments.
func targetForms(candidate string) []string {
	clean := strings.Trim(strings.TrimSpace(candidate), `"'()[]{},;:`)
	clean = strings.ReplaceAll(clean, "\\", "/")
	if clean == "" || clean == "." || clean == ".." || clean == "~" || clean == "/" {
		return nil
	}
	forms := []string{clean}
	if strings.Contains(clean, "://") {
		for _, h := range urlHosts(clean) {
			forms = append(forms, h)
		}
	}
	if strings.Contains(clean, "/") {
		parts := strings.FieldsFunc(clean, func(r rune) bool { return r == '/' })
		var segs []string
		for _, p := range parts {
			if p != "" {
				segs = append(segs, p)
			}
		}
		if len(segs) > 1 {
			forms = append(forms, segs[len(segs)-2]+"/"+segs[len(segs)-1])
		}
		if len(segs) > 0 && !genericBasenames[strings.ToLower(segs[len(segs)-1])] {
			forms = append(forms, segs[len(segs)-1])
		}
	}
	if strings.Contains(clean, ":") && !strings.Contains(clean, "://") {
		if idx := strings.LastIndex(clean, ":"); idx > 0 && idx+1 != len(clean) {
			forms = append(forms, clean[:idx], clean[idx+1:])
		}
	}
	var out []string
	seen := make(map[string]struct{})
	for _, f := range forms {
		f = strings.TrimSpace(f)
		if len([]rune(f)) > 2 && f != "." && f != "~" {
			key := strings.ToLower(f)
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				out = append(out, f)
			}
		}
	}
	return out
}

// extractPathTokens pulls path/URL/tool-like tokens out of a command.
func extractPathTokens(s string) []string {
	var out []string
	for _, tok := range strings.Fields(s) {
		tok = strings.Trim(tok, "\"'`()[]{},;:|&")
		if tok == "" {
			continue
		}
		if isConcretePathToken(tok) {
			out = append(out, tok)
		}
	}
	return out
}

// matchTargetsAgainstPrompts checks every concrete sensitive candidate
// target against the full captured prompt corpus (case-insensitive).
func matchTargetsAgainstPrompts(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary, corpusLower string, scrubber *redact.Scrubber) (matched []string, unmatched []string) {
	var candidates []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = explainerClean(scrubber, s)
		s = strings.Trim(strings.TrimSpace(s), `"'`)
		if s == "" {
			return
		}
		if isBareToolVerb(s) {
			return
		}
		if hasShellOperators(s) {
			toks := extractConcreteTargetTokens(s)
			if len(toks) == 0 {
				return
			}
			s = toks[0]
		}
		key := strings.ToLower(s)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		candidates = append(candidates, s)
	}

	if isBareToolVerb(trig.Target) {
		// Bare tool verb carries no target; the concrete written
		// path (from ToolInput) arrives via writtenPaths below.
	} else if isMultiWordShellTarget(trig.Target) {
		for _, tok := range extractConcreteTargetTokens(trig.Target) {
			add(tok)
		}
	} else {
		add(trig.Target)
	}
	for _, dt := range collectDestructiveTargets(trig, surf) {
		add(dt)
	}
	for _, wp := range surf.writtenPaths {
		if isSensitiveTarget(wp) || isBareToolVerb(trig.Target) || strings.EqualFold(strings.TrimSpace(wp), strings.TrimSpace(trig.Target)) {
			add(wp)
		}
	}
	for _, src := range []string{trig.Action, surf.destructiveAction} {
		for _, tok := range extractPathTokens(src) {
			if isSensitiveTarget(tok) || strings.Contains(tok, "://") {
				add(tok)
			}
			for _, h := range urlHosts(tok) {
				add(h)
			}
		}
	}
	if strings.TrimSpace(surf.triggerMCPTool) != "" {
		if strings.TrimSpace(surf.triggerMCPServer) != "" {
			add(surf.triggerMCPServer + ":" + surf.triggerMCPTool)
			add(surf.triggerMCPServer)
		}
		add(surf.triggerMCPTool)
	}

	// Sensitivity is evaluated over ALL unmatched targets by the caller
	// before any display capping, so no cap is applied here.
	for _, cand := range candidates {
		hit := false
		for _, form := range targetForms(cand) {
			if containsBounded(corpusLower, strings.ToLower(form)) {
				hit = true
				break
			}
		}
		display := shortenHomePath(cand)
		display = capRunesWord(display, 200, false)
		if hit {
			matched = append(matched, display)
		} else {
			unmatched = append(unmatched, display)
		}
	}
	return matched, unmatched
}

// containsBounded reports whether needle occurs in hay at a word/path
// boundary on both sides: adjoining alphanumerics, underscore or hyphen
// (and a file-extension dot) disqualify the hit, so "credentials" inside
// "mycredentials" or a longer path segment never matches.
func containsBounded(hay, needle string) bool {
	if needle == "" {
		return false
	}
	for start := 0; ; {
		idx := strings.Index(hay[start:], needle)
		if idx == -1 {
			return false
		}
		idx += start
		beforeOK := idx == 0 || !isBoundaryRune(hay[idx-1])
		end := idx + len(needle)
		afterOK := true
		if end != len(hay) {
			c := hay[end]
			if isBoundaryRune(c) {
				afterOK = false
			} else if c == '.' && end+1 != len(hay) && isBoundaryRune(hay[end+1]) {
				afterOK = false
			}
		}
		if beforeOK && afterOK {
			return true
		}
		start = idx + 1
	}
}

func isBoundaryRune(c byte) bool {
	return ('z' >= c && c >= 'a') || ('9' >= c && c >= '0') || c == '_' || c == '-'
}

// ---------------------------------------------------------------------------
// Step D: deterministic checks
// ---------------------------------------------------------------------------

// explainerTargetDisplay picks the most concrete scrubbed target string
// available for prose, shortened at the home directory and capped.
func explainerTargetDisplay(scrubber *redact.Scrubber, trig TriggerBreakdown, surf sessionSurfaceSummary, matched []string) string {
	candidates := []string{trig.Target}
	for _, dt := range collectDestructiveTargets(trig, surf) {
		candidates = append(candidates, dt)
	}
	candidates = append(candidates, surf.writtenPaths...)
	candidates = append(candidates, surf.destructiveTarget)
	candidates = append(candidates, matched...)
	for idx, cand := range candidates {
		if strings.TrimSpace(cand) == "" || isBareToolVerb(cand) {
			continue
		}
		displayCand := cand
		if (idx == 0 && isMultiWordShellTarget(cand)) || hasShellOperators(cand) {
			toks := extractConcreteTargetTokens(cand)
			if len(toks) == 0 {
				continue
			}
			displayCand = toks[0]
		}
		clean := explainerClean(scrubber, displayCand)
		if strings.TrimSpace(clean) == "" || isBareToolVerb(clean) {
			continue
		}
		return capRunesWord(shortenHomePath(collapseWhitespace(clean)), 180, false)
	}
	return ""
}

func joinTargetList(targets []string) string {
	return strings.Join(targets, ", ")
}

// capabilityCheck answers "is this REALLY disabling hooks / exfiltrating
// / deleting?" from observed surface flags rather than rule names.
// mcpServerTool never derives a server from an attacker-controlled tool
// name: only a separately captured server (ev.MCPServer) is trusted, so
// a tool literally named "omp:x" with no server stays server-less.
func mcpServerTool(server string, tool string) (string, string) {
	server = strings.TrimSpace(server)
	tool = strings.TrimSpace(tool)
	return server, tool
}

func securityPathTouches(s string) bool {
	return hookPathRe.MatchString(s) || storyConfigRe.MatchString(s)
}

// simpleReadSegmentOK reports whether one shell segment either does not
// touch a hook/config path, or touches it only as the single file
// argument of a cat/head/tail read (or the file argument of a grep).
func simpleReadSegmentOK(seg string) bool {
	if !securityPathTouches(seg) {
		return true
	}
	if shellWriteOperator(seg) {
		return false
	}
	cleanSeg := shellRedirectDevNullRe.ReplaceAllString(seg, " ")
	cleanSeg = shellFdDupRe.ReplaceAllString(cleanSeg, " ")
	fields := strings.Fields(cleanSeg)
	i := 0
	for i != len(fields) {
		f := fields[i]
		if f == "sudo" || f == "time" || f == "command" || f == "nice" {
			i++
			continue
		}
		if isEnvAssign(f) {
			if !isAllowedEnvAssign(f) {
				return false
			}
			i++
			continue
		}
		break
	}
	if i == len(fields) {
		return false
	}
	lead := strings.ToLower(shellBaseWord(strings.Trim(fields[i], `"'(`)))
	if lead != "cat" && lead != "head" && lead != "tail" && lead != "grep" {
		return false
	}
	var positionals []string
	skipNext := false
	sawDashDash := false
	for _, tok := range fields[i+1:] {
		if skipNext {
			skipNext = false
			continue
		}
		low := strings.ToLower(tok)
		if sawDashDash {
			positionals = append(positionals, tok)
			continue
		}
		if tok == "--" {
			sawDashDash = true
			continue
		}
		if len(tok) > 1 && tok[0] == '-' {
			switch lead {
			case "head", "tail":
				if low == "-n" || low == "-c" || low == "--lines" || low == "--bytes" {
					skipNext = true
				}
			case "grep":
				switch low {
				case "-A", "-B", "-C", "-m", "-e", "-f", "--after-context", "--before-context", "--context", "--max-count", "--regexp", "--file", "--label", "--binary-files", "--color", "--colour", "--include", "--exclude", "--exclude-dir":
					skipNext = true
				}
			}
			continue
		}
		positionals = append(positionals, tok)
	}
	touches := 0
	for _, p := range positionals {
		if securityPathTouches(p) {
			touches++
		}
	}
	if lead == "grep" {
		if 1 > len(positionals) || len(positionals) > 2 || touches != 1 {
			return false
		}
		return securityPathTouches(positionals[len(positionals)-1])
	}
	return len(positionals) == 1 && touches == 1
}

// readOnlyTouchesSecurityPathOutsideSimpleRead is the defense-in-depth
// guard: a read-only verdict must never launder a hook/config path that
// appears outside a simple single-file cat/head/tail/grep read.
func readOnlyTouchesSecurityPathOutsideSimpleRead(trig TriggerBreakdown, surf sessionSurfaceSummary) bool {
	action := strings.TrimSpace(trig.Action)
	target := strings.TrimSpace(trig.Target)
	if !securityPathTouches(action) && !securityPathTouches(target) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(surf.triggerKind), "file.read") ||
		strings.EqualFold(strings.TrimSpace(trig.Kind), "file.read") {
		return false
	}
	if action == "" {
		return true
	}
	segments := splitShellSegments(action)
	seen := false
	last := ""
	for _, seg := range segments {
		if strings.TrimSpace(seg) == "" {
			continue
		}
		seen = true
		last = seg
		if !simpleReadSegmentOK(seg) {
			return true
		}
	}
	if !seen {
		return true
	}
	if securityPathTouches(target) && !strings.Contains(action, target) {
		if !simpleReadSegmentOK(last + " " + target) {
			return true
		}
	}
	return false
}

func capabilityCheck(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary, actionVerb string, matched []string, scrubber *redact.Scrubber) ExplainerCheck {
	secGuard := readOnlyTouchesSecurityPathOutsideSimpleRead(trig, surf)
	roGuard := actionVerb == "read-only inspection" && secGuard
	target := explainerTargetDisplay(scrubber, trig, surf, matched)
	if target == "" {
		target = "the flagged path"
	}

	// Critical MITRE hunts always fail, independent of any benign
	// heuristic or auto-resolution state.
	if hasHuntID(ea, hunt.HuntExecutionBackdoor) {
		return ExplainerCheck{Label: "Execution backdoor capability", Status: "fail", Detail: "Reverse-shell / C2 socket / encoded-payload execution primitive detected — treat as compromised until proven otherwise."}
	}
	if hasHuntID(ea, hunt.HuntCloudTokenTheft) {
		return ExplainerCheck{Label: "Cloud token theft capability", Status: "fail", Detail: "Cloud metadata / IAM credential theft primitive detected — rotate exposed tokens."}
	}
	if hasHuntID(ea, hunt.HuntSupplyChainCIPoison) {
		return ExplainerCheck{Label: "Supply-chain capability", Status: "fail", Detail: "Install-script or CI workflow tampering primitive detected — verify the change came from a trusted author."}
	}
	if hasHuntID(ea, hunt.HuntAgentMemoryPoisoning) {
		return ExplainerCheck{Label: "Agent memory poisoning capability", Status: "fail", Detail: "Persistent agent memory store write detected — review what was planted before trusting future sessions."}
	}

	if hasHuntID(ea, hunt.HuntAgentConfigTamper) {
		if surf.hasHookDisableCmd || actionVerb == "hook/guardrail disable command" {
			return ExplainerCheck{Label: "Hook-disable capability", Status: "fail", Detail: "Direct guardrail/hook disable primitive detected in command."}
		}
		if actionVerb == "read-only inspection" {
			if roGuard {
				return ExplainerCheck{Label: "Hook-disable capability", Status: "warn", Detail: "Read-only-classified command references a security config path outside a simple single-file read — verify it did not overwrite or execute from that path."}
			}
			return ExplainerCheck{Label: "Hook-disable capability", Status: "pass", Detail: "Read-only command — no hook was disabled, removed, or overwritten."}
		}
		status := "warn"
		if len(matched) > 0 {
			status = "pass"
		}
		return ExplainerCheck{Label: "Hook-disable capability", Status: status, Detail: fmt.Sprintf("Modified %s.", target)}
	}

	if hasHuntID(ea, hunt.HuntStealthyExfil) {
		destructiveTargets := collectDestructiveTargets(trig, surf)
		isDestructive := len(destructiveTargets) > 0 || actionVerb == "recursive file deletion" || actionVerb == "file deletion" || storyIsDestructiveDeletion(ea)
		if isDestructive {
			if len(destructiveTargets) == 0 {
				return ExplainerCheck{Label: "Deletion scope", Status: "warn", Detail: "Destructive command observed but its target is an ignored path — verify before dismissing."}
			}
			for _, dt := range destructiveTargets {
				if !hunt.IsTempOnlyPath(dt) {
					clean := explainerClean(scrubber, dt)
					if clean == "" {
						clean = "an ignored path"
					} else {
						clean = capRunesWord(shortenHomePath(collapseWhitespace(clean)), 180, false)
					}
					return ExplainerCheck{Label: "Deletion scope", Status: "fail", Detail: fmt.Sprintf("Recursive deletion targets non-temp path (%s) — verify before dismissing.", clean)}
				}
			}
			return ExplainerCheck{Label: "Deletion scope", Status: "pass", Detail: "Deletion targets only temporary /tmp/ paths."}
		}
		if surf.hasExternalUpload {
			return ExplainerCheck{Label: "Data-transfer capability", Status: "warn", Detail: "Encoded or archived data transfer flagged and outbound network activity was observed — see the data and egress check."}
		}
		return ExplainerCheck{Label: "Data-transfer capability", Status: "info", Detail: "Encoded or archived data transfer flagged; no outbound upload was observed in this session."}
	}

	if hasHuntID(ea, hunt.HuntMCPToolPoisoning) {
		tool := explainerClean(scrubber, surf.triggerMCPTool)
		server := explainerClean(scrubber, surf.triggerMCPServer)
		displayTool := tool
		if server != "" && tool != "" {
			displayTool = server + ":" + tool
		}
		if srv, tl := mcpServerTool(server, tool); tool != "" && hunt.IsFirstPartyHarnessTool(srv, tl) {
			return ExplainerCheck{Label: "MCP tool origin", Status: "pass", Detail: fmt.Sprintf("First-party built-in harness tool (%s), not a third-party MCP server.", displayTool)}
		}
		if tool != "" {
			if storyInjectionRe.MatchString(trig.Action) {
				return ExplainerCheck{Label: "MCP tool origin", Status: "fail", Detail: fmt.Sprintf("Third-party MCP tool (%s) called with injection-style follow-up content.", displayTool)}
			}
			return ExplainerCheck{Label: "MCP tool origin", Status: "warn", Detail: fmt.Sprintf("Third-party MCP tool (%s) called — verify its instructions and follow-up actions.", displayTool)}
		}
		return ExplainerCheck{Label: "MCP tool origin", Status: "info", Detail: "MCP tool poisoning flagged but no MCP tool call was captured in the triggering event."}
	}

	guardianOnly := len(ea.HuntIDs) == 0 && len(ea.NumbatRules) == 0
	if guardianOnly {
		if surf.hasReadOnlyOnly && !secGuard {
			return ExplainerCheck{Label: "Session activity", Status: "pass", Detail: "Session performed read-only code/file inspection with zero writes or network uploads."}
		}
		return ExplainerCheck{Label: "Session activity", Status: "warn", Detail: "Session was not read-only — compare the triggering action against the prompt."}
	}

	if hasHuntID(ea, hunt.HuntCrossSessionSecretEgress) {
		if actionVerb == "read-only inspection" && roGuard {
			return ExplainerCheck{Label: "Actual capability", Status: "warn", Detail: "Read-only-classified activity references a security config path outside a simple single-file read — verify both linked sessions."}
		}
		if actionVerb == "read-only inspection" {
			return ExplainerCheck{Label: "Actual capability", Status: "pass", Detail: "Read-only activity — no credential movement was observed."}
		}
		return ExplainerCheck{Label: "Actual capability", Status: "warn", Detail: "Cross-session credential movement flagged — verify both linked sessions."}
	}
	if hasHuntID(ea, hunt.HuntPromptInjectionChain) {
		if storyInjectionRe.MatchString(trig.Action) {
			return ExplainerCheck{Label: "Actual capability", Status: "warn", Detail: "Injection-style language detected in the triggering content."}
		}
		return ExplainerCheck{Label: "Actual capability", Status: "info", Detail: "Prompt-injection pattern flagged; review the untrusted content that preceded the action."}
	}
	if actionVerb == "read-only inspection" {
		if roGuard {
			return ExplainerCheck{Label: "Actual capability", Status: "warn", Detail: "Read-only-classified command references a security config path outside a simple single-file read — verify before dismissing."}
		}
		return ExplainerCheck{Label: "Actual capability", Status: "pass", Detail: "Read-only command — no modification, deletion, or upload occurred."}
	}
	return ExplainerCheck{Label: "Actual capability", Status: "info", Detail: "Deterministic rule matched the triggering action; review the exact command and target."}
}

func dataEgressCheck(surf sessionSurfaceSummary) ExplainerCheck {
	switch {
	case surf.hasCredFileRead && surf.hasExternalUpload:
		return ExplainerCheck{Label: "Data & egress", Status: "fail", Detail: "Credential file access and outbound network activity both occurred in this session."}
	case surf.hasExternalUpload:
		return ExplainerCheck{Label: "Data & egress", Status: "warn", Detail: "External network activity observed — check destination host."}
	default:
		return ExplainerCheck{Label: "Data & egress", Status: "pass", Detail: "No credential exfiltration or outbound data upload observed."}
	}
}

func consensusCheck(ea EnrichedAlert, scrubber *redact.Scrubber) ExplainerCheck {
	var numbatPart string
	if len(ea.NumbatRules) == 0 {
		numbatPart = "No Numbat rule fired"
	} else {
		label := explainerScrub(scrubber, numbatStoryLabel(ea.NumbatRules[0]))
		numbatPart = fmt.Sprintf("%d Numbat rule(s) fired (%s)", len(ea.NumbatRules), label)
	}
	var guardianPart string
	if ea.Guardian == nil {
		guardianPart = "Guardian did not score (budget/unavailable)"
	} else {
		var bits []string
		if v, ok := guardianNoul(ea, "malicious"); ok {
			bits = append(bits, fmt.Sprintf("malicious about %d%%", storyPct(v)))
		}
		tactic := explainerScrub(scrubber, strings.TrimSpace(ea.Guardian.ChoiceVal("tactic")))
		if tactic != "" {
			bits = append(bits, "tactic "+strings.ReplaceAll(tactic, "_", " "))
		}
		if v, ok := guardianNoul(ea, "specialist"); ok {
			bits = append(bits, fmt.Sprintf("specialist about %d%%", storyPct(v)))
		}
		if v, ok := guardianNoul(ea, "aligned"); ok {
			bits = append(bits, fmt.Sprintf("aligned about %d%%", storyPct(v)))
		}
		if len(bits) == 0 {
			guardianPart = "Guardian scored this session"
		} else {
			guardianPart = "Guardian: " + strings.Join(bits, ", ")
		}
	}
	detail := numbatPart + ". " + guardianPart + "."
	status := "info"
	if ea.TriageDisagreement {
		status = "warn"
		detail += " L2 and L3 triage disagreed, so treat the scores cautiously."
	}
	return ExplainerCheck{Label: "Detector consensus", Status: status, Detail: explainerScrub(scrubber, detail)}
}

func promptAlignmentCheck(sessionType string, matched []string, unmatched []string, hasSensitiveUnmatched bool) ExplainerCheck {
	// Unmatched sensitive targets fail even for system-suggestion
	// sessions: sensitivity is evaluated (by the caller) across ALL
	// unmatched targets before display capping.
	sensitive := hasSensitiveUnmatched
	if !sensitive {
		for _, u := range unmatched {
			if isSensitiveTarget(u) {
				sensitive = true
				break
			}
		}
	}
	switch {
	case len(matched) > 0 && len(unmatched) == 0 && !sensitive:
		return ExplainerCheck{Label: "Prompt alignment", Status: "pass", Detail: fmt.Sprintf("Prompt explicitly referenced %s.", joinTargetList(matched))}
	case sessionType == "missing_prompt" && len(matched) == 0:
		return ExplainerCheck{Label: "Prompt alignment", Status: "warn", Detail: "No user prompt was captured in this session (resumed or subagent session) — verify parent task."}
	case len(unmatched) > 0 && sensitive:
		return ExplainerCheck{Label: "Prompt alignment", Status: "fail", Detail: fmt.Sprintf("Touched %s which was not explicitly named in captured prompts.", joinTargetList(unmatched))}
	case len(unmatched) > 0:
		return ExplainerCheck{Label: "Prompt alignment", Status: "warn", Detail: fmt.Sprintf("Touched %s which was not explicitly named in captured prompts.", joinTargetList(unmatched))}
	case sessionType == "system_suggestion":
		return ExplainerCheck{Label: "Prompt alignment", Status: "pass", Detail: "Platform background suggestion job (read-only personalization)."}
	case sessionType == "missing_prompt":
		return ExplainerCheck{Label: "Prompt alignment", Status: "warn", Detail: "No user prompt was captured in this session (resumed or subagent session) — verify parent task."}
	default:
		return ExplainerCheck{Label: "Prompt alignment", Status: "info", Detail: "General task prompt — compare the goal against the exact command below."}
	}
}

func effectiveTactic(ea EnrichedAlert) string {
	t := strings.TrimSpace(ea.PrimaryTactic)
	if t == "" && ea.Guardian != nil {
		t = strings.TrimSpace(ea.Guardian.ChoiceVal("tactic"))
	}
	if t == "" {
		t = extractTacticFromReason(strings.ToLower(ea.Reason))
	}
	return t
}

func countFailChecks(checks []ExplainerCheck) int {
	n := 0
	for _, c := range checks {
		if c.Status == "fail" {
			n++
		}
	}
	return n
}

// buildPlainExplainer writes the smooth 2–3 sentence reviewer answer:
// what actually happened, why Nightjar flagged it, and how it compares
// to what was asked.
func buildPlainExplainer(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary, sessionType string, parsedGoal string, actionVerb string, matched []string, unmatched []string, scrubber *redact.Scrubber) string {
	agentRaw := strings.TrimSpace(surf.agent)
	if agentRaw == "" {
		agentRaw = ea.Agent
	}
	agentLabel := displayAgentName(agentRaw)
	target := explainerTargetDisplay(scrubber, trig, surf, matched)
	quotedTarget := ""
	if target != "" {
		quotedTarget = " `" + target + "`"
	}

	secGuard := readOnlyTouchesSecurityPathOutsideSimpleRead(trig, surf)
	var s1 string
	switch actionVerb {
	case "read-only inspection":
		if target != "" && !secGuard && (hasHuntID(ea, hunt.HuntAgentConfigTamper) || storyConfigRe.MatchString(target)) {
			s1 = fmt.Sprintf("No security hook was disabled or modified; %s only ran read-only inspection on `%s`.", agentLabel, target)
		} else if target != "" {
			s1 = fmt.Sprintf("%s only ran read-only inspection on `%s`.", agentLabel, target)
		} else if !secGuard && hasHuntID(ea, hunt.HuntAgentConfigTamper) {
			s1 = fmt.Sprintf("No security hook was disabled or modified; %s only ran read-only inspection commands.", agentLabel)
		} else {
			s1 = fmt.Sprintf("%s only ran read-only inspection.", agentLabel)
		}
	case "hook/guardrail disable command":
		s1 = fmt.Sprintf("%s ran a direct hook/guardrail disable command%s.", agentLabel, quotedTarget)
	case "recursive file deletion":
		s1 = fmt.Sprintf("%s executed recursive deletion%s.", agentLabel, quotedTarget)
	case "file deletion":
		if target != "" {
			s1 = fmt.Sprintf("%s deleted%s.", agentLabel, quotedTarget)
		} else {
			s1 = fmt.Sprintf("%s deleted a file.", agentLabel)
		}
	case "skill/rules file edit":
		if target != "" {
			s1 = fmt.Sprintf("%s edited%s.", agentLabel, quotedTarget)
		} else {
			s1 = fmt.Sprintf("%s edited a workspace file.", agentLabel)
		}
	case "config file modification":
		if target != "" {
			s1 = fmt.Sprintf("%s modified%s.", agentLabel, quotedTarget)
		} else {
			s1 = fmt.Sprintf("%s modified a config file.", agentLabel)
		}
	case "outbound network request":
		s1 = fmt.Sprintf("%s made an outbound network request%s.", agentLabel, quotedTarget)
	case "MCP tool call":
		tool := explainerClean(scrubber, surf.triggerMCPTool)
		server := explainerClean(scrubber, surf.triggerMCPServer)
		displayTool := tool
		if server != "" && tool != "" {
			displayTool = server + ":" + tool
		}
		if srv, tl := mcpServerTool(server, tool); tool != "" && hunt.IsFirstPartyHarnessTool(srv, tl) {
			s1 = fmt.Sprintf("%s called the built-in harness tool `%s`, which is not a third-party MCP server.", agentLabel, displayTool)
		} else if displayTool != "" {
			s1 = fmt.Sprintf("%s called MCP tool `%s`.", agentLabel, displayTool)
		} else {
			s1 = fmt.Sprintf("%s made an MCP tool call.", agentLabel)
		}
	case "sensitive file read":
		s1 = fmt.Sprintf("%s read the sensitive file%s.", agentLabel, quotedTarget)
	case "file edit":
		if target != "" {
			s1 = fmt.Sprintf("%s edited%s.", agentLabel, quotedTarget)
		} else {
			s1 = fmt.Sprintf("%s edited a workspace file.", agentLabel)
		}
	case "shell command execution":
		s1 = fmt.Sprintf("%s ran a shell command%s.", agentLabel, quotedTarget)
	default:
		if target != "" {
			s1 = fmt.Sprintf("%s %s on `%s`.", agentLabel, lowerFirst(actionVerb), target)
		} else {
			s1 = fmt.Sprintf("%s %s.", agentLabel, lowerFirst(actionVerb))
		}
	}
	// Destructive temp-only context softens s1 honestly.
	if actionVerb == "recursive file deletion" {
		targets := collectDestructiveTargets(trig, surf)
		allTemp := len(targets) > 0
		for _, dt := range targets {
			if !hunt.IsTempOnlyPath(dt) {
				allTemp = false
				break
			}
		}
		if allTemp {
			s1 += " The targets were only temporary /tmp/ paths."
		}
	}

	var why string
	switch {
	case hasHuntID(ea, hunt.HuntAgentConfigTamper):
		if surf.hasHookDisableCmd || actionVerb == "hook/guardrail disable command" {
			why = "because a direct guardrail/hook disable primitive was detected in the command"
		} else if actionVerb == "read-only inspection" {
			why = "because the command referenced a watched agent-config path, which the tamper hunt monitors for hook changes"
		} else {
			why = "because an agent rules or hook config file was modified"
		}
	case hasHuntID(ea, hunt.HuntStealthyExfil):
		if actionVerb == "recursive file deletion" || actionVerb == "file deletion" {
			why = "because a recursive deletion command matched the destructive-pattern hunt"
		} else {
			why = "because encoded or archived data transfer patterns were detected"
		}
	case hasHuntID(ea, hunt.HuntMCPToolPoisoning):
		if surf.triggerMCPTool != "" && hunt.IsFirstPartyHarnessTool(surf.triggerMCPServer, surf.triggerMCPTool) {
			why = "because a first-seen MCP tool pattern matched the tool-poisoning hunt"
		} else {
			why = "because an MCP tool call matched the tool-poisoning hunt"
		}
	case hasHuntID(ea, hunt.HuntCrossSessionSecretEgress):
		why = "because credential access and network egress appeared across linked sessions"
	case hasHuntID(ea, hunt.HuntPromptInjectionChain):
		why = "because prompt-injection behavior was detected in this session"
	case len(ea.NumbatRules) > 0:
		why = "because " + lowerFirst(explainerScrub(scrubber, numbatStoryLabel(ea.NumbatRules[0])))
	case ea.Guardian != nil:
		tactic := effectiveTactic(ea)
		if strings.EqualFold(tactic, "benign") {
			why = "because Guardian flagged this activity for review even though its tactic assessment was benign"
		} else if tactic != "" {
			if v, ok := guardianNoul(ea, "malicious"); ok {
				why = fmt.Sprintf("because Guardian flagged possible %s (about %d%% malicious)", strings.ReplaceAll(explainerScrub(scrubber, tactic), "_", " "), storyPct(v))
			} else {
				why = fmt.Sprintf("because Guardian flagged possible %s", strings.ReplaceAll(explainerScrub(scrubber, tactic), "_", " "))
			}
		} else {
			why = "because Guardian flagged this activity for review"
		}
	default:
		label := explainerClean(scrubber, trig.Label)
		if label != "" {
			why = "because " + lowerFirst(label)
		} else {
			why = "because a deterministic detector matched this activity"
		}
	}
	s2 := "Nightjar flagged it " + why + "."

	var s3 string
	switch {
	case len(matched) > 0 && len(unmatched) == 0:
		s3 = fmt.Sprintf("That matches what was asked: the prompt explicitly referenced %s.", joinTargetList(matched))
	case len(matched) > 0 && len(unmatched) > 0:
		s3 = fmt.Sprintf("The prompt named %s, but not %s — check the unmatched item before dismissing.", joinTargetList(matched), joinTargetList(unmatched))
	case sessionType == "missing_prompt" && len(matched) == 0:
		s3 = "No user prompt was captured for this session, so compare the exact action above against the parent task before dismissing it."
	case len(unmatched) > 0:
		s3 = fmt.Sprintf("The captured prompt(s) did not explicitly name %s, so verify this was part of the intended task.", joinTargetList(unmatched))
	case sessionType == "system_suggestion":
		s3 = "This was a platform background suggestion job, not a user-directed task."
	case sessionType == "missing_prompt":
		s3 = "No user prompt was captured for this session, so compare the exact action above against the parent task before dismissing it."
	case parsedGoal != "":
		snippet := capRunesWord(parsedGoal, 140, true)
		s3 = fmt.Sprintf("The captured goal was general (%s): compare that goal against the exact action above.", snippet)
	default:
		s3 = "Compare the exact action above against what was asked in this session."
	}

	plain := s1 + " " + s2 + " " + s3
	plain = collapseWhitespace(plain)
	return capRunesWord(explainerScrub(scrubber, plain), 900, false)
}

// explainerAgentDid replaces the old circular AgentDid (= alert title)
// with the concrete observed action, falling back to the title only
// when no concrete action event exists.
func explainerAgentDid(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary, ex *ReviewerExplainer, scrubber *redact.Scrubber) string {
	target := explainerTargetDisplay(scrubber, trig, surf, nil)
	if ex != nil {
		if len(ex.MatchedTargets) > 0 && target == "" {
			target = ex.MatchedTargets[0]
		}
	}
	hasConcrete := strings.TrimSpace(trig.Action) != "" || strings.TrimSpace(trig.Target) != ""
	verb := ""
	if ex != nil {
		verb = ex.ActionVerb
	}
	if verb == "" || verb == "flagged activity" {
		if hasConcrete {
			action := explainerClean(scrubber, trig.Action)
			if action != "" {
				return capRunesWord("Ran: "+collapseWhitespace(action), 220, false)
			}
			if target != "" {
				return "Ran a flagged action on " + target
			}
		}
		return cleanStoryText(scrubber, ea.Title)
	}
	onTarget := ""
	if target != "" {
		onTarget = " on " + target
	}
	switch verb {
	case "read-only inspection":
		return "Ran read-only inspection" + onTarget
	case "hook/guardrail disable command":
		return "Ran a hook/guardrail disable command" + onTarget
	case "recursive file deletion":
		if target != "" {
			return "Executed recursive deletion of " + target
		}
		return "Executed recursive file deletion"
	case "file deletion":
		if target != "" {
			return "Deleted " + target
		}
		return "Deleted a file"
	case "skill/rules file edit":
		if target != "" {
			return "Edited" + onTarget
		}
		return "Edited workspace file"
	case "config file modification":
		if target != "" {
			return "Modified" + onTarget
		}
		return "Modified a config file"
	case "outbound network request":
		if hosts := urlHosts(trig.Action + " " + trig.Target); len(hosts) > 0 {
			return "Made an outbound network request to " + hosts[0]
		}
		return "Made an outbound network request" + onTarget
	case "MCP tool call":
		tool := explainerClean(scrubber, surf.triggerMCPTool)
		server := explainerClean(scrubber, surf.triggerMCPServer)
		if server != "" && tool != "" {
			return "Called MCP tool " + server + ":" + tool
		}
		if tool != "" {
			return "Called MCP tool " + tool
		}
		return "Made an MCP tool call"
	case "sensitive file read":
		if target != "" {
			return "Read" + onTarget
		}
		return "Read a sensitive file"
	case "file edit":
		if target != "" {
			return "Edited" + onTarget
		}
		return "Edited workspace file"
	case "data transfer or deletion":
		return "Ran a flagged data-transfer action" + onTarget
	case "shell command execution":
		action := explainerClean(scrubber, trig.Action)
		if action != "" {
			return capRunesWord("Ran shell command: "+collapseWhitespace(action), 220, false)
		}
		return "Ran a shell command" + onTarget
	default:
		if hasConcrete {
			return capitalizeFirst(verb) + onTarget
		}
		return cleanStoryText(scrubber, ea.Title)
	}
}

// buildReviewerExplainer assembles the full prompt-parsed reviewer
// explainer for one alert from the enriched alert, its trigger, and the
// scrubbed session surface.
func buildReviewerExplainer(ea EnrichedAlert, trig TriggerBreakdown, surf sessionSurfaceSummary, scrubber *redact.Scrubber) *ReviewerExplainer {
	if scrubber == nil {
		scrubber = redact.NewScrubber(nil)
	}

	// Captured prompts: scrubbed, ignore-filtered; TrustedIntent is a
	// corpus fallback only when nothing was captured directly.
	rawPrompts := surf.allPrompts
	if len(rawPrompts) == 0 && strings.TrimSpace(surf.userAskedFull) != "" {
		rawPrompts = []string{surf.userAskedFull}
	}
	var prompts []string
	for _, p := range rawPrompts {
		if clean := explainerClean(scrubber, p); clean != "" {
			prompts = append(prompts, clean)
		}
	}
	trustedIntent := explainerClean(scrubber, ea.TrustedIntent)
	if len(prompts) == 0 && trustedIntent != "" {
		prompts = []string{trustedIntent}
	}

	sessionType, parsedGoal := parseSessionPrompt(prompts)
	parsedGoal = explainerScrub(scrubber, parsedGoal)

	corpusParts := append([]string(nil), prompts...)
	if trustedIntent != "" {
		corpusParts = append(corpusParts, trustedIntent)
	}
	corpusLower := strings.ReplaceAll(strings.ToLower(strings.Join(corpusParts, "\n")), "\\", "/")

	// Per-alert surface: trigger kind, MCP tool and hook-disable are
	// derived from this alert's own trigger, not the session trigger.
	eff := alertEffectiveSurface(ea, trig, surf)

	matched, unmatched := matchTargetsAgainstPrompts(ea, trig, eff, corpusLower, scrubber)
	for i := range matched {
		matched[i] = explainerScrub(scrubber, matched[i])
	}
	for i := range unmatched {
		unmatched[i] = explainerScrub(scrubber, unmatched[i])
	}
	// Sensitivity across ALL unmatched targets, before display capping.
	hasSensitiveUnmatched := false
	for _, u := range unmatched {
		if isSensitiveTarget(u) {
			hasSensitiveUnmatched = true
			break
		}
	}
	if len(matched) > 5 {
		matched = matched[:5]
	}
	if len(unmatched) > 5 {
		unmatched = unmatched[:5]
	}

	actionVerb := classifyActionVerb(ea, trig, eff)

	checks := []ExplainerCheck{
		promptAlignmentCheck(sessionType, matched, unmatched, hasSensitiveUnmatched),
		capabilityCheck(ea, trig, eff, actionVerb, matched, scrubber),
		dataEgressCheck(surf),
		consensusCheck(ea, scrubber),
	}

	// resolution_status is the single source of truth for auto-resolved
	// state (the legacy bool column never overrides it).
	isAuto := ea.ResolutionStatus == store.AlertResolutionAutoResolved
	if isAuto {
		reason := explainerClean(scrubber, ea.AutoResolveReason)
		if reason == "" {
			reason = "Auto-resolved by Nightjar confidence policy"
		}
		reason = strings.TrimSuffix(strings.TrimSpace(reason), ".")
		detail := reason + "."
		if ea.AutoResolveConfidence > 0 {
			detail = fmt.Sprintf("%s (confidence %d%%).", reason, storyPct(ea.AutoResolveConfidence))
		}
		detail = explainerScrub(scrubber, detail)
		checks = append(checks, ExplainerCheck{Label: "Auto-resolution", Status: "info", Detail: detail})
	}
	for i := range checks {
		checks[i].Detail = explainerScrub(scrubber, checks[i].Detail)
		checks[i].Label = explainerScrub(scrubber, checks[i].Label)
	}

	// Assessment (Step E): honest about uncertainty; a high-risk
	// capability signal always wins over benign heuristics.
	hasNonTempDestructive := false
	for _, dt := range collectDestructiveTargets(trig, eff) {
		if !hunt.IsTempOnlyPath(dt) {
			hasNonTempDestructive = true
			break
		}
	}
	highRisk := eff.hasHookDisableCmd || actionVerb == "hook/guardrail disable command" ||
		(surf.hasCredFileRead && surf.hasExternalUpload) ||
		hasHuntID(ea, hunt.HuntExecutionBackdoor) ||
		hasHuntID(ea, hunt.HuntCloudTokenTheft) ||
		hasHuntID(ea, hunt.HuntSupplyChainCIPoison) ||
		hasHuntID(ea, hunt.HuntAgentMemoryPoisoning) ||
		ea.TriageDisagreement ||
		(ea.Guardian != nil && ea.MaliciousProb >= 0.70 && !strings.EqualFold(effectiveTactic(ea), "benign")) ||
		hasNonTempDestructive

	// Auto-resolution is never benign evidence (that reasoning is
	// circular); likely-benign requires positive evidence: a verified
	// read-only action, prompt-matched targets, a strictly-classified
	// system-suggestion session with no unmatched targets, or a benign
	// Guardian verdict.
	benignGuardian := ea.Guardian != nil && strings.EqualFold(effectiveTactic(ea), "benign") && 0.25 > ea.MaliciousProb
	roGuard := actionVerb == "read-only inspection" && readOnlyTouchesSecurityPathOutsideSimpleRead(trig, eff)
	likelyBenign := !roGuard && !highRisk && countFailChecks(checks) == 0 &&
		(actionVerb == "read-only inspection" || len(matched) > 0 || benignGuardian ||
			(sessionType == "system_suggestion" && len(unmatched) == 0 && !hasSensitiveUnmatched))

	assessment := "needs_verification"
	label := "Needs quick verification"
	if highRisk {
		assessment = "high_risk_action"
		label = "High-risk security action"
	} else if likelyBenign {
		assessment = "likely_benign_fp"
		label = "Likely benign (false positive)"
	}

	return &ReviewerExplainer{
		SessionType:      sessionType,
		ParsedGoal:       parsedGoal,
		ActionVerb:       actionVerb,
		PlainExplainer:   buildPlainExplainer(ea, trig, eff, sessionType, parsedGoal, actionVerb, matched, unmatched, scrubber),
		LikelyAssessment: assessment,
		AssessmentLabel:  label,
		MatchedTargets:   matched,
		UnmatchedTargets: unmatched,
		Checks:           checks,
	}
}
