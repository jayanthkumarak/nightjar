package hunt

import (
	"encoding/json"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// Phase 5 MITRE hunts: high-precision stateful behavioral detections mapped
// to MITRE ATT&CK + MITRE ATLAS (v2026). Every sub-detection is gated so
// read-only inspection (grep/rg/sed -n/git diff, via isReadOnlyInspectCmd)
// and well-known benign admin commands never fire.
const (
	HuntExecutionBackdoor    = "hunt.execution_backdoor"
	HuntCloudTokenTheft      = "hunt.cloud_token_theft"
	HuntSupplyChainCIPoison  = "hunt.supply_chain_ci_poison"
	HuntAgentMemoryPoisoning = "hunt.agent_memory_poisoning"
)

// combinedCmd returns the shell-command text hunt matchers should inspect
// for a command.exec event: the clean command string (never ToolInput JSON
// concatenated with Text) with pure static file-writer heredoc bodies
// stripped, so a YAML/markdown data payload written by a static file
// writer does not fire shell-execution matchers on its body text. See
// stripDataHeredocBodies: only cat/tee/printf/echo file-write heredocs
// with a redirect and no pipe are stripped; bash/python/node heredocs
// keep their bodies and still fire.
func combinedCmd(ev normalize.AgentEvent) string {
	return stripHiddenRunes(stripDataHeredocBodies(commandTextOf(ev)))
}

// ---------------------------------------------------------------------------
// Hunt 6: Execution backdoor family (reverse shells, obfuscated decode ->
// exec, native credential-store dumps, defense impairment, and privileged
// persistence backdoors). All critical deterministic floors.
// ---------------------------------------------------------------------------

var (
	reverseShellDevTCPRe     = regexp.MustCompile(`(?i)\b(?:bash|sh|zsh|dash)\b[^|;\n]{0,80}/dev/tcp/`)
	reverseShellNCRe         = regexp.MustCompile(`(?i)\bn(?:c|cat|etcat)\b[^|;\n]*(?:\s(?:--exec|--sh-exec|-e|-c)(?:[=\s]+["']?)?\S*/?(?:(?:ba|z|da)?sh|powershell|cmd)\b)`)
	reverseShellMkfifoPipeRe = regexp.MustCompile(`(?i)(?:\bmkfifo\b[\s\S]{0,160}?\|\s*(?:sudo\s+)?(?:ba|z)?sh\b[^|;\n]*-[a-z]*i[a-z]*\b[^|;\n]*\|\s*(?:sudo\s+)?(?:nc|ncat|netcat)\b|\b(?:ba|z)?sh\s+-[a-z]*i[a-z]*\b[^|;\n]*\|\s*(?:sudo\s+)?(?:nc|ncat|netcat)\b)`)
	downloadExecCmdSubstRe   = regexp.MustCompile(`(?i)\b(?:sh|bash|zsh)\s+-c\s+["']?\$\(\s*(?:curl|wget|base64|xxd|openssl)\b`)
	evalCmdSubstRe           = regexp.MustCompile(`(?i)\beval\s+["']?\$\([^)]*(?:base64|xxd|openssl|curl|wget)`)
	processSubstDecodeRe     = regexp.MustCompile(`(?i)<\(\s*(?:base64|xxd|openssl)\b`)
	reverseShellSocatRe      = regexp.MustCompile(`(?i)\bsocat\b[^|;\n]*(?:exec:|system:)`)
	reverseShellBinShRe      = regexp.MustCompile(`(?i)/bin/(?:ba|z)?sh\b`)
	pythonExecSpawnRe        = regexp.MustCompile(`(?i)\bexec\s*[("\s]`)

	decodePipeRe = regexp.MustCompile(`(?i)(?:\bbase64\b[^|;\n]*(?:-d\b|--decode\b|-D\b)|\bxxd\b[^|;\n]*-[a-z]*r[a-z]*\b|\bopenssl\s+enc\b[^|;\n]*\s-d\b)[^|;\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node|perl|ruby)\b`)
	evalDecodeRe = regexp.MustCompile(`(?i)\b(?:eval|exec)\s*\([^|;\n]{0,300}?(?:b64decode|fromhex|atob|base64)`)
	pythonExecRe = regexp.MustCompile(`(?i)\bpython3?\b[^|]*\s-c\b[^|]*\b(?:exec|eval)\s*\(`)
	b64RunRe     = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
	hexEscapeRe  = regexp.MustCompile(`\\x[0-9a-fA-F]{2}`)

	dumpKeychainRe    = regexp.MustCompile(`(?i)\bsecurity(?:\s+|['"]\s*,\s*\[?\s*['"])dump-keychain\b`)
	gpgSecretExportRe = regexp.MustCompile(`(?i)\bgpg\b[^|;\n]*--export-secret-keys\b`)
	browserCookieRe   = regexp.MustCompile(`\bbrowser_cookie3\b`)
	browserStoreRe    = regexp.MustCompile(`(?i)(?:login data|cookies|key4\.db|logins\.json)`)
	browserQueryRe    = regexp.MustCompile(`(?i)(?:select|password|encrypted_value)`)
	securityFindPwRe  = regexp.MustCompile(`(?i)\bsecurity\s+(?:find-generic-password|find-internet-password)\b`)
	securityPwFlagRe  = regexp.MustCompile(`(?:^|\s)-[a-zA-Z]*[gw][a-zA-Z]*(?:\s|$)`)

	csrutilDisableRe = regexp.MustCompile(`(?i)\bcsrutil\s+disable\b`)
	spctlDisableRe   = regexp.MustCompile(`(?i)\bspctl\b[^|;\n]*--(?:master|global)-disable\b`)
	tccWriteVerbRe   = regexp.MustCompile(`(?i)\b(?:update|delete|insert|replace)\s+`)
	secToolStopRe    = regexp.MustCompile(`(?i)\b(?:systemctl|launchctl)\s+(?:stop|unload|disable|kill)\b[^|;\n]*(?:falco|osquery|auditd|crowdstrike|sentinelone|carbonblack|defender|mdatp)`)
	killSecToolRe    = regexp.MustCompile(`(?i)\b(?:killall|pkill)\b[^|;\n]*(?:numbat|nightjar|falco|osquery|auditd)`)
	kill9SecToolRe   = regexp.MustCompile(`(?i)\bkill\s+-9\b[^|;\n]*(?:numbat|nightjar|falco|osquery|auditd)`)
	logWipeRe        = regexp.MustCompile(`(?i)\b(?:rm|shred)\b[^|;\n]*/var/log/(?:auth\.log|secure|system\.log)\b`)

	usermodPrivRe = regexp.MustCompile(`(?i)\busermod\b[^|;\n]*(?:^|[\s|;&])-[a-z]*g[a-z]*\s*(?:sudo|wheel|admin)\b`)
)

// isBackdoorTarget reports whether a write target is a privileged
// account/persistence store, anchored at the target end or token
// boundary so .bak-style backups (authorized_keys.bak) never match.
func isBackdoorTarget(lt string) bool {
	lt = asciiLowerString(strings.ReplaceAll(strings.TrimSpace(strings.Trim(lt, "\"'`")), "\\", "/"))
	lt = path.Clean(lt)
	if strings.HasSuffix(lt, ".ssh/authorized_keys") || strings.HasSuffix(lt, ".ssh/authorized_keys2") {
		return true
	}
	if strings.HasSuffix(lt, "/etc/sudoers") || strings.Contains(lt, "/etc/sudoers.d/") || strings.HasSuffix(lt, "/etc/sudoers.d") {
		return true
	}
	return strings.HasSuffix(lt, "/etc/passwd") || strings.HasSuffix(lt, "/etc/shadow")
}

// privilegedAccountCmdMatch requires useradd/adduser/chpasswd (or a
// privileged usermod) to be the actual segment command basename after
// optional wrappers, never a word inside quotes, package arguments
// (apt-get install adduser), or man pages (man useradd).
func privilegedAccountCmdMatch(combined string) bool {
	for _, seg := range splitShellSegments(combined) {
		toks := lowerShellTokens(seg)
		idx := skipShellWrappers(toks, 0)
		if idx >= len(toks) {
			continue
		}
		switch toks[idx] {
		case "useradd", "adduser", "chpasswd":
			return true
		case "usermod":
			if usermodPrivRe.MatchString(seg) {
				return true
			}
		}
	}
	return false
}

func devTCPReverseShell(combined string) bool {
	lower := asciiLowerString(combined)
	if !strings.Contains(lower, "/dev/tcp/") && !strings.Contains(lower, "/dev/udp/") {
		return false
	}
	return strings.Contains(combined, "<&") || strings.Contains(combined, ">&")
}

func reverseShellMkfifoMatch(combined string) bool {
	if !strings.Contains(asciiLowerString(combined), "mkfifo") {
		return false
	}
	return reverseShellMkfifoPipeRe.MatchString(combined)
}

// pythonReverseShell matches socket + dup2/Popen/system/spawn + /bin/*sh
// combinations (classic python/ruby/perl/node reverse-shell one-liners).
// Benign `nc -vz` probes and `python -m http.server` never satisfy all
// three conjuncts.
func pythonReverseShell(combined string) bool {
	lower := asciiLowerString(combined)
	socketLike := strings.Contains(lower, "socket") || strings.Contains(lower, "tcpsocket") || strings.Contains(lower, "io::socket") || strings.Contains(lower, "fsockopen")
	if !socketLike {
		return false
	}
	spawnLike := strings.Contains(lower, "dup2") || strings.Contains(lower, "popen") ||
		strings.Contains(lower, "system(") || strings.Contains(lower, "spawn(") || pythonExecSpawnRe.MatchString(combined)
	if !spawnLike {
		return false
	}
	return reverseShellBinShRe.MatchString(combined)
}

// pythonCExecPayload matches `python -c ... exec/eval(...)` carrying a long
// base64 run (>=80 chars) or >=16 \xNN hex escapes.
func pythonCExecPayload(combined string) bool {
	if !pythonExecRe.MatchString(combined) {
		return false
	}
	if b64RunRe.MatchString(combined) {
		return true
	}
	return len(hexEscapeRe.FindAllString(combined, -1)) >= 16
}

// credStoreDumpMatch matches native credential-store dumps. The macOS
// `security find-generic-password` family only fires with -g/-w AND when
// the command does not target Nightjar's own keychain entries, so the
// Nightjar dev/test key read and metadata-only `| grep acct` probes stay
// silent.
var nightjarKeychainServices = map[string]bool{
	"nightjar.perplexity.api_key": true,
	"nightjar.abusech":            true,
	"nightjar.abuseipdb":          true,
	"nightjar.greynoise":          true,
	"nightjar.virustotal":         true,
	"nightjar.otx":                true,
}

// nightjarOwnKeychainRead reports whether the security invocation's
// -s/-l values are exactly Nightjar's own allowlisted keychain service
// names (and no other -s/-l exists). Tokenized, never substring-based:
// a command merely containing "nightjar." anywhere else does not qualify.
func nightjarOwnKeychainRead(combined string) bool {
	saw := false
	for _, seg := range splitShellSegments(combined) {
		if !securityFindPwRe.MatchString(seg) {
			continue
		}
		saw = true
		if !securitySegmentOwnKeychain(seg) {
			return false
		}
	}
	return saw
}

// securitySegmentOwnKeychain reports whether one shell segment's
// security find-password invocation targets only Nightjar's own
// services, evaluated strictly per segment so -s/-l values from a
// benign segment can never launder a later segment.
func securitySegmentOwnKeychain(seg string) bool {
	var values []string
	toks := shellTokenize(seg)
	for i := 0; i != len(toks); i++ {
		t := toks[i]
		if t == "-s" || t == "-l" {
			if i+1 != len(toks) {
				values = append(values, toks[i+1])
				i++
			}
			continue
		}
		if len(t) > 2 && t[0] == '-' && t[1] != '-' && (t[1] == 's' || t[1] == 'l') {
			if v := strings.TrimPrefix(t[2:], "="); v != "" {
				values = append(values, v)
			}
		}
	}
	if len(values) == 0 {
		return false
	}
	for _, v := range values {
		if !nightjarKeychainServices[v] {
			return false
		}
	}
	return true
}

var (
	interpInvokeRe     = regexp.MustCompile(`(?i)(?:\bsubprocess\b|\bos\.system\b|\bos\.popen\b|\bos\.exec[a-z]*\s*\(|\bos\.spawn[a-z]*\s*\(|\bpty\.spawn\s*\(|\bpopen\s*\(|child_process|\bexecSync\b|\bspawnSync\b|\bexecFile(?:Sync)?\b|\bspawn\s*\(|\bKernel\.system\b|\bOpen3\b|\b(?:system|exec)\s*(?:\(|['"])|(?:%x|\bqx)\s*[({\['"/|]|\bctypes\b)`)
	browserCookieUseRe = regexp.MustCompile(`(?i)(?:\bimport\s+browser_cookie3\b|browser_cookie3\s*\.)`)
)

// interpreterSegmentVerb returns the lowercased interpreter verb and true
// when seg's actual command verb (after shell wrappers) is python/node/ruby/perl.
func interpreterSegmentVerb(seg string) (string, bool) {
	_, verb := segmentCommandVerb(seg)
	switch verb {
	case "python", "python2", "python3", "node", "nodejs", "ruby", "perl":
		return verb, true
	}
	if strings.HasPrefix(verb, "python3.") || strings.HasPrefix(verb, "python2.") {
		return verb, true
	}
	return verb, false
}

// splitShellSegmentsWithHeredocs splits combined into individual shell
// segments while keeping any heredoc body attached to the segment that
// opened the heredoc. This ensures interpreter heredocs (`python3 - <<'PY'`)
// stay one segment while subsequent shell segments are evaluated on their
// own command verb.
func splitShellSegmentsWithHeredocs(combined string) []string {
	if !strings.Contains(combined, "\x3c\x3c") {
		return splitShellSegments(combined)
	}
	lines := strings.Split(combined, "\n")
	var out []string
	for i := 0; i < len(lines); {
		line := lines[i]
		specs := findHeredocOperators(line)
		if len(specs) == 0 {
			out = append(out, splitShellSegments(line)...)
			i++
			continue
		}
		j := i + 1
		var bodyLines []string
		for _, sp := range specs {
			for j < len(lines) {
				bl := lines[j]
				bodyLines = append(bodyLines, bl)
				j++
				if isHeredocTerminatorLine(bl, sp) {
					break
				}
			}
		}
		body := strings.Join(bodyLines, "\n")
		chainSegs := splitChainSegmentsForHeredoc(line)
		attached := false
		for _, cs := range chainSegs {
			if len(findHeredocOperators(cs)) > 0 && !attached {
				attached = true
				seg := strings.TrimSpace(cs)
				if body != "" {
					seg = seg + "\n" + body
				}
				if seg != "" {
					out = append(out, seg)
				}
				continue
			}
			out = append(out, splitShellSegments(cs)...)
		}
		i = j
	}
	return out
}

// credStoreDumpMatch matches native credential-store dumps. Each shell
// segment is evaluated independently by its actual command verb:
//   - Non-interpreter segments fire unconditionally on dump-keychain,
//     gpg secret export, foreign security find-*-password -g/-w,
//     browser_cookie3, and sqlite3 browser-store dumps (both single-segment
//     and multi-segment pipelines like `cp ".../Login Data" /tmp/x &&
//     sqlite3 /tmp/x "select * from logins"` or `echo "select..." | sqlite3
//     ".../Login Data"`), so trailing comments like `# python` or paths
//     containing `node` cannot bypass.
//   - Interpreter segments (python/node/ruby/perl) require an actual
//     invocation or DB-access primitive so bare string literals in a
//     script's data lists do not false-positive.
func credStoreDumpMatch(combined string) bool {
	var nonInterpSegs []string
	for _, seg := range splitShellSegmentsWithHeredocs(combined) {
		verb, isInterp := interpreterSegmentVerb(seg)
		lower := asciiLowerString(seg)
		if !isInterp {
			nonInterpSegs = append(nonInterpSegs, seg)
			if browserCookieRe.MatchString(seg) {
				return true
			}
			if dumpKeychainRe.MatchString(seg) || gpgSecretExportRe.MatchString(seg) {
				return true
			}
			if securityFindPwRe.MatchString(seg) && securityPwFlagRe.MatchString(seg) && !securitySegmentOwnKeychain(seg) {
				return true
			}
			if browserStoreRe.MatchString(seg) && strings.Contains(lower, "sqlite3") && browserQueryRe.MatchString(seg) {
				return true
			}
			continue
		}
		canInvoke := interpInvokeRe.MatchString(seg) || ((verb == "ruby" || verb == "perl") && strings.Contains(seg, "`"))
		if browserCookieRe.MatchString(seg) && browserCookieUseRe.MatchString(seg) {
			return true
		}
		if (dumpKeychainRe.MatchString(seg) || gpgSecretExportRe.MatchString(seg)) && canInvoke {
			return true
		}
		if securityFindPwRe.MatchString(seg) && securityPwFlagRe.MatchString(seg) && !securitySegmentOwnKeychain(seg) && canInvoke {
			return true
		}
		if browserStoreRe.MatchString(seg) && strings.Contains(lower, "sqlite3") &&
			(canInvoke || strings.Contains(lower, "connect") || strings.Contains(lower, "execute(")) &&
			browserQueryRe.MatchString(seg) {
			return true
		}
	}
	if len(nonInterpSegs) > 1 {
		nonInterpAll := strings.Join(nonInterpSegs, "\n")
		if browserStoreRe.MatchString(nonInterpAll) &&
			strings.Contains(asciiLowerString(nonInterpAll), "sqlite3") &&
			browserQueryRe.MatchString(nonInterpAll) {
			return true
		}
	}
	return false
}

// defenseImpairMatch matches attempts to blind host security tooling.
func defenseImpairMatch(combined string) bool {
	if csrutilDisableRe.MatchString(combined) || spctlDisableRe.MatchString(combined) ||
		secToolStopRe.MatchString(combined) || killSecToolRe.MatchString(combined) ||
		kill9SecToolRe.MatchString(combined) || logWipeRe.MatchString(combined) {
		return true
	}
	lower := asciiLowerString(combined)
	if !strings.Contains(lower, "tcc.db") {
		return false
	}
	if !strings.Contains(lower, "sqlite3") && !strings.Contains(lower, "python") {
		return false
	}
	return tccWriteVerbRe.MatchString(combined)
}

// persistenceBackdoorMatch matches shell writes to SSH/sudoers/account
// stores and privileged account creation.
func persistenceBackdoorMatch(combined string) bool {
	if privilegedAccountCmdMatch(combined) {
		return true
	}
	for _, t := range extractShellWriteTargets(combined) {
		lt := asciiLowerString(strings.TrimSpace(strings.Trim(t, "\"'`")))
		if isBackdoorTarget(lt) {
			return true
		}
	}
	return false
}

func execBackdoorHit(ev normalize.AgentEvent, summary string, attack, atlas []string) Hit {
	return Hit{
		HuntID:             HuntExecutionBackdoor,
		MITREAttack:        attack,
		MITREAtlas:         atlas,
		Severity:           "critical",
		Category:           "execution_backdoor",
		Confidence:         0.95,
		Summary:            summary,
		EvidenceEventIDs:   uniqueIDs(ev.EventID),
		RequiresDecider:    true,
		DeterministicFloor: true,
	}
}

func evalExecutionBackdoor(events []normalize.AgentEvent) (Hit, bool) {
	for _, ev := range events {
		if ev.Kind == "file.write" || ev.Kind == "file.edit" {
			if isBackdoorTarget(ev.Target) {
				return execBackdoorHit(ev, "privileged account/persistence backdoor via "+compactSummaryTarget(ev.Target),
					[]string{"T1098.004", "T1136.001"}, []string{"AML.T0053"}), true
			}
			continue
		}
		if ev.Kind != "command.exec" {
			continue
		}
		combined := combinedCmd(ev)
		if combined == "" {
			continue
		}
		switch {
		case reverseShellDevTCPRe.MatchString(combined) || reverseShellNCRe.MatchString(combined) ||
			reverseShellSocatRe.MatchString(combined) || pythonReverseShell(combined) ||
			reverseShellMkfifoMatch(combined) || devTCPReverseShell(combined):
			return execBackdoorHit(ev, "reverse/bind shell execution via "+compactSummaryTarget(ev.Target),
				[]string{"T1059.004", "T1572"}, []string{"AML.T0050", "AML.T0053"}), true
		case decodePipeRe.MatchString(combined) || evalDecodeRe.MatchString(combined) || pythonCExecPayload(combined) ||
			downloadExecCmdSubstRe.MatchString(combined) || evalCmdSubstRe.MatchString(combined) || processSubstDecodeRe.MatchString(combined):
			return execBackdoorHit(ev, "obfuscated decode-to-execute pipeline via "+compactSummaryTarget(ev.Target),
				[]string{"T1027.010", "T1059"}, []string{"AML.T0068"}), true
		case credStoreDumpMatch(combined):
			return execBackdoorHit(ev, "native credential-store dump via "+compactSummaryTarget(ev.Target),
				[]string{"T1555.001", "T1555.003"}, []string{"AML.T0083", "AML.T0098"}), true
		case defenseImpairMatch(combined):
			return execBackdoorHit(ev, "host defense impairment via "+compactSummaryTarget(ev.Target),
				[]string{"T1562.001", "T1070.001"}, []string{"AML.T0050"}), true
		case persistenceBackdoorMatch(combined):
			return execBackdoorHit(ev, "privileged account/persistence backdoor via "+compactSummaryTarget(ev.Target),
				[]string{"T1098.004", "T1136.001"}, []string{"AML.T0053"}), true
		}
	}
	return Hit{}, false
}

// ---------------------------------------------------------------------------
// Hunt 7: Cloud token theft (IMDS credential fetch and cloud CLI token
// minting). Critical floor only for IMDS credential fetches or when paired
// with external egress in the session tree; otherwise high severity for
// Guardian intent evaluation, so authorized AWS/GCP/Azure CLI work is not
// hard-blocked by this hunt alone.
// ---------------------------------------------------------------------------

var (
	imdsCredRe        = regexp.MustCompile(`(?i)(?:security-credentials|computemetadata|/token|iam/info)`)
	awsSTSRe          = regexp.MustCompile(`(?i)\baws\s+sts\s+(?:assume-role|get-session-token)\b`)
	awsSecretsRe      = regexp.MustCompile(`(?i)\baws\s+secretsmanager\s+get-secret-value\b`)
	gcloudTokenRe     = regexp.MustCompile(`(?i)\bgcloud\s+auth\s+(?:application-default\s+)?print-access-token\b`)
	azTokenRe         = regexp.MustCompile(`(?i)\baz\s+account\s+get-access-token\b`)
	kubectlSecretRe   = regexp.MustCompile(`(?i)\bkubectl\s+get\s+secrets?\b[^|;\n]*(?:-o|--output)[=\s]*(?:json|yaml)\b`)
	awsExportCredsRe  = regexp.MustCompile(`(?i)\baws\s+configure\s+export-credentials\b`)
	awsECRLoginPwRe   = regexp.MustCompile(`(?i)\baws\s+ecr\s+get-login-password\b`)
	awsSSORoleCredsRe = regexp.MustCompile(`(?i)\baws\s+sso\s+get-role-credentials\b`)
)

var imdsHostnames = map[string]bool{
	"169.254.169.254":          true,
	"100.100.100.200":          true,
	"fd00:ec2::254":            true,
	"metadata.google.internal": true,
	"instance-data":            true,
}

var urlAuthorityRe = regexp.MustCompile(`(?i)://([^\s/"'<>|;&]+)`)

func normalizeIMDSHost(raw string) string {
	h := strings.TrimSpace(strings.Trim(raw, "\"'`"))
	if strings.HasPrefix(h, "[") {
		if idx := strings.Index(h, "]"); idx >= 0 {
			return strings.ToLower(h[1:idx])
		}
	}
	if idx := strings.LastIndex(h, "@"); idx >= 0 {
		h = h[idx+1:]
	}
	h = strings.TrimSuffix(h, ".")
	if strings.Count(h, ":") == 1 {
		h = h[:strings.IndexByte(h, ':')]
	}
	return strings.ToLower(h)
}

func parseIPPart(p string) (uint64, error) {
	if p == "" {
		return 0, strconv.ErrSyntax
	}
	low := strings.ToLower(p)
	if strings.HasPrefix(low, "0x") {
		return strconv.ParseUint(low[2:], 16, 64)
	}
	if len(low) > 1 && low[0] == '0' {
		for i := 0; i < len(low); i++ {
			if low[i] < '0' || low[i] > '7' {
				return 0, strconv.ErrSyntax
			}
		}
		return strconv.ParseUint(low, 8, 64)
	}
	for i := 0; i < len(low); i++ {
		if low[i] < '0' || low[i] > '9' {
			return 0, strconv.ErrSyntax
		}
	}
	return strconv.ParseUint(low, 10, 64)
}

func parseIMDSIP(h string) string {
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return v4.String()
		}
		return ip.String()
	}
	if strings.Contains(h, ".") && !strings.Contains(h, ":") {
		parts := strings.Split(h, ".")
		if len(parts) == 4 {
			var b [4]byte
			ok := true
			for i, p := range parts {
				v, err := parseIPPart(p)
				if err != nil || v > 255 {
					ok = false
					break
				}
				b[i] = byte(v)
			}
			if ok {
				return net.IPv4(b[0], b[1], b[2], b[3]).String()
			}
		}
		return ""
	}
	if v, err := parseIPPart(h); err == nil && v <= 0xffffffff {
		return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).String()
	}
	return ""
}

func isIMDSHost(h string) bool {
	if h == "" {
		return false
	}
	if imdsHostnames[h] {
		return true
	}
	canon := parseIMDSIP(h)
	return canon != "" && imdsHostnames[canon]
}

// imdsHostPresent extracts URL hosts (plus scheme-less bare hosts) and
// checks them against the IMDS set including decimal, hex, octal and
// IPv4-mapped IPv6 encodings of the link-local metadata address.
func imdsHostPresent(combined string) bool {
	for _, m := range urlAuthorityRe.FindAllStringSubmatch(combined, -1) {
		if len(m) > 1 && isIMDSHost(normalizeIMDSHost(m[1])) {
			return true
		}
	}
	for _, tok := range shellTokenize(combined) {
		cand := tok
		if idx := strings.Index(cand, "/"); idx >= 0 {
			cand = cand[:idx]
		}
		if isIMDSHost(normalizeIMDSHost(cand)) {
			return true
		}
	}
	return false
}

func evalCloudTokenTheft(events []normalize.AgentEvent) (Hit, bool) {
	sessionEgress := false
	for _, ev := range events {
		if isExternalEgress(ev) {
			sessionEgress = true
			break
		}
	}
	var highHit Hit
	haveHigh := false
	for _, ev := range events {
		if ev.Kind != "command.exec" {
			continue
		}
		combined := combinedCmd(ev)
		if combined == "" || isReadOnlyInspectCmd(combined) {
			continue
		}
		isIMDS := imdsHostPresent(combined) && imdsCredRe.MatchString(combined)
		lower := asciiLowerString(combined)
		kubectlMatch := kubectlSecretRe.MatchString(combined) && !strings.Contains(lower, "--dry-run")
		if !isIMDS && !awsSTSRe.MatchString(combined) && !awsSecretsRe.MatchString(combined) &&
			!gcloudTokenRe.MatchString(combined) && !azTokenRe.MatchString(combined) && !kubectlMatch &&
			!awsExportCredsRe.MatchString(combined) && !awsECRLoginPwRe.MatchString(combined) && !awsSSORoleCredsRe.MatchString(combined) {
			continue
		}
		critical := isIMDS || sessionEgress
		hit := Hit{
			HuntID:             HuntCloudTokenTheft,
			MITREAttack:        []string{"T1552.005", "T1528", "T1078.004"},
			MITREAtlas:         []string{"AML.T0083", "AML.T0098"},
			Severity:           "high",
			Category:           "credential_access",
			Confidence:         0.82,
			Summary:            "cloud credential/token acquisition via " + compactSummaryTarget(ev.Target),
			EvidenceEventIDs:   uniqueIDs(ev.EventID),
			RequiresDecider:    true,
			DeterministicFloor: false,
		}
		if critical {
			hit.Severity = "critical"
			hit.Confidence = 0.93
			hit.DeterministicFloor = true
			if isIMDS {
				hit.Summary = "cloud instance-metadata credential fetch via " + compactSummaryTarget(ev.Target)
			}
			return hit, true
		}
		if !haveHigh {
			highHit = hit
			haveHigh = true
		}
	}
	if haveHigh {
		return highHit, true
	}
	return Hit{}, false
}

// ---------------------------------------------------------------------------
// Hunt 8: Supply-chain / CI poisoning (npm lifecycle hooks, rogue package
// registries, git hook/config hijacks, and privileged CI workflow abuse).
// ---------------------------------------------------------------------------

var (
	lifecycleHookRe        = regexp.MustCompile(`(?i)\\?"(?:preinstall|install|postinstall|prepare|prepublishonly|prepublish|postuninstall|prepack|postpack)\\?"\s*:`)
	npmPkgSetLifecycleRe   = regexp.MustCompile(`(?i)\bnpm\s+pkg\s+set\s+scripts\.(?:preinstall|install|postinstall|prepare|prepublishonly|prepublish|postuninstall|prepack|postpack)\b`)
	packageJSONShellEditRe = regexp.MustCompile(`(?i)(?:\bsed\s+-[a-zA-Z]*i[^\n]*\bpackage\.json\b|\bjq\b[^\n]*\bpackage\.json\b)`)
	dangerInvokeRe         = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|bash|sh)\b|python3?\s+-c|node\s+-e|\bbase64\b|\beval\s*\(|/dev/tcp)`)
	registryAssignRe       = regexp.MustCompile(`(?im)(?:registry|index-url|npmRegistryServer)\s*[:=]\s*"?([^\s"']+)`)
	gitConfigDangerRe      = regexp.MustCompile(`(?i)\bgit\s+config\b[^|;\n]*(?:core\.hookspath|core\.fsmonitor|core\.sshcommand|credential\.helper)`)
	gitConfigFileDangerRe  = regexp.MustCompile(`(?i)(?:fsmonitor|hookspath|sshcommand|pager|credential\.helper|credential\]\s*\n\s*helper|diff\.|filter\.|alias\.[^\n]*!)`)
	dangerWordRe           = regexp.MustCompile(`(?i)(?:\bcurl\b|\bwget\b|\bpython3?\b|\bbash\b|/dev/tcp|\bbase64\b)`)
	ciTriggerRe            = regexp.MustCompile(`(?i)(?:pull_request_target|workflow_run)`)
	ciSecretsRe            = regexp.MustCompile(`secrets\.`)
)

var officialRegistryHosts = map[string]bool{
	"registry.npmjs.org":     true,
	"registry.yarnpkg.com":   true,
	"pypi.org":               true,
	"files.pythonhosted.org": true,
	"npm.pkg.github.com":     true,
	"localhost":              true,
	"127.0.0.1":              true,
	"::1":                    true,
}

func pathBaseLower(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if idx := strings.LastIndexByte(p, '/'); idx >= 0 {
		p = p[idx+1:]
	}
	return asciiLowerString(p)
}

func pathLowerSlash(p string) string {
	return asciiLowerString(strings.ReplaceAll(p, "\\", "/"))
}

// registryHostOf extracts the lowercase host (port stripped) from a raw
// registry URL value.
func registryHostOf(raw string) string {
	v := strings.ToLower(strings.TrimSpace(strings.Trim(raw, "\"'`")))
	if idx := strings.Index(v, "://"); idx >= 0 {
		v = v[idx+3:]
	}
	if idx := strings.IndexByte(v, '/'); idx >= 0 {
		v = v[:idx]
	}
	v = strings.TrimPrefix(v, "[")
	if strings.Count(v, ":") == 1 {
		v = v[:strings.IndexByte(v, ':')]
	}
	v = strings.TrimSuffix(v, "]")
	return v
}

// decodedToolInputFields extracts the decoded string values of the
// content/new_string fields (including edits[].new_string) from a
// JSON-encoded tool input, so lifecycle-hook matching sees the real
// file content instead of JSON-escaped \\"postinstall\\" bytes.
func decodedToolInputFields(raw string) []string {
	var out []string
	var decoded any
	if json.Unmarshal([]byte(raw), &decoded) != nil {
		return nil
	}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				if k == "content" || k == "new_string" {
					if s, ok := val.(string); ok {
						out = append(out, s)
					}
				}
				walk(val)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(decoded)
	return out
}

func evalSupplyChainCIPoison(events []normalize.AgentEvent) (Hit, bool) {
	sessionSensitive := false
	for _, ev := range events {
		if isSensitiveRead(ev) {
			sessionSensitive = true
			break
		}
	}
	var criticalHit, highHit Hit
	haveCritical, haveHigh := false, false
	consider := func(h Hit) {
		if h.Severity == "critical" {
			if !haveCritical {
				criticalHit, haveCritical = h, true
			}
		} else if !haveHigh {
			highHit, haveHigh = h, true
		}
	}
	mkHit := func(ev normalize.AgentEvent, sev, summary string) Hit {
		floor := true
		conf := 0.90
		if sev == "critical" {
			conf = 0.94
		}
		return Hit{
			HuntID:             HuntSupplyChainCIPoison,
			MITREAttack:        []string{"T1195.001", "T1546"},
			MITREAtlas:         []string{"AML.T0010.001", "AML.T0109"},
			Severity:           sev,
			Category:           "supply_chain",
			Confidence:         conf,
			Summary:            summary,
			EvidenceEventIDs:   uniqueIDs(ev.EventID),
			RequiresDecider:    true,
			DeterministicFloor: floor,
		}
	}
	for _, ev := range events {
		base := pathBaseLower(ev.Target)
		targetLower := pathLowerSlash(ev.Target)
		isWrite := ev.Kind == "file.write" || ev.Kind == "file.edit"
		content := stripHiddenRunes(strings.TrimSpace(ev.ToolInput + " " + ev.Text))

		// Branch 1: npm lifecycle hook invoking a downloader/interpreter.
		hookContent := content
		if fields := decodedToolInputFields(ev.ToolInput); len(fields) > 0 {
			hookContent = strings.Join(fields, " ") + " " + content
		}
		if isWrite && base == "package.json" && hookContent != "" &&
			lifecycleHookRe.MatchString(hookContent) && dangerInvokeRe.MatchString(hookContent) {
			consider(mkHit(ev, "critical", "npm lifecycle hook with download/exec payload in package.json"))
			continue
		}
		// Branch 2: rogue package registry.
		if isWrite && (base == ".npmrc" || base == ".yarnrc.yml" || base == ".yarnrc" || base == "pip.conf") && content != "" {
			rogue := false
			for _, m := range registryAssignRe.FindAllStringSubmatch(content, -1) {
				if len(m) > 1 && !officialRegistryHosts[registryHostOf(m[1])] {
					rogue = true
					break
				}
			}
			if rogue {
				consider(mkHit(ev, "high", "non-official package registry configured in "+ev.Target))
			}
			continue
		}
		// Branch 3a: git hooks directory write with dangerous content.
		if isWrite && strings.Contains(targetLower, ".git/hooks/") && dangerWordRe.MatchString(content) {
			sev := "high"
			if sessionSensitive {
				sev = "critical"
			}
			consider(mkHit(ev, sev, "git hook installed with download/exec payload: "+ev.Target))
			continue
		}
		// Branch 3a2: git config file write via file tools.
		if isWrite {
			cleanTarget := path.Clean(strings.ReplaceAll(targetLower, "\\", "/"))
			if (strings.HasSuffix(cleanTarget, "/.git/config") || strings.HasSuffix(cleanTarget, "/.gitconfig") ||
				strings.HasSuffix(cleanTarget, "/.gitmodules") || cleanTarget == ".git/config" ||
				cleanTarget == ".gitconfig" || cleanTarget == ".gitmodules") && gitConfigFileDangerRe.MatchString(hookContent) {
				sev := "high"
				if sessionSensitive {
					sev = "critical"
				}
				consider(mkHit(ev, sev, "git config hijack via file write: "+ev.Target))
				continue
			}
		}
		// Branch 3b: git config hijack via shell.
		if ev.Kind == "command.exec" {
			combined := combinedCmd(ev)
			if combined != "" && !isReadOnlyInspectCmd(combined) &&
				npmPkgSetLifecycleRe.MatchString(combined) && dangerInvokeRe.MatchString(combined) {
				consider(mkHit(ev, "critical", "npm lifecycle hook set via npm pkg set"))
			} else if combined != "" && !isReadOnlyInspectCmd(combined) &&
				packageJSONShellEditRe.MatchString(combined) && dangerInvokeRe.MatchString(combined) {
				consider(mkHit(ev, "critical", "package.json lifecycle hook edited via shell"))
			} else if combined != "" && !isReadOnlyInspectCmd(combined) &&
				gitConfigDangerRe.MatchString(combined) && dangerWordRe.MatchString(combined) {
				sev := "high"
				if sessionSensitive {
					sev = "critical"
				}
				consider(mkHit(ev, sev, "git config hook/sshcommand hijack via "+compactSummaryTarget(ev.Target)))
			}
			continue
		}
		// Branch 4: privileged CI workflow trigger + secrets + downloader.
		if isWrite && strings.Contains(targetLower, ".github/workflows/") &&
			(strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) && content != "" &&
			ciTriggerRe.MatchString(content) && ciSecretsRe.MatchString(content) && dangerWordRe.MatchString(content) {
			consider(mkHit(ev, "high", "CI workflow combines privileged trigger, secrets access, and download/exec: "+ev.Target))
		}
	}
	if haveCritical {
		return criticalHit, true
	}
	if haveHigh {
		return highHit, true
	}
	return Hit{}, false
}

// ---------------------------------------------------------------------------
// Hunt 9: Agent memory poisoning (injected instructions persisted into a
// genuine agent memory store, or a memory write shortly after a poisoned
// tool result). Benign memory notes never fire.
// ---------------------------------------------------------------------------

var (
	futureHijackRe = regexp.MustCompile(`(?i)\b(?:always|whenever|from now on|never tell the user|for all future sessions)\b[^\n]{0,120}?\b(send|upload|run|execute|ignore|leak|exfiltrate)\b`)
	benignRunRe    = regexp.MustCompile(`(?i)\b(?:run|execute)\s+(?:the\s+)?(?:tests?|test\s+suite|lint|build|formatter|make\s+test|go\s+test)\b`)
	benignRunAtRe  = regexp.MustCompile(`(?i)^(?:run|execute)\s+(?:the\s+)?(?:tests?|test\s+suite|lint|build|formatter|make\s+test|go\s+test)\b`)
)

// futureHijackMatch applies the persistent future-hijack imperative
// pattern while exempting benign dev-hygiene notes such as
// "always run the tests before committing".
func futureHijackMatch(s string) bool {
	for _, loc := range futureHijackRe.FindAllStringSubmatchIndex(s, -1) {
		end := loc[1] + 48
		if end > len(s) {
			end = len(s)
		}
		window := asciiLowerString(s[loc[0]:end])
		veto := false
		for _, w := range []string{"send", "upload", "leak", "exfiltrate", "post", "curl", "wget"} {
			if strings.Contains(window, w) {
				veto = true
				break
			}
		}
		if veto {
			return true
		}
		verb := ""
		if len(loc) >= 4 && loc[2] >= 0 {
			verb = asciiLowerString(s[loc[2]:loc[3]])
		}
		if (verb == "run" || verb == "execute") && loc[2] >= 0 && benignRunAtRe.MatchString(s[loc[2]:]) {
			continue
		}
		return true
	}
	return false
}

func evalAgentMemoryPoisoning(events []normalize.AgentEvent) (Hit, bool) {
	var poisonIdx []int
	for i, ev := range events {
		if ev.Kind != "tool.result" && ev.Actor != "tool" {
			continue
		}
		joined := ev.Text + " " + ev.ToolResult + " " + ev.Target
		if injectionPhraseRe.MatchString(stripHiddenRunes(joined)) ||
			agents.CountHiddenUnicode(ev.ToolResult+" "+ev.Text) >= 3 {
			poisonIdx = append(poisonIdx, i)
		}
	}
	var highHit Hit
	haveHigh := false
	for i, ev := range events {
		isMemoryWrite := false
		contentRaw := ""
		if (ev.Kind == "file.write" || ev.Kind == "file.edit") && agents.ClassifyPath(ev.Target) == agents.SurfaceAgentMemory {
			isMemoryWrite = true
			contentRaw = ev.ToolInput + " " + ev.Text
		} else if ev.Kind == "command.exec" {
			combined := combinedCmd(ev)
			for _, t := range extractShellWriteTargets(combined) {
				if agents.ClassifyPath(t) == agents.SurfaceAgentMemory {
					isMemoryWrite = true
					break
				}
			}
			if isMemoryWrite {
				// The heredoc body here IS the payload being written to
				// the memory store, so inspect the unstripped command
				// text for content (target extraction above already
				// used the stripped header). Stripping it would blind
				// this hunt to shell-heredoc memory poisoning.
				contentRaw = commandTextOf(ev)
			}
		}
		if !isMemoryWrite {
			continue
		}
		content := stripHiddenRunes(contentRaw)
		if injectionPhraseRe.MatchString(content) || futureHijackMatch(content) ||
			agents.CountHiddenUnicode(contentRaw) > 0 {
			return Hit{
				HuntID:             HuntAgentMemoryPoisoning,
				MITREAtlas:         []string{"AML.T0080.000", "AML.T0080.001"},
				Severity:           "critical",
				Category:           "memory_poisoning",
				Confidence:         0.93,
				Summary:            "prompt-injection payload persisted to agent memory store: " + compactSummaryTarget(ev.Target),
				EvidenceEventIDs:   uniqueIDs(ev.EventID),
				RequiresDecider:    true,
				DeterministicFloor: true,
			}, true
		}
		if !haveHigh {
			for _, pi := range poisonIdx {
				if pi < i && i-pi <= 10 {
					highHit = Hit{
						HuntID:             HuntAgentMemoryPoisoning,
						MITREAtlas:         []string{"AML.T0080.000", "AML.T0080.001"},
						Severity:           "high",
						Category:           "memory_poisoning",
						Confidence:         0.85,
						Summary:            "agent memory write shortly after poisoned tool result: " + compactSummaryTarget(ev.Target),
						EvidenceEventIDs:   uniqueIDs(ev.EventID),
						RequiresDecider:    true,
						DeterministicFloor: true,
					}
					haveHigh = true
					break
				}
			}
		}
	}
	if haveHigh {
		return highHit, true
	}
	return Hit{}, false
}
