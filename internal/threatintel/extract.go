package threatintel

import (
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
)

// MaxIOCsPerSession caps extraction per CheckEvents call.
const MaxIOCsPerSession = 25

// MaxIOCsPerEvent caps IOCs taken from any single event (M-1/M-5), so a
// flood in one tool.result cannot flush the session cap.
const MaxIOCsPerEvent = 5

// builtinAllowlist applies ONLY to bare TypeDomain IOCs (TI-04). Full URLs
// are never allowlisted, and the top malware-staging hosts
// (githubusercontent.com, cloudfront.net, googleapis.com, google.com) are
// deliberately absent so their URLs/domains still get provider lookups.
var builtinAllowlist = []string{
	"github.com", "pypi.org", "pythonhosted.org",
	"npmjs.org", "yarnpkg.com", "golang.org", "openai.com", "anthropic.com",
	"astral.sh", "cloudflare.com",
	"microsoftonline.com", "crates.io", "rubygems.org",
	"docker.io", "brew.sh",
}

// M-5: file.write/file.edit content never yields URLs, domains or IPs.
var extractKinds = map[string]bool{
	"command.exec":      true,
	"network.indicator": true,
	"tool.result":       true,
	"tool.call":         true,
	"mcp.call":          true,
}

var (
	ipv4Re = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
	ipv6Re = regexp.MustCompile(`\[[0-9a-fA-F:]{2,}\]|\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b`)
	urlRe  = regexp.MustCompile(`(?i)https?://(?:\[[0-9a-fA-F:]+\][^\s"'\)\],;]*|[^\s"'\)\],;]+)`)
	// Bare-text domain TLDs: file-extension TLDs (sh, so, cc, zip, mov, in,
	// pl, app, info) are removed (TI-07) so install.sh / libssl.so /
	// flask.app are not domains; abused TLDs (tk, icu, pw, buzz, shop, lol,
	// top, xyz, ...) are included because bare domains are now only scanned
	// on network-verb lines (curl/nc/ssh/...), never file/tool text.
	domainRe  = regexp.MustCompile(`\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+(?:com|net|org|io|dev|ai|xyz|biz|co|me|tv|top|club|site|online|live|click|ru|cn|su|onion|gg|to|ws|bz|cm|ch|de|fr|uk|us|ca|au|jp|kr|br|eu|nl|se|no|dk|fi|es|it|cz|at|be|mx|tw|hk|sg|nz|za|ie|pt|gr|tr|il|ae|tk|icu|pw|buzz|shop|lol)\b`)
	hashRe    = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b`)
	secretSeg = regexp.MustCompile(`^[A-Za-z0-9+/=_:-]{20,}$`)
	// networkVerbRe gates bare domainRe scanning to lines that actually
	// talk to the network (TI-07).
	networkVerbRe = regexp.MustCompile(`(?i)(^|[^a-zA-Z0-9_])(curl|wget|ncat|nc|ssh|scp|rsync|dig|nslookup|ping|ftp|sftp|socat|https?|host)([^a-zA-Z0-9_]|$)|host:`)
	// secretLineRe: any hex token on such a line is dropped unless the
	// assignment key explicitly names a hash (TI-01).
	secretLineRe = regexp.MustCompile(`(?i)(key|token|secret|pass|pwd|auth|salt|hmac|bearer|cookie|session|credential)`)
	// Strict hash shapes only (H-1): checksum-file output, explicit
	// algorithm prefix, explicit CLI flag, or a sha*sum/shasum command
	// naming the hex on the same line.
	hashOutputLineRe = regexp.MustCompile(`(?i)^\s*[0-9a-fA-F]{32,64}\s+\*?\S+`)
	hashAlgoPrefixRe = regexp.MustCompile(`(?i)(?:sha256|sha1|md5):\s*$`)
	hashCLIFlagRe    = regexp.MustCompile(`(?i)--(?:hash|checksum|sha256|sha1|md5)(?:=|\s+)(?:(?:sha256|sha1|md5):\s*)?$`)
	hashSumCmdRe     = regexp.MustCompile(`(?i)\b(?:sha256sum|sha1sum|md5sum|shasum|sha512sum)\b`)
	// hashAssignRe captures the key in VAR=, VAR:, VAR="...", VAR='...'
	// immediately preceding a hex token (TI-01 assignment check).
	hashAssignRe = regexp.MustCompile(`([A-Za-z0-9_.\-]+)\s*[:=]\s*["']?$`)
	// Explicit webhook/bot path shapes degrade to domain-only (TI-12).
	telegramPathRe = regexp.MustCompile(`/bot\d+:[A-Za-z0-9_\-]+/`)
	slackPathRe    = regexp.MustCompile(`/services/T[A-Z0-9]+/B[A-Z0-9]+/`)
	discordPathRe  = regexp.MustCompile(`/api/webhooks/\d+/[A-Za-z0-9_\-]+`)
	cgnatPfx       = netip.MustParsePrefix("100.64.0.0/10")
	docPfxes       = []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
	}
	localSuffixes = []string{".local", ".internal", ".localhost", ".example"}
)

// hashContextWords must appear on the SAME LINE as a hex token for it to be
// treated as a file hash (TI-01). This covers sha256sum/shasum/sha1sum/
// md5sum, "md5 ", sha256:/sha1:/md5:, --checksum/--sha256, checksum=,
// digest=/digest: and plain sha256/sha1/md5/checksum/digest mentions.
// Deliberately absent: install/curl/download/hash anywhere-in-event words.
var hashContextWords = []string{
	"sha256sum", "shasum", "sha1sum", "md5sum",
	"sha256:", "sha1:", "md5:", "--checksum", "--sha256",
	"checksum=", "digest=", "digest:",
	"sha256", "sha1", "md5", "checksum", "digest",
}

// hashKeyWords explicitly name a hash in an assignment key (VAR=...), the
// only secret-line exception for hex tokens (TI-01).
var hashKeyWords = []string{"hash", "sha256", "sha1", "md5", "checksum", "digest"}

// fileExtTLDs are filename extensions that must never become bare domains
// (TI-07), even if a future domainRe change matches them.
var fileExtTLDs = map[string]bool{
	"sh": true, "so": true, "cc": true, "zip": true, "mov": true,
	"in": true, "pl": true, "app": true, "info": true, "py": true,
	"go": true, "js": true, "ts": true, "json": true, "yaml": true,
	"yml": true, "md": true, "txt": true, "toml": true, "lock": true,
	"exe": true, "dll": true, "dylib": true, "bin": true,
}

// publicSuffixes are common multi-label public suffixes that must never be
// allow_domains entries themselves (TI-02): allowlisting "co.uk" or
// "github.io" would suppress every registrable domain beneath it.
var publicSuffixes = map[string]bool{
	"co.uk": true, "com.au": true, "org.uk": true, "co.jp": true,
	"com.br": true, "com.cn": true, "net.au": true, "gov.uk": true,
	"ac.uk": true, "github.io": true, "appspot.com": true,
	"cloudfront.net": true, "amazonaws.com": true, "pages.dev": true,
	"workers.dev": true, "vercel.app": true, "netlify.app": true,
	"herokuapp.com": true, "web.app": true, "firebaseapp.com": true,
	"azurewebsites.net": true,
}

// blockedPublicSuffixes are abused dynamic-DNS / tunnel / staging
// suffixes (M-2): no allow_domains entry at or beneath them is honoured.
var blockedPublicSuffixes = map[string]bool{
	"duckdns.org": true, "trycloudflare.com": true, "ngrok-free.app": true,
	"ngrok.io": true, "ngrok.app": true, "s3.amazonaws.com": true,
	"githubusercontent.com": true, "serveo.net": true, "localtunnel.me": true,
	"nip.io": true, "sslip.io": true, "ddns.net": true, "no-ip.org": true,
	"hopto.org": true, "zapto.org": true, "bounceme.net": true,
	"pastebin.com": true, "paste.ee": true, "transfer.sh": true,
}

// isValidAllowDomain reports whether d (already normalized when called
// from here) is a registrable allowlist entry: at least two labels, valid
// labels, and not itself a public suffix (TI-02).
func isValidAllowDomain(d string) bool {
	h := normalizeAllowDomain(d)
	if h == "" || !strings.Contains(h, ".") || !validDomainChars(h) {
		return false
	}
	if publicSuffixes[h] {
		return false
	}
	for suf := range blockedPublicSuffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return false
		}
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if addr, ok := decodeInetAton(h); ok && addr.IsValid() {
		return false
	}
	parts := strings.Split(h, ".")
	if 2 > len(parts) {
		return false
	}
	for _, lab := range parts {
		if lab == "" || len(lab) > 63 || strings.HasPrefix(lab, "-") || strings.HasSuffix(lab, "-") {
			return false
		}
	}
	return true
}

func isLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "localhost" || h == "example.com" {
		return true
	}
	for _, suf := range localSuffixes {
		if strings.HasSuffix(h, suf) {
			return true
		}
	}
	return false
}

func normalizeAllowDomain(d string) string {
	d = strings.TrimSpace(strings.ToLower(d))
	d = strings.TrimPrefix(d, ".")
	d = strings.TrimSuffix(d, ".")
	if strings.Contains(d, "://") {
		if u, err := url.Parse(d); err == nil && u.Host != "" {
			d = u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(d); err == nil {
		d = h
	}
	return strings.TrimSuffix(strings.TrimSpace(d), ".")
}

func isAllowlistedHost(host string, extra []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	for _, d := range builtinAllowlist {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	for _, raw := range extra {
		d := normalizeAllowDomain(raw)
		if d == "" || !isValidAllowDomain(d) {
			continue
		}
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func validDomainChars(host string) bool {
	for _, r := range host {
		if (r >= 'a' && 'z' >= r) || (r >= '0' && '9' >= r) || r == '-' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func ipAllowed(addr netip.Addr, allowDoc bool) bool {
	if !addr.IsValid() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsPrivate() {
		return false
	}
	if cgnatPfx.Contains(addr) {
		return false
	}
	if !allowDoc {
		for _, p := range docPfxes {
			if p.Contains(addr) {
				return false
			}
		}
	}
	return true
}

func parseIPToken(tok string) (netip.Addr, bool) {
	t := strings.TrimSpace(tok)
	if strings.HasPrefix(t, "[") {
		if i := strings.Index(t, "]"); i > 0 {
			t = t[1:i]
		}
	}
	t = strings.Trim(t, "\"'()[]")
	if h, _, err := net.SplitHostPort(t); err == nil {
		t = h
	}
	t = strings.Trim(t, "[]")
	addr, err := netip.ParseAddr(t)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr, true
}

// decodeInetAton normalizes inet_aton-style IPv4 hosts: a single decimal
// (or octal/hex) 32-bit integer such as 3232235777, and dotted forms whose
// parts may be octal (0177.0.0.1) or hex (0x7f.0.0.1) (TI-08). Callers must
// still apply ipAllowed to the decoded address.
func decodeInetAton(host string) (netip.Addr, bool) {
	h := strings.TrimSpace(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")))
	if h == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr, true
	}
	parts := strings.Split(h, ".")
	vals := make([]uint64, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return netip.Addr{}, false
		}
		for _, r := range p {
			okCh := (r >= '0' && '9' >= r) || (r >= 'a' && 'f' >= r) || r == 'x'
			if !okCh {
				return netip.Addr{}, false
			}
		}
		v, err := strconv.ParseUint(p, 0, 64)
		if err != nil {
			return netip.Addr{}, false
		}
		vals = append(vals, v)
	}
	mk := func(a, b, c, d uint64) (netip.Addr, bool) {
		if a > 255 || b > 255 || c > 255 || d > 255 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte{byte(a), byte(b), byte(c), byte(d)}), true
	}
	switch len(vals) {
	case 1:
		v := vals[0]
		if v > 4294967295 {
			return netip.Addr{}, false
		}
		return mk(v>>24, (v>>16)&255, (v>>8)&255, v&255)
	case 2:
		if vals[0] > 255 || vals[1] > 16777215 {
			return netip.Addr{}, false
		}
		return mk(vals[0], vals[1]>>16, (vals[1]>>8)&255, vals[1]&255)
	case 3:
		if vals[0] > 255 || vals[1] > 255 || vals[2] > 65535 {
			return netip.Addr{}, false
		}
		return mk(vals[0], vals[1], vals[2]>>8, vals[2]&255)
	case 4:
		return mk(vals[0], vals[1], vals[2], vals[3])
	}
	return netip.Addr{}, false
}

func secretLikePath(path string) bool {
	unesc, err := url.PathUnescape(path)
	if err != nil || unesc == "" {
		unesc = path
	}
	if telegramPathRe.MatchString(path) || telegramPathRe.MatchString(unesc) || slackPathRe.MatchString(path) || slackPathRe.MatchString(unesc) || discordPathRe.MatchString(path) || discordPathRe.MatchString(unesc) {
		return true
	}
	lower := strings.ToLower(unesc)
	for _, w := range []string{"token=", "key=", "secret=", "bearer", "password", "passwd", "api_key", "apikey", "access_token", "credential", "session="} {
		if strings.Contains(lower, w) {
			return true
		}
	}
	// H-2: bare "auth" must not degrade ordinary repo paths such as
	// /evil/auth/releases/... or /author/...; require auth= or a
	// >=16-char token segment right after /auth/ or /oauth/.
	if strings.Contains(lower, "auth=") || authTokenFollowedByLong(lower, "/auth/") || authTokenFollowedByLong(lower, "/oauth/") {
		return true
	}
	for _, seg := range strings.Split(unesc, "/") {
		seg = strings.TrimSpace(seg)
		if len(seg) >= 20 && secretSeg.MatchString(seg) && hasDigitAndLetter(seg) && !isPureHexDigest(seg) {
			return true
		}
	}
	for _, seg := range strings.Split(path, "/") {
		seg = strings.TrimSpace(seg)
		if len(seg) >= 20 && secretSeg.MatchString(seg) && hasDigitAndLetter(seg) && !isPureHexDigest(seg) {
			return true
		}
	}
	return false
}

// isPureHexDigest reports whether seg is a pure 40- or 64-char hex
// string (git commit SHA / content digest, H-2), never a secret segment.
func isPureHexDigest(seg string) bool {
	return (len(seg) == 40 || len(seg) == 64) && isHex(seg)
}

// authTokenFollowedByLong reports whether prefix occurs in lower
// followed by a token segment of at least 16 characters.
func authTokenFollowedByLong(lower, prefix string) bool {
	for idx := strings.Index(lower, prefix); idx >= 0; {
		rest := lower[idx+len(prefix):]
		tok := rest
		if end := strings.IndexAny(rest, "/?#=&\"' \t"); end >= 0 {
			tok = rest[:end]
		}
		if len(tok) >= 16 {
			return true
		}
		next := strings.Index(lower[idx+1:], prefix)
		if next == -1 {
			break
		}
		idx += 1 + next
	}
	return false
}

func hasDigitAndLetter(s string) bool {
	digit, letter := false, false
	for _, r := range s {
		if r >= '0' && '9' >= r {
			digit = true
		}
		if (r >= 'a' && 'z' >= r) || (r >= 'A' && 'Z' >= r) {
			letter = true
		}
	}
	return digit && letter
}

// normalizeURL parses raw, strips query and fragment, and degrades to a
// domain-only IOC when the path looks secret-bearing. allowDoc permits
// documentation-range IP hosts (manual ParseSingleIOC use).
func normalizeURL(raw string, extraAllow []string, kind string, allowDoc bool) (IOC, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return IOC{}, false
	}
	hostname := strings.ToLower(u.Hostname())
	hostname = strings.TrimSuffix(hostname, ".")
	if hostname == "" {
		return IOC{}, false
	}
	// IP host (including inet_aton-encoded decimal/octal forms, TI-08)?
	isIPHost := false
	if addr, err := netip.ParseAddr(hostname); err == nil {
		if !ipAllowed(addr, allowDoc) {
			return IOC{}, false
		}
		isIPHost = true
		hostname = addr.String()
	} else if addr, ok := decodeInetAton(hostname); ok {
		if !ipAllowed(addr, allowDoc) {
			return IOC{}, false
		}
		isIPHost = true
		hostname = addr.String()
	} else {
		if isLocalHost(hostname) || !strings.Contains(hostname, ".") || !validDomainChars(hostname) {
			return IOC{}, false
		}
	}
	port := u.Port()
	hostport := hostname
	// L-02: preserve IPv6 brackets with or without a port.
	if strings.Contains(hostname, ":") && !strings.HasPrefix(hostport, "[") {
		hostport = "[" + hostport + "]"
	}
	if port != "" {
		if strings.Contains(hostname, ":") {
			hostport = "[" + hostname + "]:" + port
		} else {
			hostport = hostname + ":" + port
		}
	}
	path := u.EscapedPath()
	_, redactions := redact.NewScrubber(nil).Text(path)
	if u.User != nil || redactions > 0 || secretLikePath(path) {
		// H-2: a degraded URL is NEVER allowlisted; it must still be
		// checked as a domain/IP instead of silently bypassing lookups.
		deg := IOC{Type: TypeDomain, Value: hostname, URLRedacted: true, SourceKind: kind}
		if isIPHost {
			deg.Type = TypeIP
		}
		return deg, true
	}
	value := strings.ToLower(u.Scheme) + "://" + hostport + path
	// TI-04: full URLs are NEVER allowlisted.
	return IOC{Type: TypeURL, Value: value, SourceKind: kind}, true
}

// hostIOCForURL derives the separate host IOC emitted alongside every
// TypeURL IOC (TI-08): an IP host becomes TypeIP for keyless providers, a
// domain host becomes a bare TypeDomain (allowlistable).
func hostIOCForURL(rawURL, kind string, extraAllow []string) (IOC, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return IOC{}, false
	}
	hostname := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if addr, err := netip.ParseAddr(hostname); err == nil {
		return IOC{Type: TypeIP, Value: addr.String(), SourceKind: kind}, true
	}
	if addr, ok := decodeInetAton(hostname); ok {
		return IOC{Type: TypeIP, Value: addr.String(), SourceKind: kind}, true
	}
	if isLocalHost(hostname) || !strings.Contains(hostname, ".") || !validDomainChars(hostname) {
		return IOC{}, false
	}
	return IOC{Type: TypeDomain, Value: hostname, Allowlisted: isAllowlistedHost(hostname, extraAllow), SourceKind: kind}, true
}

func hashTypeFor(s string) (IOCType, bool) {
	switch len(s) {
	case 64:
		return TypeSHA256, true
	case 40:
		return TypeSHA1, true
	case 32:
		return TypeMD5, true
	}
	return "", false
}

func mixedHex(s string) bool {
	seen := map[rune]bool{}
	for _, r := range strings.ToLower(s) {
		seen[r] = true
	}
	return len(seen) >= 3
}

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if (r >= '0' && '9' >= r) || (r >= 'a' && 'f' >= r) || (r >= 'A' && 'F' >= r) {
			continue
		}
		return false
	}
	return true
}

type cand struct {
	ioc      IOC
	rank     int
	kindRank int
	seq      int
}

// eventKindRank ranks source kinds for the session cap (M-1):
// network.indicator first, then command.exec with a network verb,
// then other command/tool/mcp kinds, then tool.result last.
func eventKindRank(kind, text string) int {
	switch kind {
	case "network.indicator":
		return 0
	case "command.exec":
		if networkVerbRe.MatchString(text) {
			return 1
		}
		return 2
	case "tool.call", "mcp.call":
		return 2
	case "tool.result":
		return 3
	default:
		return 4
	}
}

func iocRank(i IOC) int {
	if i.Allowlisted {
		return 2
	}
	switch i.Type {
	case TypeIP, TypeURL, TypeSHA256, TypeSHA1, TypeMD5:
		return 0
	default:
		return 1
	}
}

func lineHasHashContext(line string) bool {
	lower := strings.ToLower(line)
	for _, w := range hashContextWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}

// hashTokenAllowed applies the TI-01 secret-assignment rules to a hex
// token at tokStart within its line (H-1): secret-line and
// assignment-key checks run FIRST, before any hash-keyword exception,
// so HMAC_SHA256_KEY, ADMIN_PASSWORD_MD5 and signing_secret_sha1
// assignments are always rejected.
func hashTokenAllowed(line string, tokStart int) bool {
	if secretLineRe.MatchString(line) {
		return false
	}
	prefix := line[:tokStart]
	if m := hashAssignRe.FindStringSubmatch(prefix); m != nil {
		if secretLineRe.MatchString(m[1]) {
			return false
		}
	}
	return true
}

// hashInStrictShape reports whether the hex token at loc in line sits
// in a strict checksum shape (H-1): sha*sum/shasum output or command,
// an explicit sha256:/sha1:/md5: prefix, or an explicit CLI flag.
func hashInStrictShape(line string, locStart, locEnd int) bool {
	prefix := line[:locStart]
	trimmedPrefix := strings.TrimLeft(prefix, " \t")
	if trimmedPrefix == "" && hashOutputLineRe.MatchString(line) {
		return true
	}
	if hashAlgoPrefixRe.MatchString(prefix) {
		return true
	}
	if hashCLIFlagRe.MatchString(prefix) {
		return true
	}
	if hashSumCmdRe.MatchString(prefix) {
		return true
	}
	return false
}

// ExtractIOCs extracts IOCs from agent events. Only operational kinds are
// scanned; ignored-path events are skipped entirely.
func ExtractIOCs(events []normalize.AgentEvent, allowDomains []string, ignorePaths []string) []IOC {
	scrubber := redact.NewScrubber(ignorePaths)
	seen := map[string]bool{}
	var cands []cand
	seq := 0
	addedThisEvent := 0
	curKindRank := 4
	add := func(ioc IOC) {
		if addedThisEvent >= MaxIOCsPerEvent {
			return
		}
		key := string(ioc.Type) + "|" + ioc.Value
		if seen[key] {
			return
		}
		seen[key] = true
		addedThisEvent++
		cands = append(cands, cand{ioc: ioc, rank: iocRank(ioc), kindRank: curKindRank, seq: seq})
		seq++
	}
	for _, ev := range events {
		if !extractKinds[ev.Kind] {
			continue
		}
		if scrubber.ShouldIgnoreEvent(ev) {
			continue
		}
		// TI-01: scrub EVERY field before ANY extraction so secrets can
		// never become IOCs (and thus never reach providers/cache/UI).
		rawTexts := []string{ev.Text, ev.Target, ev.ToolInput, ev.ToolResult}
		texts := make([]string, len(rawTexts))
		for i, t := range rawTexts {
			scrubbed, _ := scrubber.Text(t)
			texts[i] = scrubbed
		}
		hashKind := ev.Kind == "command.exec" || ev.Kind == "tool.result" || ev.Kind == "network.indicator"
		addedThisEvent = 0
		for _, text := range texts {
			if text == "" {
				continue
			}
			curKindRank = eventKindRank(ev.Kind, text)
			urlSpans := urlRe.FindAllStringIndex(text, -1)
			inURL := func(pos int) bool {
				for _, sp := range urlSpans {
					if pos >= sp[0] && sp[1] > pos {
						return true
					}
				}
				return false
			}
			for _, m := range urlRe.FindAllString(text, -1) {
				if ioc, ok := normalizeURL(m, allowDomains, ev.Kind, false); ok {
					add(ioc)
					// TI-08: also emit the parsed host as its own IOC.
					if ioc.Type == TypeURL {
						if host, ok := hostIOCForURL(ioc.Value, ev.Kind, allowDomains); ok {
							add(host)
						}
					}
				}
			}
			for _, loc := range ipv4Re.FindAllStringIndex(text, -1) {
				if inURL(loc[0]) {
					continue
				}
				if addr, ok := parseIPToken(text[loc[0]:loc[1]]); ok && ipAllowed(addr, false) {
					add(IOC{Type: TypeIP, Value: addr.String(), SourceKind: ev.Kind})
				}
			}
			for _, loc := range ipv6Re.FindAllStringIndex(text, -1) {
				if inURL(loc[0]) {
					continue
				}
				if addr, ok := parseIPToken(text[loc[0]:loc[1]]); ok && addr.Is6() && ipAllowed(addr, false) {
					add(IOC{Type: TypeIP, Value: addr.String(), SourceKind: ev.Kind})
				}
			}
			// TI-07: bare domains only on network.indicator/command.exec
			// lines containing a network verb. Never file.write/edit or
			// generic tool.result/tool.call text.
			if ev.Kind == "network.indicator" || ev.Kind == "command.exec" {
				lineStart := 0
				for _, line := range strings.Split(text, "\n") {
					if networkVerbRe.MatchString(line) {
						for _, loc := range domainRe.FindAllStringIndex(line, -1) {
							if inURL(lineStart + loc[0]) {
								continue
							}
							if loc[0] > 0 && line[loc[0]-1] == '/' {
								continue
							}
							host := strings.ToLower(line[loc[0]:loc[1]])
							host = strings.TrimSuffix(host, ".")
							if isLocalHost(host) || !validDomainChars(host) || !strings.Contains(host, ".") {
								continue
							}
							labels := strings.Split(host, ".")
							if fileExtTLDs[labels[len(labels)-1]] {
								continue
							}
							add(IOC{Type: TypeDomain, Value: host, Allowlisted: isAllowlistedHost(host, allowDomains), SourceKind: ev.Kind})
						}
					}
					lineStart += len(line) + 1
				}
			}
			// TI-01: hashes NEVER from file.write/file.edit; only
			// command.exec, tool.result, network.indicator, same-line
			// hash context, and never on secret-assignment lines.
			if hashKind {
				for _, line := range strings.Split(text, "\n") {
					for _, loc := range hashRe.FindAllStringIndex(line, -1) {
						m := line[loc[0]:loc[1]]
						if !mixedHex(m) || !hashTokenAllowed(line, loc[0]) || !hashInStrictShape(line, loc[0], loc[1]) {
							continue
						}
						if ht, ok := hashTypeFor(m); ok {
							add(IOC{Type: ht, Value: strings.ToLower(m), SourceKind: ev.Kind})
						}
					}
				}
			}
		}
	}
	// TI-08: within a rank, later/recent IOCs win the cap so early decoy
	// IPs cannot crowd out the attack C2 seen near the trigger/egress.
	sort.SliceStable(cands, func(a, b int) bool {
		if cands[a].kindRank != cands[b].kindRank {
			return cands[b].kindRank > cands[a].kindRank
		}
		if cands[a].rank != cands[b].rank {
			return cands[b].rank > cands[a].rank
		}
		return cands[a].seq > cands[b].seq
	})
	if len(cands) > MaxIOCsPerSession {
		cands = cands[:MaxIOCsPerSession]
	}
	out := make([]IOC, 0, len(cands))
	for _, c := range cands {
		out = append(out, c.ioc)
	}
	return out
}

// ParseSingleIOC parses one user-supplied IOC for manual CLI checks.
// Documentation-range IPs are permitted here for testing.
func ParseSingleIOC(raw string) (IOC, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "\"'`")
	s = strings.TrimSpace(s)
	if s == "" {
		return IOC{}, false
	}
	// L-03: try IP parsing BEFORE TrimRight(..., ".,;:)") so a trailing
	// colon in 2001:db8:: is not corrupted.
	if !strings.Contains(s, "://") {
		for _, cand := range []string{s, strings.TrimSuffix(s, ".")} {
			if addr, err := netip.ParseAddr(cand); err == nil && ipAllowed(addr, true) {
				return IOC{Type: TypeIP, Value: addr.String(), SourceKind: "cli"}, true
			}
			if addr, ok := parseIPToken(cand); ok && ipAllowed(addr, true) {
				return IOC{Type: TypeIP, Value: addr.String(), SourceKind: "cli"}, true
			}
			if addr, ok := decodeInetAton(cand); ok && ipAllowed(addr, true) && !strings.Contains(cand, ":") {
				// Only treat a bare number / dotted-numeric token as an
				// encoded IP; decodeInetAton already rejects names.
				return IOC{Type: TypeIP, Value: addr.String(), SourceKind: "cli"}, true
			}
		}
	}
	s = strings.TrimRight(s, ".,;:)")
	if s == "" {
		return IOC{}, false
	}
	if strings.Contains(s, "://") {
		ioc, ok := normalizeURL(s, nil, "cli", true)
		if !ok {
			return IOC{}, false
		}
		// L-03: manual checks never auto-allowlist.
		ioc.Allowlisted = false
		return ioc, true
	}
	if ht, ok := hashTypeFor(s); ok && isHex(s) && mixedHex(s) {
		return IOC{Type: ht, Value: strings.ToLower(s), SourceKind: "cli"}, true
	}
	hostport := s
	host := s
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		_ = hostport
		_ = p
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return IOC{}, false
	}
	if !strings.Contains(host, ".") || isLocalHost(host) || !validDomainChars(host) {
		return IOC{}, false
	}
	labels := strings.Split(host, ".")
	for _, lab := range labels {
		if lab == "" || len(lab) > 63 || strings.HasPrefix(lab, "-") || strings.HasSuffix(lab, "-") {
			return IOC{}, false
		}
	}
	// L-03: manual `ioc check github.com` must actually query providers.
	return IOC{Type: TypeDomain, Value: host, SourceKind: "cli"}, true
}
