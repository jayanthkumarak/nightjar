package pg

import (
	"errors"
	"testing"
	"time"
)

func TestTokenCursorRoundTrip(t *testing.T) {
	ts := time.Date(2026, 12, 18, 10, 30, 0, 123456000, time.UTC)
	encoded := EncodeTokenCursor(ts, "etok_abcdef01")

	cur, err := DecodeTokenCursor(encoded)
	if err != nil {
		t.Fatalf("DecodeTokenCursor failed: %v", err)
	}
	if !cur.CreatedAt.Equal(ts) || cur.ID != "etok_abcdef01" {
		t.Fatalf("got %+v, want ts=%v id=etok_abcdef01", cur, ts)
	}

	badCursors := []string{"", "!!!not-base64!!!", "e30", "eyJjIjoiMjAyNi0xMi0xOFQxMDozMDowMFoifQ"}
	for _, raw := range badCursors {
		if _, err := DecodeTokenCursor(raw); !errors.Is(err, ErrInvalidCursor) {
			t.Fatalf("DecodeTokenCursor(%q) err = %v, want ErrInvalidCursor", raw, err)
		}
	}
}

func TestResolvePolicyConfig(t *testing.T) {
	t.Run("nil policy returns version 0 and built-in defaults", func(t *testing.T) {
		ver, cfg, err := ResolvePolicyConfig(nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ver != 0 {
			t.Fatalf("version = %d, want 0", ver)
		}
		if cfg.EmitMode != "all" || cfg.ContentMode != "preview" || cfg.Enforcement || cfg.NumbatVersion != nil || cfg.RulesBundle != nil || len(cfg.Agents) != 0 {
			t.Fatalf("unexpected defaults: %+v", cfg)
		}
	})

	t.Run("policy overrides defaults including target numbat_version", func(t *testing.T) {
		p := &Policy{
			ID:      "pol_1",
			Version: 3,
			JSON:    []byte(`{"agents":["claude","cursor"],"emit_mode":"findings","content_mode":"full","numbat_version":"0.5.0","rules_bundle":"bundle_v2","enforcement":true}`),
		}
		ver, cfg, err := ResolvePolicyConfig(p)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ver != 3 {
			t.Fatalf("version = %d, want 3", ver)
		}
		if len(cfg.Agents) != 2 || cfg.Agents[0] != "claude" || cfg.Agents[1] != "cursor" {
			t.Fatalf("agents = %v, want [claude cursor]", cfg.Agents)
		}
		if cfg.EmitMode != "findings" || cfg.ContentMode != "full" || !cfg.Enforcement {
			t.Fatalf("unexpected overrides: %+v", cfg)
		}
		if cfg.NumbatVersion == nil || *cfg.NumbatVersion != "0.5.0" {
			t.Fatalf("numbat_version = %v, want 0.5.0", cfg.NumbatVersion)
		}
		if cfg.RulesBundle == nil || *cfg.RulesBundle != "bundle_v2" {
			t.Fatalf("rules_bundle = %v, want bundle_v2", cfg.RulesBundle)
		}
	})

	t.Run("invalid policy JSON returns error", func(t *testing.T) {
		p := &Policy{ID: "pol_bad", Version: 1, JSON: []byte(`{not-json`)}
		if _, _, err := ResolvePolicyConfig(p); err == nil {
			t.Fatal("expected error for invalid JSON")
		}
	})
}

func TestParseClientIP(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "192.0.2.1:54321", want: "192.0.2.1"},
		{raw: "203.0.113.5, 10.0.0.1", want: "203.0.113.5"},
		{raw: "[2001:db8::1]:8080", want: "2001:db8::1"},
		{raw: "not-an-ip", want: ""},
	}
	for _, tc := range tests {
		got := ParseClientIP(tc.raw)
		if tc.want == "" {
			if got != nil {
				t.Fatalf("ParseClientIP(%q) = %q, want nil", tc.raw, *got)
			}
			continue
		}
		if got == nil || *got != tc.want {
			t.Fatalf("ParseClientIP(%q) = %v, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestAuditPayloadRedaction(t *testing.T) {
	tok := EnrolmentToken{
		ID:        "etok_1",
		Uses:      0,
		CreatedAt: time.Now().UTC(),
	}
	tp := TokenAuditPayload(tok)
	if _, hasHash := tp["hash"]; hasHash {
		t.Fatal("TokenAuditPayload must never include hash")
	}
	if _, hasToken := tp["token"]; hasToken {
		t.Fatal("TokenAuditPayload must never include plaintext token")
	}

	dev := Device{
		ID:         "d_1",
		Hostname:   "host-1",
		OS:         "darwin",
		Arch:       "arm64",
		MachineRef: "serial-1",
		Mode:       "full",
		SecretHash: "enc:v1:SECRET_CIPHERTEXT",
		Health:     "ok",
	}
	dp := DeviceAuditPayload(dev, "etok_1")
	if _, hasSecret := dp["secret_hash"]; hasSecret {
		t.Fatal("DeviceAuditPayload must never include secret_hash")
	}
	if _, hasPlain := dp["device_secret"]; hasPlain {
		t.Fatal("DeviceAuditPayload must never include device_secret")
	}
	if dp["token_id"] != "etok_1" {
		t.Fatalf("token_id = %v, want etok_1", dp["token_id"])
	}
}
