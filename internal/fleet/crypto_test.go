package fleet

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPolicyBundleSignVerifyAndAntiRollback(t *testing.T) {
	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	otherPub, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair other: %v", err)
	}

	b := PolicyBundle{
		SchemaVersion: PolicySchemaVersion,
		Version:       3,
		PublishedBy:   "sec-admin",
		HeartbeatSec:  60,
		Sensors: map[string]SensorPolicy{
			"numbat":      {Enabled: true, Mode: "enforce", FailMode: "closed"},
			"defenseclaw": {Enabled: true, Mode: "monitor", FailMode: "closed"},
			"santa":       {Enabled: true, Mode: "enforce"},
		},
		ApprovedFileHashes: map[string]string{
			"/Library/Application Support/Nightjar/config.yaml": strings.Repeat("a", 64),
		},
		ContainmentProfile: "srt",
	}

	signed, err := SignPolicyBundle(b, priv)
	if err != nil {
		t.Fatalf("SignPolicyBundle: %v", err)
	}

	got, err := VerifyPolicyBundle(signed, pub, 3)
	if err != nil {
		t.Fatalf("VerifyPolicyBundle valid: %v", err)
	}
	if got.Version != 3 || got.ContainmentProfile != "srt" {
		t.Fatalf("unexpected verified bundle: %+v", got)
	}

	// Anti-rollback must reject older policy versions.
	if _, err := VerifyPolicyBundle(signed, pub, 4); !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("expected ErrPolicyRollback, got %v", err)
	}

	// Must verify against pinned public key, ignoring envelope PublicKeyB64.
	if _, err := VerifyPolicyBundle(signed, otherPub, 1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong pinned pubkey, got %v", err)
	}

	// Payload tampering must fail signature verification.
	tampered := signed
	tampered.PayloadJSON = append([]byte(nil), signed.PayloadJSON...)
	tampered.PayloadJSON[len(tampered.PayloadJSON)-2] = 'X'
	if _, err := VerifyPolicyBundle(tampered, pub, 1); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered payload, got %v", err)
	}
}

func TestOpaqueTokenAndConstantTimeHash(t *testing.T) {
	plain, hash, err := GenerateOpaqueToken("njf_dev_")
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	if !strings.HasPrefix(plain, "njf_dev_") {
		t.Fatalf("missing prefix: %q", plain)
	}
	if !VerifyTokenHash(plain, hash) {
		t.Fatalf("expected token hash to verify")
	}
	if VerifyTokenHash(plain+"x", hash) {
		t.Fatalf("expected modified token to fail")
	}
	if VerifyTokenHash("", hash) {
		t.Fatalf("expected empty token to fail")
	}
}

func TestMaintenanceTokenScopeAndExpiry(t *testing.T) {
	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	now := time.Date(2027, 1, 1, 14, 0, 0, 0, time.UTC)
	tok, err := MintMaintenanceToken("dev-mac-01", "jayanth", "upgrade hooks", 15*time.Minute, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken: %v", err)
	}

	if err := VerifyMaintenanceToken(tok, "dev-mac-01", pub, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("VerifyMaintenanceToken valid: %v", err)
	}
	if err := VerifyMaintenanceToken(tok, "dev-mac-02", pub, now.Add(5*time.Minute)); !errors.Is(err, ErrTokenDeviceMismatch) {
		t.Fatalf("expected ErrTokenDeviceMismatch, got %v", err)
	}
	if err := VerifyMaintenanceToken(tok, "dev-mac-01", pub, now.Add(16*time.Minute)); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	}
	tampered := tok
	tampered.Reason = "bypass"
	if err := VerifyMaintenanceToken(tampered, "dev-mac-01", pub, now.Add(5*time.Minute)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
}
