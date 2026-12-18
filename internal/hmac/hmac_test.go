package hmac

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func testCipher(t *testing.T) *SecretCipher {
	t.Helper()
	key := make([]byte, MasterKeyBytes)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := NewSecretCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParseMasterKey(t *testing.T) {
	goodKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	shortKey := base64.StdEncoding.EncodeToString(make([]byte, 16))

	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "valid 32 bytes", input: goodKey, wantErr: false},
		{name: "empty", input: "", wantErr: true},
		{name: "invalid base64", input: "!!!not-base64!!!", wantErr: true},
		{name: "wrong length", input: shortKey, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseMasterKey(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.input)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != MasterKeyBytes {
				t.Fatalf("len = %d, want %d", len(got), MasterKeyBytes)
			}
		})
	}
}

func TestSecretCipherRoundTripAndAAD(t *testing.T) {
	c := testCipher(t)
	secret, err := GenerateDeviceSecret()
	if err != nil {
		t.Fatal(err)
	}

	enc1, err := c.Encrypt("d_0123456789abcdef", secret)
	if err != nil {
		t.Fatal(err)
	}
	enc2, err := c.Encrypt("d_0123456789abcdef", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc1, SecretPrefix) {
		t.Fatalf("encrypted value %q missing %q prefix", enc1, SecretPrefix)
	}
	if enc1 == enc2 {
		t.Fatal("two encryptions of same secret produced identical ciphertext; nonce not random")
	}

	got, err := c.Decrypt("d_0123456789abcdef", enc1)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if got != secret {
		t.Fatalf("decrypted = %q, want %q", got, secret)
	}

	// Cross-device ciphertext substitution must fail AAD check.
	if _, err := c.Decrypt("d_fedcba9876543210", enc1); err == nil {
		t.Fatal("expected AAD mismatch error when decrypting under different device_id")
	}

	// Error cases.
	if _, err := c.Encrypt("", secret); err == nil {
		t.Fatal("expected error for empty device_id")
	}
	if _, err := c.Encrypt("d_1", ""); err == nil {
		t.Fatal("expected error for empty plaintext")
	}
	if _, err := c.Decrypt("", enc1); err == nil {
		t.Fatal("expected error for empty device_id on decrypt")
	}
	if _, err := c.Decrypt("d_1", "plain_secret"); err == nil {
		t.Fatal("expected error for missing prefix")
	}
	if _, err := c.Decrypt("d_1", SecretPrefix+"!!!bad!!!"); err == nil {
		t.Fatal("expected error for bad base64")
	}
	if _, err := c.Decrypt("d_1", SecretPrefix+base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected error for short ciphertext")
	}
	if _, err := NewSecretCipher([]byte("short")); err == nil {
		t.Fatal("expected error for invalid key length")
	}
}

func TestGeneratorsAndHMAC(t *testing.T) {
	tok, digest, err := GenerateEnrolmentToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, TokenPrefix) {
		t.Fatalf("token %q missing prefix %q", tok, TokenPrefix)
	}
	if len(digest) != 64 || HashToken(tok) != digest {
		t.Fatalf("digest mismatch: len=%d", len(digest))
	}

	devID, err := GenerateDeviceID()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(devID, "d_") || len(devID) != 18 {
		t.Fatalf("device id = %q, want d_ + 16 hex chars", devID)
	}

	sig := ComputeSignature("my-secret", "1700000000", []byte(`{"ok":true}`))
	if !VerifySignature("my-secret", "1700000000", []byte(`{"ok":true}`), sig) {
		t.Fatal("expected valid signature to verify")
	}
	if VerifySignature("my-secret", "1700000000", []byte(`{"ok":false}`), sig) {
		t.Fatal("tampered body must fail verification")
	}
	if VerifySignature("my-secret", "1700000000", []byte(`{"ok":true}`), "badprefix") {
		t.Fatal("missing sha256= prefix must fail verification")
	}
	if VerifySignature("my-secret", "1700000000", []byte(`{"ok":true}`), "sha256=zzzz") {
		t.Fatal("invalid hex must fail verification")
	}
}

type stubLookup struct {
	secrets map[string]struct {
		ct      string
		revoked bool
	}
	err error
}

func (s *stubLookup) LookupDeviceSecret(_ context.Context, deviceID string) (string, bool, bool, error) {
	if s.err != nil {
		return "", false, false, s.err
	}
	entry, ok := s.secrets[deviceID]
	if !ok {
		return "", false, false, nil
	}
	return entry.ct, entry.revoked, true, nil
}

func TestHMACMiddleware(t *testing.T) {
	c := testCipher(t)
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	tsNow := strconv.FormatInt(now.Unix(), 10)
	tsStale := strconv.FormatInt(now.Add(-301*time.Second).Unix(), 10)
	tsFuture := strconv.FormatInt(now.Add(301*time.Second).Unix(), 10)

	activeSecret := "active-device-secret"
	activeCT, err := c.Encrypt("d_active", activeSecret)
	if err != nil {
		t.Fatal(err)
	}
	revokedCT, err := c.Encrypt("d_revoked", "revoked-secret")
	if err != nil {
		t.Fatal(err)
	}

	lookup := &stubLookup{
		secrets: map[string]struct {
			ct      string
			revoked bool
		}{
			"d_active":  {ct: activeCT, revoked: false},
			"d_revoked": {ct: revokedCT, revoked: true},
		},
	}

	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	var gotDeviceID string
	var gotBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotDeviceID, _ = DeviceIDFromContext(r.Context())
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusOK)
	})

	mw := Middleware(MiddlewareConfig{
		Lookup:       lookup,
		Cipher:       c,
		Metrics:      metrics,
		Logger:       logger,
		MaxBodyBytes: 64,
		Now:          func() time.Time { return now },
	})(next)

	t.Run("valid POST restores body and sets device_id", func(t *testing.T) {
		body := `{"agent_version":"0.1.0"}`
		req := httptest.NewRequest(http.MethodPost, "/v1/agent/heartbeat", strings.NewReader(body))
		req.Header.Set(HeaderDeviceID, "d_active")
		req.Header.Set(HeaderTimestamp, tsNow)
		req.Header.Set(HeaderSignature, ComputeSignature(activeSecret, tsNow, []byte(body)))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
		if gotDeviceID != "d_active" || gotBody != body {
			t.Fatalf("got device=%q body=%q, want d_active / %q", gotDeviceID, gotBody, body)
		}
	})

	t.Run("valid GET with empty body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/agent/config", nil)
		req.Header.Set(HeaderDeviceID, "d_active")
		req.Header.Set(HeaderTimestamp, tsNow)
		req.Header.Set(HeaderSignature, ComputeSignature(activeSecret, tsNow, nil))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("missing header returns 401", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/agent/config", nil)
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401", rec.Code)
		}
	})

	t.Run("stale past and future timestamps return 401", func(t *testing.T) {
		for _, ts := range []string{tsStale, tsFuture, "not-a-number"} {
			req := httptest.NewRequest(http.MethodGet, "/v1/agent/config", nil)
			req.Header.Set(HeaderDeviceID, "d_active")
			req.Header.Set(HeaderTimestamp, ts)
			req.Header.Set(HeaderSignature, ComputeSignature(activeSecret, ts, nil))
			rec := httptest.NewRecorder()
			mw.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("ts=%s status = %d, want 401", ts, rec.Code)
			}
		}
	})

	t.Run("unknown device and bad signature return identical 401 body", func(t *testing.T) {
		reqUnknown := httptest.NewRequest(http.MethodGet, "/v1/agent/config", nil)
		reqUnknown.Header.Set(HeaderDeviceID, "d_unknown")
		reqUnknown.Header.Set(HeaderTimestamp, tsNow)
		reqUnknown.Header.Set(HeaderSignature, ComputeSignature("wrong", tsNow, nil))
		recUnknown := httptest.NewRecorder()
		mw.ServeHTTP(recUnknown, reqUnknown)

		reqBadSig := httptest.NewRequest(http.MethodPost, "/v1/agent/heartbeat", strings.NewReader(`{"a":1}`))
		reqBadSig.Header.Set(HeaderDeviceID, "d_active")
		reqBadSig.Header.Set(HeaderTimestamp, tsNow)
		reqBadSig.Header.Set(HeaderSignature, ComputeSignature("wrong-secret", tsNow, []byte(`{"a":1}`)))
		recBadSig := httptest.NewRecorder()
		mw.ServeHTTP(recBadSig, reqBadSig)

		if recUnknown.Code != http.StatusUnauthorized || recBadSig.Code != http.StatusUnauthorized {
			t.Fatalf("codes = %d / %d, want 401 / 401", recUnknown.Code, recBadSig.Code)
		}
		if recUnknown.Body.String() != recBadSig.Body.String() {
			t.Fatalf("401 bodies differ:\nunknown: %s\nbad_sig: %s", recUnknown.Body.String(), recBadSig.Body.String())
		}
	})

	t.Run("revoked device returns 403", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/v1/agent/config", nil)
		req.Header.Set(HeaderDeviceID, "d_revoked")
		req.Header.Set(HeaderTimestamp, tsNow)
		req.Header.Set(HeaderSignature, ComputeSignature("revoked-secret", tsNow, nil))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", rec.Code)
		}
	})

	t.Run("oversized body returns 413", func(t *testing.T) {
		big := bytes.Repeat([]byte("a"), 128)
		req := httptest.NewRequest(http.MethodPost, "/v1/agent/inventory", bytes.NewReader(big))
		req.Header.Set(HeaderDeviceID, "d_active")
		req.Header.Set(HeaderTimestamp, tsNow)
		req.Header.Set(HeaderSignature, ComputeSignature(activeSecret, tsNow, big))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", rec.Code)
		}
	})

	t.Run("lookup error returns 500", func(t *testing.T) {
		lookup.err = errors.New("db down")
		defer func() { lookup.err = nil }()
		req := httptest.NewRequest(http.MethodGet, "/v1/agent/config", nil)
		req.Header.Set(HeaderDeviceID, "d_active")
		req.Header.Set(HeaderTimestamp, tsNow)
		req.Header.Set(HeaderSignature, ComputeSignature(activeSecret, tsNow, nil))
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
	})

	if got := testutil.ToFloat64(metrics.AgentAuthFailures.WithLabelValues("bad_signature")); got != 1 {
		t.Fatalf("bad_signature counter = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.AgentAuthFailures.WithLabelValues("revoked_device")); got != 1 {
		t.Fatalf("revoked_device counter = %v, want 1", got)
	}
}
