package fleet

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

func w3WriteJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encode test response: %v", err)
	}
}

func w3TestPolicy(version int64, hashes map[string]string) PolicyBundle {
	return PolicyBundle{
		SchemaVersion:      PolicySchemaVersion,
		Version:            version,
		PublishedBy:        "sec-admin",
		HeartbeatSec:       60,
		Sensors:            map[string]SensorPolicy{"numbat": {Enabled: true, Mode: "enforce", FailMode: "closed"}},
		ApprovedFileHashes: hashes,
	}
}

func TestFleetEndpointClientConfigValidationAndTLSDefaults(t *testing.T) {
	rejected := []string{
		"",
		"http://fleet.example.com",
		"http://127.0.0.1.evil.example",
		"http://localhost.evil.example",
		"ftp://127.0.0.1:8080",
		"https://",
		"http://user:pass@127.0.0.1:8080",
	}
	for _, raw := range rejected {
		if _, err := NewFleetClient(ClientConfig{BaseURL: raw}); err == nil {
			t.Errorf("NewFleetClient(%q) expected error, got nil", raw)
		}
	}

	allowed := []string{
		"https://fleet.example.com",
		"https://fleet.example.com/",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
	}
	for _, raw := range allowed {
		c, err := NewFleetClient(ClientConfig{BaseURL: raw})
		if err != nil {
			t.Errorf("NewFleetClient(%q) unexpected error: %v", raw, err)
			continue
		}
		if c.httpClient == nil || c.httpClient.Timeout != 20*time.Second {
			t.Errorf("client for %q missing explicit 20s timeout", raw)
			continue
		}
		tr, ok := c.httpClient.Transport.(*http.Transport)
		if !ok {
			t.Errorf("client for %q transport is %T, want *http.Transport", raw, c.httpClient.Transport)
			continue
		}
		if tr.TLSClientConfig == nil {
			t.Errorf("client for %q TLSClientConfig is nil", raw)
			continue
		}
		if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			t.Errorf("client for %q TLS MinVersion below TLS 1.2", raw)
		}
		if strings.HasSuffix(c.baseURL, "/") {
			t.Errorf("baseURL %q was not normalized without a trailing slash", c.baseURL)
		}
	}
}

func TestFleetEndpointClientCustomHTTPClientTimeoutHandling(t *testing.T) {
	zeroTimeout := &http.Client{Transport: &http.Transport{}}
	c, err := NewFleetClient(ClientConfig{BaseURL: "https://fleet.example.com", HTTPClient: zeroTimeout})
	if err != nil {
		t.Fatalf("NewFleetClient zero-timeout custom: %v", err)
	}
	if c.httpClient == zeroTimeout {
		t.Fatal("expected zero-timeout custom client to be wrapped with an explicit timeout")
	}
	if c.httpClient.Timeout != 20*time.Second {
		t.Fatalf("wrapped client timeout = %s, want 20s", c.httpClient.Timeout)
	}
	if zeroTimeout.Timeout != 0 {
		t.Fatalf("caller-supplied client must not be mutated, timeout = %s", zeroTimeout.Timeout)
	}

	timed := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}
	c2, err := NewFleetClient(ClientConfig{BaseURL: "https://fleet.example.com", HTTPClient: timed})
	if err != nil {
		t.Fatalf("NewFleetClient timed custom: %v", err)
	}
	if c2.httpClient != timed {
		t.Fatal("expected caller-supplied client with explicit timeout to be used as-is")
	}
}

func TestFleetEndpointClientEnrollPinsKeyAndVerifiesPolicy(t *testing.T) {
	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	policy := w3TestPolicy(4, map[string]string{"/etc/nightjar/agent.yaml": strings.Repeat("a", 64)})
	signed, err := SignPolicyBundle(policy, priv)
	if err != nil {
		t.Fatalf("SignPolicyBundle: %v", err)
	}

	var mu sync.Mutex
	var gotRequest EnrollRequest
	var gotAuth string
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req EnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode enroll request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotRequest = req
		mu.Unlock()
		w3WriteJSON(t, w, http.StatusOK, EnrollResponse{
			DeviceID:        "dev-123",
			DeviceToken:     "njf_dev_secret",
			PolicyPublicKey: EncodePublicKey(pub),
			LatestPolicy:    &signed,
		})
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	resp, err := c.Enroll(context.Background(), EnrollRequest{
		EnrollmentToken: "njf_enr_boot",
		DeviceID:        "dev-123",
		Hostname:        "laptop-1",
		OS:              "darwin",
		Arch:            "arm64",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("Enroll: %v", err)
	}
	if resp.DeviceID != "dev-123" || resp.DeviceToken != "njf_dev_secret" {
		t.Fatalf("unexpected enroll response: %+v", resp)
	}

	mu.Lock()
	path, auth, req := gotPath, gotAuth, gotRequest
	mu.Unlock()
	if path != fleetAPIEnrollPath {
		t.Errorf("enroll path = %q, want %q", path, fleetAPIEnrollPath)
	}
	if auth != "" {
		t.Errorf("enroll must not send a device bearer token, got %q", auth)
	}
	if req.EnrollmentToken != "njf_enr_boot" || req.Hostname != "laptop-1" || req.AgentVersion != "0.1.0" {
		t.Errorf("unexpected enroll request payload: %+v", req)
	}

	deviceID, token, pinned := c.snapshotAuth()
	if deviceID != "dev-123" {
		t.Errorf("client deviceID = %q, want dev-123", deviceID)
	}
	if token != "njf_dev_secret" {
		t.Errorf("client deviceToken = %q, want njf_dev_secret", token)
	}
	if !bytes.Equal(pinned, pub) {
		t.Errorf("client did not pin the policy public key returned by enroll")
	}
}

func TestFleetEndpointClientEnrollRejectsInvalidPolicy(t *testing.T) {
	pub, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	_, wrongPriv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair wrong: %v", err)
	}
	// Signed by a different key than the one advertised/pinned.
	signed, err := SignPolicyBundle(w3TestPolicy(1, nil), wrongPriv)
	if err != nil {
		t.Fatalf("SignPolicyBundle: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w3WriteJSON(t, w, http.StatusOK, EnrollResponse{
			DeviceID:        "dev-123",
			DeviceToken:     "njf_dev_secret",
			PolicyPublicKey: EncodePublicKey(pub),
			LatestPolicy:    &signed,
		})
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	if _, err := c.Enroll(context.Background(), EnrollRequest{EnrollmentToken: "njf_enr_boot"}); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature from enroll policy verification, got %v", err)
	}
	deviceID, token, pinned := c.snapshotAuth()
	if deviceID != "" || token != "" || pinned != nil {
		t.Fatalf("failed enroll must not mutate client credentials, got id=%q token=%q pinned=%v", deviceID, token, pinned)
	}
}

func TestFleetEndpointClientEnrollRejectsMissingFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Missing device_token and malformed/invalid public key.
		w3WriteJSON(t, w, http.StatusOK, EnrollResponse{
			DeviceID:        "dev-123",
			PolicyPublicKey: "not-base64!!",
		})
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	if _, err := c.Enroll(context.Background(), EnrollRequest{EnrollmentToken: "njf_enr_boot"}); err == nil {
		t.Fatal("expected enroll to reject response missing device_token")
	}
	if token := c.deviceBearer(); token != "" {
		t.Fatalf("failed enroll must not set device token, got %q", token)
	}
}

func TestFleetEndpointClientHeartbeatVerifiesPolicyAndRejectsRollback(t *testing.T) {
	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	policyV3 := w3TestPolicy(3, map[string]string{"/etc/nightjar/agent.yaml": strings.Repeat("b", 64)})
	signedV3, err := SignPolicyBundle(policyV3, priv)
	if err != nil {
		t.Fatalf("SignPolicyBundle v3: %v", err)
	}

	var mu sync.Mutex
	mode := "ok"
	latest := signedV3
	gotAuth := ""
	var gotReq HeartbeatRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fleetAPIHeartbeatPath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req HeartbeatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode heartbeat request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		currentMode := mode
		currentLatest := latest
		gotAuth = r.Header.Get("Authorization")
		gotReq = req
		mu.Unlock()

		switch currentMode {
		case "ok":
			w3WriteJSON(t, w, http.StatusOK, HeartbeatResponse{
				Status:       DeviceStatusActive,
				ServerTime:   time.Now().UTC(),
				LatestPolicy: &currentLatest,
			})
		case "no_policy":
			w3WriteJSON(t, w, http.StatusOK, HeartbeatResponse{
				Status:     DeviceStatusActive,
				ServerTime: time.Now().UTC(),
			})
		case "revoked403":
			http.Error(w, "device revoked", http.StatusForbidden)
		case "revoked200":
			w3WriteJSON(t, w, http.StatusOK, HeartbeatResponse{
				Status:     DeviceStatusRevoked,
				ServerTime: time.Now().UTC(),
			})
		default:
			http.Error(w, "unknown test mode", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{
		BaseURL:            srv.URL,
		DeviceID:           "dev-123",
		DeviceToken:        "tok-123",
		PinnedPolicyPubKey: pub,
	})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}

	// Current policy is v2, server offers v3: minVersion = 3, accepted.
	resp, bundle, err := c.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "0.1.0", PolicyVersion: 2})
	if err != nil {
		t.Fatalf("Heartbeat v2 -> v3: %v", err)
	}
	if resp.Status != DeviceStatusActive {
		t.Errorf("heartbeat status = %q, want active", resp.Status)
	}
	if bundle == nil || bundle.Version != 3 {
		t.Fatalf("expected verified policy bundle v3, got %+v", bundle)
	}
	if len(bundle.ApprovedFileHashes) != 1 {
		t.Errorf("verified bundle missing approved hashes: %+v", bundle)
	}

	mu.Lock()
	auth, req := gotAuth, gotReq
	mu.Unlock()
	if auth != "Bearer tok-123" {
		t.Errorf("heartbeat Authorization = %q, want Bearer tok-123", auth)
	}
	if req.PolicyVersion != 2 || req.AgentVersion != "0.1.0" {
		t.Errorf("unexpected heartbeat request payload: %+v", req)
	}

	// Current policy is already v3, server offers v3 again: minVersion = 4, so
	// the anti-rollback guard must reject the downgrade/replay.
	_, bundle, err = c.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "0.1.0", PolicyVersion: 3})
	if !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("expected ErrPolicyRollback when server offers v3 to a v3 endpoint, got %v", err)
	}
	if bundle != nil {
		t.Fatalf("rollback must not return a policy bundle, got %+v", bundle)
	}

	// A different pinned key must reject the signature.
	otherPub, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair other: %v", err)
	}
	wrongKeyClient, err := NewFleetClient(ClientConfig{
		BaseURL:            srv.URL,
		DeviceID:           "dev-123",
		DeviceToken:        "tok-123",
		PinnedPolicyPubKey: otherPub,
	})
	if err != nil {
		t.Fatalf("NewFleetClient wrong key: %v", err)
	}
	_, bundle, err = wrongKeyClient.Heartbeat(context.Background(), HeartbeatRequest{PolicyVersion: 2})
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature with wrong pinned key, got %v", err)
	}
	if bundle != nil {
		t.Fatalf("invalid signature must not return a policy bundle, got %+v", bundle)
	}

	// No policy offered -> nil bundle, no error.
	mu.Lock()
	mode = "no_policy"
	mu.Unlock()
	resp, bundle, err = c.Heartbeat(context.Background(), HeartbeatRequest{PolicyVersion: 2})
	if err != nil {
		t.Fatalf("Heartbeat without policy: %v", err)
	}
	if bundle != nil {
		t.Fatalf("expected nil bundle when server offers no policy, got %+v", bundle)
	}
	if resp.Status != DeviceStatusActive {
		t.Errorf("heartbeat status = %q, want active", resp.Status)
	}

	// HTTP 403 maps to ErrDeviceRevoked.
	mu.Lock()
	mode = "revoked403"
	mu.Unlock()
	if _, _, err := c.Heartbeat(context.Background(), HeartbeatRequest{PolicyVersion: 2}); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("expected ErrDeviceRevoked on HTTP 403, got %v", err)
	}

	// 200 with status=revoked also maps to ErrDeviceRevoked.
	mu.Lock()
	mode = "revoked200"
	mu.Unlock()
	if _, _, err := c.Heartbeat(context.Background(), HeartbeatRequest{PolicyVersion: 2}); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("expected ErrDeviceRevoked on status=revoked, got %v", err)
	}
}

func TestFleetEndpointClientHeartbeatRequiresTokenAndPinnedKey(t *testing.T) {
	signed := SignedPolicyBundle{
		Version:      1,
		PayloadJSON:  []byte(`{"schema_version":1,"version":1,"heartbeat_sec":60}`),
		SignatureB64: "AAAA",
		PublicKeyB64: "AAAA",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w3WriteJSON(t, w, http.StatusOK, HeartbeatResponse{
			Status:       DeviceStatusActive,
			ServerTime:   time.Now().UTC(),
			LatestPolicy: &signed,
		})
	}))
	defer srv.Close()

	// Missing device token: fail before hitting the network.
	noToken, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	if _, _, err := noToken.Heartbeat(context.Background(), HeartbeatRequest{PolicyVersion: 0}); err == nil {
		t.Fatal("expected error when device token is missing")
	}

	// Token present but no pinned policy key: cannot verify the offered policy.
	noPin, err := NewFleetClient(ClientConfig{BaseURL: srv.URL, DeviceToken: "tok-123"})
	if err != nil {
		t.Fatalf("NewFleetClient no pin: %v", err)
	}
	if _, bundle, err := noPin.Heartbeat(context.Background(), HeartbeatRequest{PolicyVersion: 0}); err == nil || bundle != nil {
		t.Fatalf("expected pinned-key error, got bundle=%+v err=%v", bundle, err)
	}
}

type w3ShipState struct {
	mu          sync.Mutex
	alertAuth   string
	alertReq    AlertIngestRequest
	tamperAuth  string
	tamperReq   TamperIngestRequest
	tamperNoCon bool
}

func TestFleetEndpointClientShipAlertsAndTamper(t *testing.T) {
	state := &w3ShipState{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case fleetAPIAlertsPath:
			var req AlertIngestRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode alert ingest: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			state.mu.Lock()
			state.alertReq = req
			state.alertAuth = r.Header.Get("Authorization")
			state.mu.Unlock()
			w3WriteJSON(t, w, http.StatusOK, map[string]int{"accepted": len(req.Alerts)})
		case fleetAPITamperPath:
			var req TamperIngestRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode tamper ingest: %v", err)
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			state.mu.Lock()
			state.tamperReq = req
			state.tamperAuth = r.Header.Get("Authorization")
			noContent := state.tamperNoCon
			state.mu.Unlock()
			if noContent {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w3WriteJSON(t, w, http.StatusOK, map[string]int{"stored": len(req.Events)})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL, DeviceID: "dev-1", DeviceToken: "tok-1"})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}

	alerts := []store.AlertRecord{
		{AlertID: "alert-1", Agent: "claude-code", Verdict: "malicious", Severity: "high"},
		{AlertID: "alert-2", Agent: "codex", Verdict: "suspicious", Severity: "medium"},
	}
	n, err := c.ShipAlerts(context.Background(), "numbat", alerts)
	if err != nil {
		t.Fatalf("ShipAlerts: %v", err)
	}
	if n != 2 {
		t.Fatalf("ShipAlerts count = %d, want 2", n)
	}

	state.mu.Lock()
	alertReq, alertAuth := state.alertReq, state.alertAuth
	state.mu.Unlock()
	if alertAuth != "Bearer tok-1" {
		t.Errorf("ShipAlerts Authorization = %q, want Bearer tok-1", alertAuth)
	}
	if alertReq.SensorKind != "numbat" || len(alertReq.Alerts) != 2 || alertReq.Alerts[0].AlertID != "alert-1" {
		t.Errorf("unexpected alert ingest payload: %+v", alertReq)
	}

	events := []store.TamperEvent{
		{Kind: "approved_file_drift", Target: "/etc/nightjar/agent.yaml", Detail: "drift"},
	}
	n, err = c.ShipTamper(context.Background(), "tamper-monitor", events)
	if err != nil {
		t.Fatalf("ShipTamper: %v", err)
	}
	if n != 1 {
		t.Fatalf("ShipTamper count = %d, want 1", n)
	}

	state.mu.Lock()
	tamperReq, tamperAuth := state.tamperReq, state.tamperAuth
	state.mu.Unlock()
	if tamperAuth != "Bearer tok-1" {
		t.Errorf("ShipTamper Authorization = %q, want Bearer tok-1", tamperAuth)
	}
	if tamperReq.SensorKind != "tamper-monitor" || len(tamperReq.Events) != 1 || tamperReq.Events[0].Target != "/etc/nightjar/agent.yaml" {
		t.Errorf("unexpected tamper ingest payload: %+v", tamperReq)
	}

	// A 204 No Content acknowledgement falls back to the submitted batch size.
	state.mu.Lock()
	state.tamperNoCon = true
	state.mu.Unlock()
	twoEvents := []store.TamperEvent{
		{Kind: "approved_file_missing", Target: "/etc/a"},
		{Kind: "approved_file_unreadable", Target: "/etc/b"},
	}
	n, err = c.ShipTamper(context.Background(), "tamper-monitor", twoEvents)
	if err != nil {
		t.Fatalf("ShipTamper 204: %v", err)
	}
	if n != 2 {
		t.Fatalf("ShipTamper 204 count = %d, want fallback 2", n)
	}

	// Unenrolled client must fail before making a request.
	un, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient unenrolled: %v", err)
	}
	if _, err := un.ShipAlerts(context.Background(), "numbat", alerts); err == nil {
		t.Fatal("expected ShipAlerts to require a device token")
	}
	if _, err := un.ShipTamper(context.Background(), "tamper-monitor", events); err == nil {
		t.Fatal("expected ShipTamper to require a device token")
	}
}

func TestFleetEndpointClientSurfacesAPIErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "backend exploded", http.StatusInternalServerError)
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL, DeviceID: "dev-1", DeviceToken: "super-secret-token"})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	_, err = c.ShipAlerts(context.Background(), "numbat", []store.AlertRecord{{AlertID: "a1"}})
	if err == nil {
		t.Fatal("expected error for HTTP 500 response")
	}
	if !strings.Contains(err.Error(), "HTTP 500") || !strings.Contains(err.Error(), "backend exploded") {
		t.Fatalf("error should include status and body snippet, got %q", err.Error())
	}
	if strings.Contains(err.Error(), "super-secret-token") {
		t.Fatalf("error must not leak the device bearer token: %q", err.Error())
	}
}

func TestBrokerDeciderClientScoreAndBudgetCap(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	var gotReq BrokerDecideRequest
	budgetExceeded := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fleetAPIBrokerDecidePath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		exceeded := budgetExceeded
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		if exceeded {
			http.Error(w, "device budget exceeded", http.StatusTooManyRequests)
			return
		}
		var req BrokerDecideRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode broker decide request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotReq = req
		mu.Unlock()

		noul := 0.91
		w3WriteJSON(t, w, http.StatusOK, decider.Response{
			Model: "guardian-1-decider",
			Answers: map[string]decider.Answer{
				"is_malicious": {Type: "noul", Noul: &noul},
			},
			Usage: decider.Usage{InputTokens: 120, OutputTokens: 8},
		})
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL, DeviceID: "dev-1", DeviceToken: "dev-token"})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	broker := &BrokerDeciderClient{Client: c}

	slice := hunt.EvidenceSlice{
		SessionKey:    "sess-1",
		SessionTreeID: "tree-1",
		Agent:         "claude-code",
		Content:       "redacted evidence",
		ContentHash:   "abc123",
		EventCount:    3,
	}
	hits := []hunt.Hit{{HuntID: "hunt-1", Severity: "high", Category: "credential_access", Confidence: 0.8, Summary: "suspicious read"}}

	resp, err := broker.Score(context.Background(), slice, hits)
	if err != nil {
		t.Fatalf("Score: %v", err)
	}
	if resp.Model != "guardian-1-decider" || resp.Noul("is_malicious") != 0.91 {
		t.Fatalf("unexpected decider response: %+v", resp)
	}
	if resp.Usage.InputTokens != 120 || resp.Usage.OutputTokens != 8 {
		t.Fatalf("unexpected decider usage: %+v", resp.Usage)
	}

	mu.Lock()
	auth, req := gotAuth, gotReq
	mu.Unlock()
	if auth != "Bearer dev-token" {
		t.Errorf("Score Authorization = %q, want Bearer dev-token", auth)
	}
	if req.Slice.SessionKey != "sess-1" || req.Slice.Agent != "claude-code" || len(req.Hits) != 1 || req.Hits[0].HuntID != "hunt-1" {
		t.Errorf("unexpected broker decide payload: %+v", req)
	}

	// HTTP 429 maps to decider.ErrBudgetExceeded.
	mu.Lock()
	budgetExceeded = true
	mu.Unlock()
	if _, err := broker.Score(context.Background(), slice, hits); !errors.Is(err, decider.ErrBudgetExceeded) {
		t.Fatalf("expected decider.ErrBudgetExceeded on HTTP 429, got %v", err)
	}

	var nilBroker *BrokerDeciderClient
	if _, err := nilBroker.Score(context.Background(), slice, hits); err == nil {
		t.Fatal("expected error from nil BrokerDeciderClient")
	}
	unenrolled, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient unenrolled: %v", err)
	}
	if _, err := (&BrokerDeciderClient{Client: unenrolled}).Score(context.Background(), slice, hits); err == nil {
		t.Fatal("expected error from unenrolled BrokerDeciderClient")
	}
}

func TestBrokerTriageRunnerRunL2AndL3(t *testing.T) {
	var mu sync.Mutex
	var requests []BrokerTriageRequest
	var auths []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fleetAPIBrokerTriagePath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req BrokerTriageRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode broker triage request: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		requests = append(requests, req)
		auths = append(auths, r.Header.Get("Authorization"))
		mu.Unlock()

		w3WriteJSON(t, w, http.StatusOK, triage.Report{
			TriageDisposition:  "true_positive",
			Severity:           "high",
			Headline:           "Agent read credentials then uploaded archive",
			Summary:            "Confirmed credential access.",
			AttackNarrative:    "The agent read a secrets file and uploaded it.",
			AffectedTargets:    []string{"~/.aws/credentials"},
			RecommendedActions: []string{"Quarantine host"},
			Confidence:         0.88,
			Tier:               req.Tier,
			Model:              "broker",
		})
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL, DeviceID: "dev-1", DeviceToken: "dev-token"})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	runner := &BrokerTriageRunner{Client: c}

	pkt := triage.Packet{
		SessionKey:    "sess-1",
		Agent:         "claude-code",
		HuntHits:      []hunt.Hit{{HuntID: "hunt-1"}},
		EvidenceSlice: hunt.EvidenceSlice{SessionKey: "sess-1", Content: "redacted"},
	}

	l2, err := runner.RunL2(context.Background(), pkt)
	if err != nil {
		t.Fatalf("RunL2: %v", err)
	}
	if l2.TriageDisposition != "true_positive" || l2.Tier != "l2" || l2.Confidence != 0.88 {
		t.Fatalf("unexpected L2 report: %+v", l2)
	}

	l3, err := runner.RunL3(context.Background(), pkt, &l2, "l2 and guardian disagree on exfiltration")
	if err != nil {
		t.Fatalf("RunL3: %v", err)
	}
	if l3.Tier != "l3" || l3.TriageDisposition != "true_positive" {
		t.Fatalf("unexpected L3 report: %+v", l3)
	}

	mu.Lock()
	reqs := append([]BrokerTriageRequest(nil), requests...)
	gotAuths := append([]string(nil), auths...)
	mu.Unlock()

	if len(reqs) != 2 {
		t.Fatalf("expected 2 broker triage calls, got %d", len(reqs))
	}
	if reqs[0].Tier != "l2" || reqs[0].L2Report != nil || reqs[0].DisagreementReason != "" {
		t.Errorf("unexpected L2 broker request: %+v", reqs[0])
	}
	if reqs[0].Packet.SessionKey != "sess-1" || reqs[0].Packet.Agent != "claude-code" {
		t.Errorf("L2 broker request dropped packet fields: %+v", reqs[0].Packet)
	}
	if reqs[1].Tier != "l3" || reqs[1].L2Report == nil || reqs[1].L2Report.TriageDisposition != "true_positive" {
		t.Errorf("unexpected L3 broker request: %+v", reqs[1])
	}
	if reqs[1].DisagreementReason != "l2 and guardian disagree on exfiltration" {
		t.Errorf("L3 disagreement reason = %q", reqs[1].DisagreementReason)
	}
	if gotAuths[0] != "Bearer dev-token" || gotAuths[1] != "Bearer dev-token" {
		t.Errorf("unexpected triage Authorization headers: %v", gotAuths)
	}

	var nilRunner *BrokerTriageRunner
	if _, err := nilRunner.RunL2(context.Background(), pkt); err == nil {
		t.Fatal("expected error from nil BrokerTriageRunner")
	}
	unenrolled, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient unenrolled: %v", err)
	}
	if _, err := (&BrokerTriageRunner{Client: unenrolled}).RunL3(context.Background(), pkt, &l2, "reason"); err == nil {
		t.Fatal("expected error from unenrolled BrokerTriageRunner")
	}
}

func TestFleetAlertSinkEmitsSingleAlert(t *testing.T) {
	var mu sync.Mutex
	var gotAuth string
	var gotReq AlertIngestRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != fleetAPIAlertsPath || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req AlertIngestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode alert ingest: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		gotReq = req
		gotAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w3WriteJSON(t, w, http.StatusOK, map[string]int{"accepted": len(req.Alerts)})
	}))
	defer srv.Close()

	c, err := NewFleetClient(ClientConfig{BaseURL: srv.URL, DeviceID: "dev-1", DeviceToken: "dev-token"})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	sk := &FleetAlertSink{Client: c, SensorKind: "numbat"}
	alert := store.AlertRecord{
		AlertID:  "alert-1",
		Agent:    "claude-code",
		Verdict:  "malicious",
		Severity: "critical",
		Reason:   "credential exfiltration",
	}
	if err := sk.Emit(context.Background(), alert); err != nil {
		t.Fatalf("Emit: %v", err)
	}

	mu.Lock()
	auth, req := gotAuth, gotReq
	mu.Unlock()
	if auth != "Bearer dev-token" {
		t.Errorf("Emit Authorization = %q, want Bearer dev-token", auth)
	}
	if req.SensorKind != "numbat" || len(req.Alerts) != 1 {
		t.Fatalf("unexpected alert sink payload: %+v", req)
	}
	if req.Alerts[0].AlertID != "alert-1" || req.Alerts[0].Severity != "critical" || req.Alerts[0].Verdict != "malicious" {
		t.Errorf("alert sink altered alert record: %+v", req.Alerts[0])
	}

	var nilSink *FleetAlertSink
	if err := nilSink.Emit(context.Background(), alert); err == nil {
		t.Fatal("expected error from nil FleetAlertSink")
	}
	if err := (&FleetAlertSink{}).Emit(context.Background(), alert); err == nil {
		t.Fatal("expected error from FleetAlertSink with nil client")
	}

	unenrolled, err := NewFleetClient(ClientConfig{BaseURL: srv.URL})
	if err != nil {
		t.Fatalf("NewFleetClient unenrolled: %v", err)
	}
	if err := (&FleetAlertSink{Client: unenrolled, SensorKind: "numbat"}).Emit(context.Background(), alert); err == nil {
		t.Fatal("expected error from unenrolled FleetAlertSink")
	}
}
