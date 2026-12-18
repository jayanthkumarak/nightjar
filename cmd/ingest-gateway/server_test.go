package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

type memToken struct {
	id        string
	groupID   *string
	maxUses   *int
	uses      int
	expiresAt *time.Time
	revokedAt *time.Time
}

type memAgentStore struct {
	mu        sync.Mutex
	tokens    map[string]*memToken // keyed by SHA-256 hex digest
	devices   map[string]*pg.Device
	inventory map[string][]pg.DeviceUser
	policies  map[string]*pg.Policy
	groupPol  map[string]string
}

func newMemAgentStore() *memAgentStore {
	return &memAgentStore{
		tokens:    make(map[string]*memToken),
		devices:   make(map[string]*pg.Device),
		inventory: make(map[string][]pg.DeviceUser),
		policies:  make(map[string]*pg.Policy),
		groupPol:  make(map[string]string),
	}
}

func (m *memAgentStore) addToken(plaintext string, maxUses *int, groupID *string, expiresAt, revokedAt *time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[hmac.HashToken(plaintext)] = &memToken{
		id:        "etok_" + plaintext[len(plaintext)-6:],
		groupID:   groupID,
		maxUses:   maxUses,
		expiresAt: expiresAt,
		revokedAt: revokedAt,
	}
}

func (m *memAgentStore) resolvePolicyLocked(groupID *string) *pg.Policy {
	if groupID != nil {
		if polID, ok := m.groupPol[*groupID]; ok {
			if p, exists := m.policies[polID]; exists {
				return p
			}
		}
	}
	var latest *pg.Policy
	for _, p := range m.policies {
		if latest == nil || p.Version > latest.Version {
			latest = p
		}
	}
	return latest
}

func (m *memAgentStore) EnrollDevice(_ context.Context, params pg.EnrollDeviceParams, _ pg.AuditMeta) (pg.EnrollDeviceResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	tok, ok := m.tokens[params.TokenHash]
	if !ok || tok.revokedAt != nil || (tok.expiresAt != nil && !tok.expiresAt.After(time.Now())) {
		return pg.EnrollDeviceResult{}, pg.ErrTokenInvalid
	}
	if tok.maxUses != nil && tok.uses >= *tok.maxUses {
		return pg.EnrollDeviceResult{}, pg.ErrTokenExhausted
	}

	for _, d := range m.devices {
		if d.MachineRef == params.MachineRef && d.RevokedAt == nil {
			if !params.ForceReenroll {
				return pg.EnrollDeviceResult{}, pg.ErrAlreadyEnrolled
			}
			now := time.Now().UTC()
			d.RevokedAt = &now
		}
	}

	tok.uses++
	devID, secret, ct, err := params.NewDeviceCredentials()
	if err != nil {
		return pg.EnrollDeviceResult{}, err
	}
	now := time.Now().UTC()
	av := params.AgentVersion
	dev := &pg.Device{
		ID:           devID,
		GroupID:      tok.groupID,
		Hostname:     params.Hostname,
		OS:           params.OS,
		Arch:         params.Arch,
		MachineRef:   params.MachineRef,
		Mode:         "full",
		SecretHash:   ct,
		AgentVersion: &av,
		LastSeenAt:   &now,
		Health:       "ok",
	}
	m.devices[devID] = dev
	return pg.EnrollDeviceResult{
		Device:          *dev,
		PlaintextSecret: secret,
		Policy:          m.resolvePolicyLocked(dev.GroupID),
	}, nil
}

func (m *memAgentStore) LookupDeviceSecret(_ context.Context, deviceID string) (string, bool, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return "", false, false, nil
	}
	return d.SecretHash, d.RevokedAt != nil, true, nil
}

func (m *memAgentStore) GetDeviceConfig(_ context.Context, deviceID string) (pg.DeviceConfigResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return pg.DeviceConfigResult{}, pg.ErrNotFound
	}
	return pg.DeviceConfigResult{
		Device: *d,
		Policy: m.resolvePolicyLocked(d.GroupID),
	}, nil
}

func (m *memAgentStore) RotateDeviceSecret(_ context.Context, deviceID, newCiphertext string, _ pg.AuditMeta) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok || !d.RotateSecretPending || d.RevokedAt != nil {
		return pg.ErrRotateNotPending
	}
	now := time.Now().UTC()
	d.SecretHash = newCiphertext
	d.SecretRotatedAt = &now
	d.RotateSecretPending = false
	return nil
}

func (m *memAgentStore) RecordHeartbeat(_ context.Context, deviceID string, agentVersion, numbatVersion *string) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok || d.RevokedAt != nil {
		return time.Time{}, pg.ErrNotFound
	}
	now := time.Now().UTC()
	d.LastSeenAt = &now
	d.Health = "ok"
	if agentVersion != nil {
		d.AgentVersion = agentVersion
	}
	if numbatVersion != nil {
		d.NumbatVersion = numbatVersion
	}
	return now, nil
}

func (m *memAgentStore) ReplaceInventory(_ context.Context, deviceID string, users []pg.DeviceUser) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.inventory[deviceID] = append([]pg.DeviceUser(nil), users...)
	return time.Now().UTC(), nil
}

func loadAgentOpenAPIDoc(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "agent-openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func validateAgainst(t *testing.T, doc map[string]any, schemaName string, body []byte) {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://nightjar.local/agent-openapi.json", doc); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://nightjar.local/agent-openapi.json#/components/schemas/" + schemaName)
	if err != nil {
		t.Fatalf("compile schema %s: %v", schemaName, err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("response not valid JSON: %v", err)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatalf("response does not match %s schema:\n%v\nbody: %s", schemaName, err, body)
	}
}

func doSignedRequest(t *testing.T, method, url, deviceID, secret, body string) (int, http.Header, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if deviceID != "" {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set(hmac.HeaderDeviceID, deviceID)
		req.Header.Set(hmac.HeaderTimestamp, ts)
		req.Header.Set(hmac.HeaderSignature, hmac.ComputeSignature(secret, ts, []byte(body)))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, out
}

func decodeObj(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal %s: %v", b, err)
	}
	return m
}

func TestConfigValidation(t *testing.T) {
	goodKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	shortKey := base64.StdEncoding.EncodeToString(make([]byte, 16))

	tests := []struct {
		name    string
		env     map[string]string
		wantErr bool
	}{
		{
			name: "valid config",
			env: map[string]string{
				"NJ_DATABASE_DSN":          "postgres://nightjar_app:nightjar-app-dev@localhost/nightjar",
				"NJ_INGEST_BASE_URL":       "https://ingest.example.com/",
				"NJ_SECRET_ENCRYPTION_KEY": goodKey,
				"NJ_KAFKA_BROKERS":         "kafka1:9092, kafka2:9092",
				"NJ_REDIS_ADDR":            "redis:6379",
			},
		},
		{
			name: "missing dsn",
			env: map[string]string{
				"NJ_INGEST_BASE_URL":       "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY": goodKey,
				"NJ_KAFKA_BROKERS":         "kafka1:9092",
				"NJ_REDIS_ADDR":            "redis:6379",
			},
			wantErr: true,
		},
		{
			name: "invalid base url",
			env: map[string]string{
				"NJ_DATABASE_DSN":          "postgres://x",
				"NJ_INGEST_BASE_URL":       "not-a-url",
				"NJ_SECRET_ENCRYPTION_KEY": goodKey,
				"NJ_KAFKA_BROKERS":         "kafka1:9092",
				"NJ_REDIS_ADDR":            "redis:6379",
			},
			wantErr: true,
		},
		{
			name: "invalid master key length",
			env: map[string]string{
				"NJ_DATABASE_DSN":          "postgres://x",
				"NJ_INGEST_BASE_URL":       "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY": shortKey,
				"NJ_KAFKA_BROKERS":         "kafka1:9092",
				"NJ_REDIS_ADDR":            "redis:6379",
			},
			wantErr: true,
		},
		{
			name: "missing kafka brokers",
			env: map[string]string{
				"NJ_DATABASE_DSN":          "postgres://x",
				"NJ_INGEST_BASE_URL":       "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY": goodKey,
				"NJ_REDIS_ADDR":            "redis:6379",
			},
			wantErr: true,
		},
		{
			name: "missing redis addr",
			env: map[string]string{
				"NJ_DATABASE_DSN":          "postgres://x",
				"NJ_INGEST_BASE_URL":       "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY": goodKey,
				"NJ_KAFKA_BROKERS":         "kafka1:9092",
			},
			wantErr: true,
		},
		{
			name: "invalid rate per second",
			env: map[string]string{
				"NJ_DATABASE_DSN":           "postgres://x",
				"NJ_INGEST_BASE_URL":        "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY":  goodKey,
				"NJ_KAFKA_BROKERS":          "kafka1:9092",
				"NJ_REDIS_ADDR":             "redis:6379",
				"NJ_INGEST_RATE_PER_SECOND": "zero",
			},
			wantErr: true,
		},
		{
			name: "zero rate burst",
			env: map[string]string{
				"NJ_DATABASE_DSN":          "postgres://x",
				"NJ_INGEST_BASE_URL":       "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY": goodKey,
				"NJ_KAFKA_BROKERS":         "kafka1:9092",
				"NJ_REDIS_ADDR":            "redis:6379",
				"NJ_INGEST_RATE_BURST":     "0",
			},
			wantErr: true,
		},
		{
			name: "negative device rate",
			env: map[string]string{
				"NJ_DATABASE_DSN":                  "postgres://x",
				"NJ_INGEST_BASE_URL":               "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY":         goodKey,
				"NJ_KAFKA_BROKERS":                 "kafka1:9092",
				"NJ_REDIS_ADDR":                    "redis:6379",
				"NJ_INGEST_DEVICE_RATE_PER_SECOND": "-1",
			},
			wantErr: true,
		},
		{
			name: "invalid max compressed bytes",
			env: map[string]string{
				"NJ_DATABASE_DSN":                "postgres://x",
				"NJ_INGEST_BASE_URL":             "https://ingest.example.com",
				"NJ_SECRET_ENCRYPTION_KEY":       goodKey,
				"NJ_KAFKA_BROKERS":               "kafka1:9092",
				"NJ_REDIS_ADDR":                  "redis:6379",
				"NJ_INGEST_MAX_COMPRESSED_BYTES": "-5",
			},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfig(func(k string) string { return tc.env[k] })
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cfg.IngestBaseURL != "https://ingest.example.com" {
				t.Fatalf("base url = %q, want trimmed trailing slash", cfg.IngestBaseURL)
			}
			if tc.name == "valid config" {
				if len(cfg.KafkaBrokers) != 2 || cfg.KafkaBrokers[0] != "kafka1:9092" || cfg.KafkaBrokers[1] != "kafka2:9092" {
					t.Fatalf("brokers = %v, want split list", cfg.KafkaBrokers)
				}
				if cfg.RedisAddr != "redis:6379" {
					t.Fatalf("redis addr = %q", cfg.RedisAddr)
				}
				if cfg.KafkaClientID != "nightjar-ingest-gateway" {
					t.Fatalf("client id = %q, want default", cfg.KafkaClientID)
				}
				if cfg.MaxCompressedBytes != 4194304 || cfg.MaxDecompressedBytes != 8388608 {
					t.Fatalf("caps = %d/%d, want defaults", cfg.MaxCompressedBytes, cfg.MaxDecompressedBytes)
				}
				if cfg.RatePerSecond != 5000 || cfg.RateBurst != 20000 || cfg.DeviceRatePerSecond != 0 {
					t.Fatalf("rates = %d/%d/%d, want defaults", cfg.RatePerSecond, cfg.RateBurst, cfg.DeviceRatePerSecond)
				}
			}
		})
	}
}

func TestT11AcceptanceAndAgentControlContract(t *testing.T) {
	doc := loadAgentOpenAPIDoc(t)
	store := newMemAgentStore()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	cipher, err := hmac.NewSecretCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)

	// Seed a policy on grp_eng and a newer default policy.
	store.policies["pol_1"] = &pg.Policy{
		ID:      "pol_1",
		Version: 1,
		JSON:    []byte(`{"agents":["claude"],"emit_mode":"all","content_mode":"preview","numbat_version":"0.4.0"}`),
	}
	store.policies["pol_2"] = &pg.Policy{
		ID:      "pol_2",
		Version: 2,
		JSON:    []byte(`{"agents":["claude","cursor"],"emit_mode":"findings","content_mode":"full"}`),
	}
	store.groupPol["grp_eng"] = "pol_1"

	// T1.1 spec acceptance criterion: token with max_uses: 2 enrols two devices; third is refused with 409.
	maxUses2 := 2
	grp := "grp_eng"
	store.addToken("enr_accept_token_123456", &maxUses2, &grp, nil, nil)
	past := time.Now().Add(-time.Minute)
	store.addToken("enr_expired_token_12345", nil, nil, &past, nil)
	rev := time.Now().Add(-time.Minute)
	store.addToken("enr_revoked_token_12345", nil, nil, nil, &rev)

	ts := httptest.NewServer(newHandler(store, cipher, "https://ingest.example", metrics, nil))
	defer ts.Close()

	// Validation error -> 400.
	status, _, body := doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "", `{"token":"enr_accept_token_123456"}`)
	if status != http.StatusBadRequest {
		t.Fatalf("missing fields status = %d, want 400", status)
	}
	validateAgainst(t, doc, "Problem", body)

	// Unknown, expired, revoked tokens all return identical generic 401.
	var bodies401 []string
	for _, tok := range []string{"enr_unknown_token_00000", "enr_expired_token_12345", "enr_revoked_token_12345"} {
		st, _, b := doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "",
			`{"token":"`+tok+`","hostname":"h","os":"darwin","arch":"arm64","machine_ref":"m-x","agent_version":"0.1.0"}`)
		if st != http.StatusUnauthorized {
			t.Fatalf("token %s status = %d, want 401", tok, st)
		}
		validateAgainst(t, doc, "Problem", b)
		bodies401 = append(bodies401, string(b))
	}
	if bodies401[0] != bodies401[1] || bodies401[1] != bodies401[2] {
		t.Fatalf("401 bodies must not disclose failing check:\n%v", bodies401)
	}

	// Enrol device #1 (201).
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "",
		`{"token":"enr_accept_token_123456","hostname":"dev-1","os":"darwin","arch":"arm64","machine_ref":"serial-001","agent_version":"0.1.0"}`)
	if status != http.StatusCreated {
		t.Fatalf("enroll #1 status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolResponse", body)
	enrol1 := decodeObj(t, body)
	dev1ID := enrol1["device_id"].(string)
	dev1Secret := enrol1["device_secret"].(string)
	wantIngest := "https://ingest.example/v1/ingest/numbat/" + dev1ID + "/{user_ref}"
	if enrol1["ingest_url"] != wantIngest {
		t.Fatalf("ingest_url = %v, want %q", enrol1["ingest_url"], wantIngest)
	}

	// Duplicate machine_ref without force_reenroll -> 409 already_enrolled (and does NOT consume token use!).
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "",
		`{"token":"enr_accept_token_123456","hostname":"dev-1-dup","os":"darwin","arch":"arm64","machine_ref":"serial-001","agent_version":"0.1.0"}`)
	if status != http.StatusConflict || decodeObj(t, body)["code"] != "already_enrolled" {
		t.Fatalf("duplicate machine_ref status=%d body=%s, want 409 already_enrolled", status, body)
	}
	validateAgainst(t, doc, "Problem", body)

	// Enrol device #2 (201) -> token now has 2/2 uses.
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "",
		`{"token":"enr_accept_token_123456","hostname":"dev-2","os":"linux","arch":"amd64","machine_ref":"serial-002","agent_version":"0.1.0"}`)
	if status != http.StatusCreated {
		t.Fatalf("enroll #2 status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolResponse", body)

	// Enrol device #3 (409 token_exhausted) — T1.1 acceptance criterion!
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "",
		`{"token":"enr_accept_token_123456","hostname":"dev-3","os":"linux","arch":"amd64","machine_ref":"serial-003","agent_version":"0.1.0"}`)
	if status != http.StatusConflict || decodeObj(t, body)["code"] != "token_exhausted" {
		t.Fatalf("enroll #3 status=%d body=%s, want 409 token_exhausted", status, body)
	}
	validateAgainst(t, doc, "Problem", body)

	// GET /v1/agent/config with HMAC auth (verifies group policy pol_1 and rotate_secret=false).
	status, _, body = doSignedRequest(t, http.MethodGet, ts.URL+"/v1/agent/config", dev1ID, dev1Secret, "")
	if status != http.StatusOK {
		t.Fatalf("GET config status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "ConfigResponse", body)
	cfgObj := decodeObj(t, body)
	if cfgObj["rotate_secret"] != false || cfgObj["policy_version"] != float64(1) {
		t.Fatalf("unexpected config response: %v", cfgObj)
	}

	// POST /v1/agent/rotate before admin trigger -> 409 rotate_not_pending.
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/rotate", dev1ID, dev1Secret, "")
	if status != http.StatusConflict || decodeObj(t, body)["code"] != "rotate_not_pending" {
		t.Fatalf("rotate when not pending status=%d body=%s, want 409 rotate_not_pending", status, body)
	}
	validateAgainst(t, doc, "Problem", body)

	// Simulate admin trigger -> config shows rotate_secret=true -> rotate succeeds and switches secret!
	store.devices[dev1ID].RotateSecretPending = true
	status, _, body = doSignedRequest(t, http.MethodGet, ts.URL+"/v1/agent/config", dev1ID, dev1Secret, "")
	if status != http.StatusOK || decodeObj(t, body)["rotate_secret"] != true {
		t.Fatalf("expected rotate_secret=true, got status=%d body=%s", status, body)
	}

	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/rotate", dev1ID, dev1Secret, "")
	if status != http.StatusOK {
		t.Fatalf("POST rotate status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "RotateResponse", body)
	newSecret := decodeObj(t, body)["device_secret"].(string)
	if newSecret == dev1Secret {
		t.Fatal("rotated secret must differ from old secret")
	}

	// Old secret is now rejected with 401; new secret works for heartbeat & inventory.
	status, _, body = doSignedRequest(t, http.MethodGet, ts.URL+"/v1/agent/config", dev1ID, dev1Secret, "")
	if status != http.StatusUnauthorized {
		t.Fatalf("old secret after rotation status = %d, want 401", status)
	}
	validateAgainst(t, doc, "Problem", body)

	// Heartbeat with new secret (reported numbat_version must NOT change config.numbat_version).
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/heartbeat", dev1ID, newSecret,
		`{"agent_version":"0.1.1","numbat_version":"0.9.9-reported"}`)
	if status != http.StatusOK {
		t.Fatalf("POST heartbeat status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "HeartbeatResponse", body)

	status, _, body = doSignedRequest(t, http.MethodGet, ts.URL+"/v1/agent/config", dev1ID, newSecret, "")
	if status != http.StatusOK {
		t.Fatalf("GET config after heartbeat status = %d", status)
	}
	cfgInner := decodeObj(t, body)["config"].(map[string]any)
	if cfgInner["numbat_version"] != "0.4.0" {
		t.Fatalf("config.numbat_version = %v, want policy target 0.4.0 (never reported version)", cfgInner["numbat_version"])
	}

	// Inventory replace with new secret.
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/inventory", dev1ID, newSecret,
		`{"users":[{"user_ref":"u_alice","display_name":"Alice","agents":["claude","cursor"]}]}`)
	if status != http.StatusOK {
		t.Fatalf("POST inventory status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "InventoryResponse", body)
	if decodeObj(t, body)["users"] != float64(1) {
		t.Fatalf("inventory count = %v, want 1", decodeObj(t, body)["users"])
	}

	// force_reenroll revokes dev1; subsequent calls with dev1 get 403 Forbidden.
	store.addToken("enr_unlimited_token_1234", nil, nil, nil, nil)
	status, _, body = doSignedRequest(t, http.MethodPost, ts.URL+"/v1/agent/enroll", "", "",
		`{"token":"enr_unlimited_token_1234","hostname":"dev-1-new","os":"darwin","arch":"arm64","machine_ref":"serial-001","agent_version":"0.2.0","force_reenroll":true}`)
	if status != http.StatusCreated {
		t.Fatalf("force_reenroll status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolResponse", body)

	status, _, body = doSignedRequest(t, http.MethodGet, ts.URL+"/v1/agent/config", dev1ID, newSecret, "")
	if status != http.StatusForbidden {
		t.Fatalf("revoked device status = %d, want 403", status)
	}
	validateAgainst(t, doc, "Problem", body)
}
