package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// Contract tests (T0.7 + T1.1): every response is validated against the
// schema in api/openapi.yaml, so the server and the spec cannot
// diverge silently. Generated-code drift is checked separately in
// CI via `make generate-go` + git diff (ADR 0010).

type memAdminStore struct {
	mu      sync.Mutex
	groups  map[string]bool
	tokens  map[string]pg.EnrolmentToken
	devices map[string]pg.Device
	seq     int
}

func newMemAdminStore() *memAdminStore {
	return &memAdminStore{
		groups:  map[string]bool{"grp_eng": true},
		tokens:  make(map[string]pg.EnrolmentToken),
		devices: make(map[string]pg.Device),
	}
}

func (m *memAdminStore) CreateEnrolmentToken(_ context.Context, params pg.CreateEnrolmentTokenParams, _ pg.AuditMeta) (pg.EnrolmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if params.GroupID != nil && !m.groups[*params.GroupID] {
		return pg.EnrolmentToken{}, pg.ErrInvalidGroup
	}
	m.seq++
	tok := pg.EnrolmentToken{
		ID:        params.ID,
		GroupID:   params.GroupID,
		Uses:      0,
		MaxUses:   params.MaxUses,
		ExpiresAt: params.ExpiresAt,
		CreatedAt: time.Date(2026, 12, 18, 10, 0, m.seq, 0, time.UTC),
	}
	m.tokens[tok.ID] = tok
	return tok, nil
}

func (m *memAdminStore) ListEnrolmentTokens(_ context.Context, cursor string, limit int) ([]pg.EnrolmentToken, *string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var cur pg.TokenCursor
	hasCur := false
	if cursor != "" {
		var err error
		cur, err = pg.DecodeTokenCursor(cursor)
		if err != nil {
			return nil, nil, err
		}
		hasCur = true
	}
	all := make([]pg.EnrolmentToken, 0, len(m.tokens))
	for _, t := range m.tokens {
		all = append(all, t)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].CreatedAt.Equal(all[j].CreatedAt) {
			return all[i].ID > all[j].ID
		}
		return all[i].CreatedAt.After(all[j].CreatedAt)
	})
	filtered := make([]pg.EnrolmentToken, 0, len(all))
	for _, t := range all {
		if hasCur {
			if t.CreatedAt.After(cur.CreatedAt) || (t.CreatedAt.Equal(cur.CreatedAt) && t.ID >= cur.ID) {
				continue
			}
		}
		filtered = append(filtered, t)
	}
	var next *string
	if len(filtered) > limit {
		filtered = filtered[:limit]
		last := filtered[len(filtered)-1]
		enc := pg.EncodeTokenCursor(last.CreatedAt, last.ID)
		next = &enc
	}
	return filtered, next, nil
}

func (m *memAdminStore) RevokeEnrolmentToken(_ context.Context, tokenID string, _ pg.AuditMeta) (pg.EnrolmentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.tokens[tokenID]
	if !ok {
		return pg.EnrolmentToken{}, pg.ErrNotFound
	}
	if tok.RevokedAt == nil {
		now := time.Now().UTC()
		tok.RevokedAt = &now
		m.tokens[tokenID] = tok
	}
	return tok, nil
}

func (m *memAdminStore) RequestDeviceSecretRotation(_ context.Context, deviceID string, _ pg.AuditMeta) (pg.Device, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	dev, ok := m.devices[deviceID]
	if !ok {
		return pg.Device{}, pg.ErrNotFound
	}
	if dev.RevokedAt != nil {
		return pg.Device{}, pg.ErrDeviceRevoked
	}
	dev.RotateSecretPending = true
	m.devices[deviceID] = dev
	return dev, nil
}

func loadOpenAPIDoc(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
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
	if err := compiler.AddResource("https://nightjar.local/openapi.json", doc); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://nightjar.local/openapi.json#/components/schemas/" + schemaName)
	if err != nil {
		t.Fatalf("compile schema %s: %v", schemaName, err)
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatalf("response does not match %s schema:\n%v\nbody: %s", schemaName, err, body)
	}
}

func doRequest(t *testing.T, method, url, reqBody string) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if reqBody != "" {
		reader = strings.NewReader(reqBody)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if reqBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, body
}

func decodeObject(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("decode response: %v (body %s)", err, body)
	}
	return obj
}

func TestConfigValidation(t *testing.T) {
	if _, err := loadConfig(func(string) string { return "" }); err == nil {
		t.Fatal("expected error when NJ_DATABASE_DSN is missing")
	}
	cfg, err := loadConfig(func(k string) string {
		if k == "NJ_DATABASE_DSN" {
			return "postgres://nightjar_app:pass@localhost/nightjar"
		}
		return ""
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Fatalf("default addr = %q, want :8080", cfg.HTTPAddr)
	}
}

func TestHealthContract(t *testing.T) {
	doc := loadOpenAPIDoc(t)
	ts := httptest.NewServer(newHandler(newMemAdminStore(), nil))
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodGet, ts.URL+"/api/v1/health", "")
	if status != http.StatusOK {
		t.Fatalf("GET /health status %d, body %s", status, body)
	}
	validateAgainst(t, doc, "Health", body)
	if got := decodeObject(t, body)["status"]; got != "ok" {
		t.Errorf("health status = %v, want ok", got)
	}
}

func TestAuthMeContract(t *testing.T) {
	doc := loadOpenAPIDoc(t)
	ts := httptest.NewServer(newHandler(newMemAdminStore(), nil))
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodGet, ts.URL+"/api/v1/auth/me", "")
	if status != http.StatusOK {
		t.Fatalf("GET /auth/me status %d, body %s", status, body)
	}
	validateAgainst(t, doc, "UserContext", body)
	obj := decodeObject(t, body)
	if obj["user_id"] != "user_7f3a" || obj["role"] != "admin" {
		t.Errorf("user context = user_id %v role %v, want fixture user_7f3a/admin", obj["user_id"], obj["role"])
	}
	if _, present := obj["tenant_id"]; present {
		t.Errorf("tenant_id present in UserContext; tenancy removed (ADR 0013): %v", obj)
	}
}

func TestSettingsGetAndPatchContract(t *testing.T) {
	doc := loadOpenAPIDoc(t)
	ts := httptest.NewServer(newHandler(newMemAdminStore(), nil))
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodGet, ts.URL+"/api/v1/settings", "")
	if status != http.StatusOK {
		t.Fatalf("GET /settings status %d, body %s", status, body)
	}
	validateAgainst(t, doc, "DeploymentSettings", body)

	status, _, body = doRequest(t, http.MethodPatch, ts.URL+"/api/v1/settings", `{"org_name":"Acme Renewed","retention_days":90}`)
	if status != http.StatusOK {
		t.Fatalf("PATCH /settings status %d, body %s", status, body)
	}
	validateAgainst(t, doc, "DeploymentSettings", body)
	obj := decodeObject(t, body)
	if obj["org_name"] != "Acme Renewed" || obj["retention_days"] != float64(90) {
		t.Errorf("patched settings = %v, want org_name Acme Renewed retention 90", obj)
	}

	status, _, body = doRequest(t, http.MethodGet, ts.URL+"/api/v1/settings", "")
	if status != http.StatusOK {
		t.Fatalf("GET /settings after patch status %d", status)
	}
	if got := decodeObject(t, body)["org_name"]; got != "Acme Renewed" {
		t.Errorf("org_name after patch = %v, update was not retained", got)
	}
}

func TestSettingsPatchValidationProblem(t *testing.T) {
	doc := loadOpenAPIDoc(t)
	ts := httptest.NewServer(newHandler(newMemAdminStore(), nil))
	defer ts.Close()

	status, header, body := doRequest(t, http.MethodPatch, ts.URL+"/api/v1/settings", `{"retention_days":0}`)
	if status != http.StatusBadRequest {
		t.Fatalf("PATCH retention_days=0 status %d, want 400 (body %s)", status, body)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	validateAgainst(t, doc, "Problem", body)
}

func TestAuthLogoutContract(t *testing.T) {
	ts := httptest.NewServer(newHandler(newMemAdminStore(), nil))
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/logout", "")
	if status != http.StatusNoContent {
		t.Fatalf("POST /auth/logout status %d, want 204 (body %s)", status, body)
	}
	if len(body) != 0 {
		t.Errorf("logout body = %q, want empty", body)
	}
}

func TestEnrolmentTokenLifecycleContract(t *testing.T) {
	doc := loadOpenAPIDoc(t)
	store := newMemAdminStore()
	ts := httptest.NewServer(newHandler(store, nil))
	defer ts.Close()

	// Validation errors return 400 Problem.
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	badPayloads := []string{
		`{"max_uses":0}`,
		`{"max_uses":-5}`,
		`{"expires_at":"` + past + `"}`,
		`{"group_id":"grp_nonexistent"}`,
	}
	for _, payload := range badPayloads {
		status, hdr, body := doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens", payload)
		if status != http.StatusBadRequest {
			t.Fatalf("POST %s status = %d, want 400 (body %s)", payload, status, body)
		}
		if !strings.HasPrefix(hdr.Get("Content-Type"), "application/problem+json") {
			t.Fatalf("expected application/problem+json, got %q", hdr.Get("Content-Type"))
		}
		validateAgainst(t, doc, "Problem", body)
	}

	// Create 3 valid tokens (defaults, max_uses=2 + group_id, future expires_at).
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	status, _, body := doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens", `{}`)
	if status != http.StatusCreated {
		t.Fatalf("POST {} status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolmentTokenCreateResponse", body)
	tok1 := decodeObject(t, body)
	if !strings.HasPrefix(tok1["token"].(string), "enr_") {
		t.Fatalf("plaintext token %v missing enr_ prefix", tok1["token"])
	}

	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens", `{"group_id":"grp_eng","max_uses":2,"expires_at":"`+future+`"}`)
	if status != http.StatusCreated {
		t.Fatalf("POST with options status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolmentTokenCreateResponse", body)
	tok2ID := decodeObject(t, body)["id"].(string)

	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens", `{"max_uses":5}`)
	if status != http.StatusCreated {
		t.Fatalf("POST third token status = %d, body = %s", status, body)
	}

	// Cursor pagination: limit=2 returns 2 items + next_cursor; page 2 returns 1 item + null cursor.
	status, _, body = doRequest(t, http.MethodGet, ts.URL+"/api/v1/enrolment-tokens?limit=2", "")
	if status != http.StatusOK {
		t.Fatalf("GET list page 1 status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolmentTokenListResponse", body)
	list1 := decodeObject(t, body)
	items1 := list1["items"].([]any)
	if len(items1) != 2 || list1["next_cursor"] == nil {
		t.Fatalf("page 1 items=%d next_cursor=%v, want 2 and non-nil", len(items1), list1["next_cursor"])
	}
	// Verify hashes and plaintext tokens are never returned in list responses.
	firstItem := items1[0].(map[string]any)
	if _, hasHash := firstItem["hash"]; hasHash {
		t.Fatal("list response must never return hash")
	}
	if _, hasTok := firstItem["token"]; hasTok {
		t.Fatal("list response must never return plaintext token")
	}

	status, _, body = doRequest(t, http.MethodGet, ts.URL+"/api/v1/enrolment-tokens?limit=2&cursor="+list1["next_cursor"].(string), "")
	if status != http.StatusOK {
		t.Fatalf("GET list page 2 status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolmentTokenListResponse", body)
	list2 := decodeObject(t, body)
	if len(list2["items"].([]any)) != 1 || list2["next_cursor"] != nil {
		t.Fatalf("page 2 items=%d next_cursor=%v, want 1 and nil", len(list2["items"].([]any)), list2["next_cursor"])
	}

	// Invalid cursor / limit > 500 return 400 Problem.
	for _, q := range []string{"cursor=!!!", "limit=501", "limit=0"} {
		status, _, body = doRequest(t, http.MethodGet, ts.URL+"/api/v1/enrolment-tokens?"+q, "")
		if status != http.StatusBadRequest {
			t.Fatalf("GET ?%s status = %d, want 400", q, status)
		}
		validateAgainst(t, doc, "Problem", body)
	}

	// Revoke token (200) and revoke again (idempotent 200); unknown returns 404.
	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens/"+tok2ID+"/revoke", "")
	if status != http.StatusOK {
		t.Fatalf("POST revoke status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "EnrolmentToken", body)
	revAt := decodeObject(t, body)["revoked_at"]
	if revAt == nil {
		t.Fatal("expected revoked_at to be set")
	}

	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens/"+tok2ID+"/revoke", "")
	if status != http.StatusOK {
		t.Fatalf("idempotent POST revoke status = %d, body = %s", status, body)
	}
	if decodeObject(t, body)["revoked_at"] != revAt {
		t.Fatalf("idempotent revoke changed revoked_at")
	}

	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/enrolment-tokens/etok_unknown/revoke", "")
	if status != http.StatusNotFound {
		t.Fatalf("revoke unknown status = %d, want 404", status)
	}
	validateAgainst(t, doc, "Problem", body)
}

func TestDeviceRotateSecretAdminContract(t *testing.T) {
	doc := loadOpenAPIDoc(t)
	store := newMemAdminStore()
	now := time.Now().UTC()
	store.devices["d_active"] = pg.Device{
		ID: "d_active", Hostname: "mac-1", OS: "darwin", Arch: "arm64",
		Mode: "full", Health: "ok", LastSeenAt: &now,
	}
	store.devices["d_revoked"] = pg.Device{
		ID: "d_revoked", Hostname: "mac-2", OS: "darwin", Arch: "arm64",
		Mode: "full", Health: "offline", RevokedAt: &now,
	}

	ts := httptest.NewServer(newHandler(store, nil))
	defer ts.Close()

	// Active device -> 200 with rotate_secret_pending: true.
	status, _, body := doRequest(t, http.MethodPost, ts.URL+"/api/v1/devices/d_active/rotate-secret", "")
	if status != http.StatusOK {
		t.Fatalf("rotate active status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "DeviceSummary", body)
	if decodeObject(t, body)["rotate_secret_pending"] != true {
		t.Fatal("expected rotate_secret_pending=true")
	}

	// Idempotent second call -> 200 unchanged.
	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/devices/d_active/rotate-secret", "")
	if status != http.StatusOK {
		t.Fatalf("idempotent rotate status = %d, body = %s", status, body)
	}
	validateAgainst(t, doc, "DeviceSummary", body)

	// Revoked device -> 409 Problem.
	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/devices/d_revoked/rotate-secret", "")
	if status != http.StatusConflict {
		t.Fatalf("rotate revoked status = %d, want 409", status)
	}
	validateAgainst(t, doc, "Problem", body)

	// Unknown device -> 404 Problem.
	status, _, body = doRequest(t, http.MethodPost, ts.URL+"/api/v1/devices/d_missing/rotate-secret", "")
	if status != http.StatusNotFound {
		t.Fatalf("rotate unknown status = %d, want 404", status)
	}
	validateAgainst(t, doc, "Problem", body)
}
