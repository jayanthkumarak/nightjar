package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

// Contract tests (T0.7): every response is validated against the
// schema in api/openapi.yaml, so the server and the spec cannot
// diverge silently. Generated-code drift is checked separately in
// CI via `make generate-go` + git diff (ADR 0010).

func loadOpenAPIComponents(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	components, ok := doc["components"].(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml has no components")
	}
	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		t.Fatal("openapi.yaml has no components.schemas")
	}
	return schemas
}

func validateAgainst(t *testing.T, schemas map[string]any, schemaName string, body []byte) {
	t.Helper()
	schemaDoc, ok := schemas[schemaName]
	if !ok {
		t.Fatalf("openapi.yaml has no schema %q", schemaName)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("schema.json", schemaDoc); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("schema.json")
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

func TestHealthContract(t *testing.T) {
	schemas := loadOpenAPIComponents(t)
	ts := httptest.NewServer(newHandler())
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodGet, ts.URL+"/api/v1/health", "")
	if status != http.StatusOK {
		t.Fatalf("GET /health status %d, body %s", status, body)
	}
	validateAgainst(t, schemas, "Health", body)
	if got := decodeObject(t, body)["status"]; got != "ok" {
		t.Errorf("health status = %v, want ok", got)
	}
}

func TestAuthMeContract(t *testing.T) {
	schemas := loadOpenAPIComponents(t)
	ts := httptest.NewServer(newHandler())
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodGet, ts.URL+"/api/v1/auth/me", "")
	if status != http.StatusOK {
		t.Fatalf("GET /auth/me status %d, body %s", status, body)
	}
	validateAgainst(t, schemas, "UserContext", body)
	obj := decodeObject(t, body)
	if obj["user_id"] != "user_7f3a" || obj["role"] != "admin" {
		t.Errorf("user context = user_id %v role %v, want fixture user_7f3a/admin", obj["user_id"], obj["role"])
	}
	if _, present := obj["tenant_id"]; present {
		t.Errorf("tenant_id present in UserContext; tenancy removed (ADR 0013): %v", obj)
	}
}

func TestSettingsGetAndPatchContract(t *testing.T) {
	schemas := loadOpenAPIComponents(t)
	ts := httptest.NewServer(newHandler())
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodGet, ts.URL+"/api/v1/settings", "")
	if status != http.StatusOK {
		t.Fatalf("GET /settings status %d, body %s", status, body)
	}
	validateAgainst(t, schemas, "DeploymentSettings", body)

	status, _, body = doRequest(t, http.MethodPatch, ts.URL+"/api/v1/settings", `{"org_name":"Acme Renewed","retention_days":90}`)
	if status != http.StatusOK {
		t.Fatalf("PATCH /settings status %d, body %s", status, body)
	}
	validateAgainst(t, schemas, "DeploymentSettings", body)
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
	schemas := loadOpenAPIComponents(t)
	ts := httptest.NewServer(newHandler())
	defer ts.Close()

	status, header, body := doRequest(t, http.MethodPatch, ts.URL+"/api/v1/settings", `{"retention_days":0}`)
	if status != http.StatusBadRequest {
		t.Fatalf("PATCH retention_days=0 status %d, want 400 (body %s)", status, body)
	}
	if ct := header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("Content-Type = %q, want application/problem+json", ct)
	}
	validateAgainst(t, schemas, "Problem", body)
}

func TestAuthLogoutContract(t *testing.T) {
	ts := httptest.NewServer(newHandler())
	defer ts.Close()

	status, _, body := doRequest(t, http.MethodPost, ts.URL+"/api/v1/auth/logout", "")
	if status != http.StatusNoContent {
		t.Fatalf("POST /auth/logout status %d, want 204 (body %s)", status, body)
	}
	if len(body) != 0 {
		t.Errorf("logout body = %q, want empty", body)
	}
}
