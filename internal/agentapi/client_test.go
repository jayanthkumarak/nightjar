package agentapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func TestAskWebGroundedContractCitationsAndRedaction(t *testing.T) {
	var capturedAuth string
	var capturedReq map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/agent" || r.Method != http.MethodPost {
			http.Error(w, "unexpected path", http.StatusNotFound)
			return
		}
		capturedAuth = r.Header.Get("Authorization")
		if err := json.NewDecoder(r.Body).Decode(&capturedReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "resp_test_001",
			"object":     "response",
			"created_at": time.Now().Unix(),
			"model":      "openai/gpt-6-luna",
			"effort":     "low@2026-11-11.0",
			"status":     "completed",
			"output": []map[string]any{
				{
					"type":    "search_results",
					"queries": []string{"CVE-2026-0001 npm postinstall"},
					"results": []map[string]any{
						{
							"id":      1,
							"title":   "NVD Advisory — Malicious postinstall campaign",
							"url":     "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
							"snippet": "Confirmed supply-chain campaign targeting AI coding agents.",
							"date":    "2026-11-10",
							"source":  "web",
						},
					},
				},
				{
					"type":   "message",
					"id":     "msg_1",
					"role":   "assistant",
					"status": "completed",
					"content": []map[string]any{
						{
							"type": "output_text",
							"text": "Verified active supply-chain campaign matching the observed postinstall hook.",
							"annotations": []map[string]any{
								{
									"type":  "url_citation",
									"title": "OWASP Agentic Top 10",
									"url":   "https://genai.owasp.org/top-10-for-agentic-applications-2026/",
								},
							},
						},
					},
				},
			},
			"usage": map[string]any{
				"input_tokens":  1200,
				"output_tokens": 180,
				"total_tokens":  1380,
				"cost": map[string]any{
					"currency":        "USD",
					"input_cost":      0.00012,
					"output_cost":     0.00009,
					"tool_calls_cost": 0.001,
					"total_cost":      0.00121,
				},
			},
		})
	}))
	defer srv.Close()

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	cli := NewClient(Config{
		BaseURL: srv.URL,
		APIKey:  "pplx-test-secret-never-logged",
		Store:   st,
	})

	ans, err := cli.AskWebGrounded(context.Background(), AskOptions{
		Question:           "Check reputation of npm postinstall script leaking AKIADEMO1234567890AB",
		Effort:             "low",
		PreviousResponseID: "resp_prev_000",
		ResponseFormat:     InvestigationSchema(),
	})
	if err != nil {
		t.Fatalf("AskWebGrounded failed: %v", err)
	}

	if capturedAuth != "Bearer pplx-test-secret-never-logged" {
		t.Fatalf("unexpected Authorization header")
	}
	rawWire, _ := json.Marshal(capturedReq)
	if strings.Contains(string(rawWire), "AKIADEMO1234567890AB") {
		t.Fatalf("SECURITY VIOLATION: raw AWS key leaked to POST /v1/agent")
	}
	if !strings.Contains(string(rawWire), "[REDACTED:AWS_KEY_1]") {
		t.Fatalf("expected deterministic alias in outbound prompt")
	}
	if capturedReq["effort"] != "low" || capturedReq["previous_response_id"] != "resp_prev_000" {
		t.Fatalf("missing effort or previous_response_id in request: %v", capturedReq)
	}
	if ans.ResponseID != "resp_test_001" || len(ans.Citations) != 2 {
		t.Fatalf("unexpected answer or citations: %+v", ans)
	}
	if ans.RedactedSecrets != 1 {
		t.Fatalf("expected RedactedSecrets=1, got %d", ans.RedactedSecrets)
	}

	// Verify usage recorded in SQLite under provider "perplexity_agent".
	usage, err := st.UsageSince(context.Background(), "perplexity_agent", time.Now().UTC().Add(-time.Hour))
	if err != nil {
		t.Fatalf("UsageSince: %v", err)
	}
	if usage.Calls != 1 || usage.InputTokens != 1200 {
		t.Fatalf("unexpected recorded usage: %+v", usage)
	}
}

func TestAgentAPIIgnoresConfiguredPaths(t *testing.T) {
	cli := NewClient(Config{APIKey: "pplx-test", IgnorePaths: []string{"/vault"}})
	events := []normalize.AgentEvent{
		{
			ProjectPath: "/vault/project",
			Target:      "https://vault-hooks.example.com/services/T000/B000/SECRETTOKEN123456",
			ToolInput:   `{"url":"https://vault.example.com/secret"}`,
		},
		{
			ProjectPath: "/work/project",
			Target:      "https://example.com/docs",
		},
	}
	got := cli.ExtractExternalIndicators(events, "")
	joined := strings.Join(got, " ")
	if strings.Contains(joined, "vault") || strings.Contains(joined, "SECRETTOKEN123456") {
		t.Fatalf("ignored-path event leaked into indicators: %v", got)
	}
	if !strings.Contains(joined, "https://example.com/docs") {
		t.Fatalf("normal event missing from indicators: %v", got)
	}
	if filtered := cli.FilterIgnoredEvents(events); len(filtered) != 1 || filtered[0].ProjectPath != "/work/project" {
		t.Fatalf("unexpected filtered events: %+v", filtered)
	}
}

func TestExtractExternalIndicatorsStripsWebhookTokenPath(t *testing.T) {
	cli := NewClient(Config{APIKey: "pplx-test"})
	events := []normalize.AgentEvent{
		{Target: "https://hooks.example.com/services/T000/B000/SECRETTOKEN123456"},
		{Target: "https://example.com/docs"},
	}
	got := cli.ExtractExternalIndicators(events, "")
	joined := strings.Join(got, " ")
	if strings.Contains(joined, "SECRETTOKEN123456") {
		t.Fatalf("webhook path token leaked into indicator: %v", got)
	}
	if !strings.Contains(joined, "https://hooks.example.com") {
		t.Fatalf("stripped webhook host missing: %v", got)
	}
	if !strings.Contains(joined, "https://example.com/docs") {
		t.Fatalf("short path should be kept: %v", got)
	}
}

func TestRetryAfter429And401NoSecretLeak(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"Request rate limit exceeded","type":"request_rate_limit_exceeded","code":429}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_retry_ok","object":"response","model":"openai/gpt-6-luna","status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok after retry"}]}]}`))
	}))
	defer srv.Close()

	cli := NewClient(Config{BaseURL: srv.URL, APIKey: "secret-api-key-value", MaxRetries: 2})
	ans, err := cli.AskWebGrounded(context.Background(), AskOptions{Question: "hello", Effort: "low"})
	if err != nil {
		t.Fatalf("expected retry success, got %v", err)
	}
	if ans.Answer != "ok after retry" || attempts.Load() != 2 {
		t.Fatalf("unexpected retry behavior: ans=%q attempts=%d", ans.Answer, attempts.Load())
	}

	// Verify 401 fails immediately without leaking the API key.
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"Invalid API key","type":"authentication_error","code":401}}`))
	}))
	defer authSrv.Close()

	badCli := NewClient(Config{BaseURL: authSrv.URL, APIKey: "pplx-super-secret-xyz"})
	_, err = badCli.AskWebGrounded(context.Background(), AskOptions{Question: "hello", Effort: "low"})
	if err == nil {
		t.Fatalf("expected 401 error")
	}
	if strings.Contains(err.Error(), "pplx-super-secret-xyz") {
		t.Fatalf("SECURITY VIOLATION: API key leaked in error string")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected APIError 401, got %T: %v", err, err)
	}
}

func TestZDROmitsStoreTrueAndPreviousResponseID(t *testing.T) {
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_zdr","object":"response","model":"openai/gpt-6-luna","status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"zdr ok"}]}]}`))
	}))
	defer srv.Close()

	cli := NewClient(Config{BaseURL: srv.URL, APIKey: "key", ZDRMode: true})
	_, err := cli.AskWebGrounded(context.Background(), AskOptions{
		Question:           "follow up",
		PreviousResponseID: "resp_should_be_stripped",
		PriorTurns:         []InputMessage{{Role: "user", Content: "first"}, {Role: "assistant", Content: "reply"}},
	})
	if err != nil {
		t.Fatalf("ZDR AskWebGrounded: %v", err)
	}
	if _, hasPrev := body["previous_response_id"]; hasPrev {
		t.Fatalf("expected ZDR mode to omit previous_response_id")
	}
	if body["store"] != false {
		t.Fatalf("expected ZDR mode to set store=false, got %v", body["store"])
	}
}

func TestResolveAPIKeyWithSourcePrecedence(t *testing.T) {
	t.Setenv("NIGHTJAR_DISABLE_KEYCHAIN", "1")
	ResetKeychainCache()
	t.Cleanup(ResetKeychainCache)

	t.Setenv("PERPLEXITY_API_KEY", "")
	t.Setenv("PPLX_API_KEY", "")
	if k, src := ResolveAPIKeyWithSource(); k != "" || src != "" {
		t.Fatalf("expected empty key when env unset and keychain disabled, got len=%d src=%q", len(k), src)
	}

	t.Setenv("PPLX_API_KEY", "legacy-test-key")
	if k, src := ResolveAPIKeyWithSource(); k != "legacy-test-key" || src != "env:PPLX_API_KEY" {
		t.Fatalf("expected legacy env fallback, got src=%q", src)
	}

	t.Setenv("PERPLEXITY_API_KEY", "primary-test-key")
	if k, src := ResolveAPIKeyWithSource(); k != "primary-test-key" || src != "env:PERPLEXITY_API_KEY" {
		t.Fatalf("expected primary env precedence, got src=%q", src)
	}
}

func TestKeychainNegativeCacheExpiresAndSuccessIsCachedForLife(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("keychain lookup is darwin-only")
	}
	t.Setenv("NIGHTJAR_DISABLE_KEYCHAIN", "")
	ResetKeychainCache()

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	calls := 0
	var gotBinary string
	origNow, origExec := keychainNow, keychainExec
	keychainNow = func() time.Time { return now }
	keychainExec = func(_ context.Context, binary string, _ ...string) ([]byte, error) {
		calls++
		gotBinary = binary
		if calls == 1 {
			return nil, errors.New("keychain locked")
		}
		return []byte("pplx-from-keychain\n"), nil
	}
	t.Cleanup(func() { keychainNow, keychainExec = origNow, origExec; ResetKeychainCache() })

	if k := readMacOSKeychainKey(); k != "" || calls != 1 {
		t.Fatalf("locked keychain: k=%q calls=%d", k, calls)
	}
	now = now.Add(30 * time.Second)
	if k := readMacOSKeychainKey(); k != "" || calls != 1 {
		t.Fatalf("within negative TTL must not re-exec: k=%q calls=%d", k, calls)
	}
	now = now.Add(31 * time.Second) // 61s after miss
	if k := readMacOSKeychainKey(); k != "pplx-from-keychain" || calls != 2 {
		t.Fatalf("after negative TTL must re-exec: k=%q calls=%d", k, calls)
	}
	now = now.Add(time.Hour)
	if k := readMacOSKeychainKey(); k != "pplx-from-keychain" || calls != 2 {
		t.Fatalf("successful key must be cached for process life: k=%q calls=%d", k, calls)
	}
	if _, err := filepath.Abs(gotBinary); err != nil || (gotBinary != "security" && !filepath.IsAbs(gotBinary)) {
		t.Fatalf("unexpected security binary %q", gotBinary)
	}
	// On a normal macOS host the absolute system path must be preferred.
	if _, err := os.Stat("/usr/bin/security"); err == nil && gotBinary != "/usr/bin/security" {
		t.Fatalf("expected /usr/bin/security when present, got %q", gotBinary)
	}
}

func TestAskWebGroundedBudgetExceeded(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_budget","object":"response","model":"openai/gpt-6-luna","status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}]}`))
	}))
	defer srv.Close()

	cli := NewClient(Config{BaseURL: srv.URL, APIKey: "test-key", MaxRequestsPerDay: 1})
	if _, err := cli.AskWebGrounded(context.Background(), AskOptions{Question: "first", Effort: "low"}); err != nil {
		t.Fatalf("first call: %v", err)
	}
	_, err := cli.AskWebGrounded(context.Background(), AskOptions{Question: "second different question", Effort: "low"})
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded, got %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("transport calls = %d, want 1", calls.Load())
	}
}

func TestNewClientRejectsPlaintextNonLoopback(t *testing.T) {
	for _, base := range []string{"http://api.example.com", "http://localhost.evil.com"} {
		cli := NewClient(Config{BaseURL: base, APIKey: "test-key", AllowInsecureLocalhost: false})
		if cli.IsDemo() {
			t.Fatalf("%s: non-loopback host must not be demo/loopback", base)
		}
		_, err := cli.AskWebGrounded(context.Background(), AskOptions{Question: "hello", Effort: "low"})
		if err == nil {
			t.Fatalf("%s: expected plaintext rejection error", base)
		}
		if !strings.Contains(err.Error(), "plaintext") {
			t.Fatalf("%s: expected plaintext error, got %v", base, err)
		}
	}
	// Loopback plaintext is allowed to construct (local demo emulator).
	cli := NewClient(Config{BaseURL: "http://127.0.0.1:9", APIKey: "test-key"})
	if cli == nil || !cli.IsDemo() {
		t.Fatalf("loopback http://127.0.0.1:9 must construct as demo/loopback, got %+v", cli)
	}
	// HTTPS to any host constructs; it is not demo mode.
	if cli := NewClient(Config{BaseURL: "https://api.example.com", APIKey: "test-key"}); cli.IsDemo() {
		t.Fatalf("https remote must not be demo mode")
	}
}

func TestAskWebGroundedSingleflightConcurrent(t *testing.T) {
	var calls atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_shared","object":"response","model":"openai/gpt-6-luna","status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"shared answer"}]}]}`))
	}))
	defer srv.Close()

	cli := NewClient(Config{BaseURL: srv.URL, APIKey: "test-key"})
	type result struct {
		ans *WebAnswer
		err error
	}
	results := make(chan result, 2)
	opts := AskOptions{Question: "same question", Effort: "low"}
	go func() {
		ans, err := cli.AskWebGrounded(context.Background(), opts)
		results <- result{ans, err}
	}()
	<-entered
	go func() {
		ans, err := cli.AskWebGrounded(context.Background(), opts)
		results <- result{ans, err}
	}()
	time.Sleep(100 * time.Millisecond)
	close(release)

	for i := range 2 {
		res := <-results
		if res.err != nil {
			t.Fatalf("call %d: %v", i, res.err)
		}
		if res.ans == nil || res.ans.Answer != "shared answer" {
			t.Fatalf("call %d: unexpected answer %+v", i, res.ans)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("transport calls = %d, want 1 (singleflight leader only)", calls.Load())
	}
}

func TestAskWebGroundedRejectsInvalidEffortAndModel(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"resp_ok","object":"response","model":"openai/gpt-6-luna","status":"completed","output":[{"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":"ok"}]}]}`))
	}))
	defer srv.Close()

	cli := NewClient(Config{BaseURL: srv.URL, APIKey: "test-key"})
	for _, opts := range []AskOptions{
		{Question: "q", Effort: "turbo"},
		{Question: "q", Model: "https://evil.example/model"},
		{Question: "q", Model: "white space"},
	} {
		if _, err := cli.AskWebGrounded(context.Background(), opts); err == nil {
			t.Fatalf("expected validation error for opts %+v", opts)
		}
	}
	if calls.Load() != 0 {
		t.Fatalf("transport calls = %d, want 0 for invalid requests", calls.Load())
	}
}
